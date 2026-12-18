package grant

import (
	"fmt"
	"sort"
	"strings"
)

const reasonPackageIgnored = "package ignored per policy"

// reasonPackageDenied prefixes every denied reason, so a package is categorized by the decision made
// in evaluatePackage even when it has no denied licenses to list
const reasonPackageDenied = "package denied"

// declarations holds, per package, one term tree for each license declaration its licenses were
// flattened from (see license_expression.go). Every tree must pass for the package to pass. It is
// kept beside Package rather than on it so Package stays plain data.
type declarations map[*Package][]licenseTerm

// EvaluationResult represents the result of evaluating a Case against a Policy
type EvaluationResult struct {
	// AllowedPackages are packages that passed the policy evaluation
	AllowedPackages []PackageResult `json:"allowed_packages"`

	// DeniedPackages are packages that failed the policy evaluation
	DeniedPackages []PackageResult `json:"denied_packages"`

	// IgnoredPackages are packages that were ignored per policy
	IgnoredPackages []PackageResult `json:"ignored_packages"`

	// Summary provides high-level statistics
	Summary EvaluationSummary `json:"summary"`
}

// PackageResult represents the evaluation result for a single package
type PackageResult struct {
	Package Package `json:"package"`

	// AllowedLicenses are licenses that passed policy evaluation
	AllowedLicenses []License `json:"allowed_licenses,omitempty"`

	// DeniedLicenses are licenses that failed policy evaluation
	DeniedLicenses []License `json:"denied_licenses,omitempty"`

	// Reason explains why the package was allowed/denied/ignored
	Reason string `json:"reason"`
}

// EvaluationSummary provides high-level statistics about the evaluation
type EvaluationSummary struct {
	// CatalogedPackages is the number of packages the SBOM(s) cataloged
	CatalogedPackages int `json:"cataloged_packages"`
	// TotalPackages is the count after grant has merged some of the cataloged SBOM packages
	TotalPackages   int `json:"total_packages"`
	AllowedPackages int `json:"allowed_packages"`
	DeniedPackages  int `json:"denied_packages"`
	IgnoredPackages int `json:"ignored_packages"`
}

// Evaluate evaluates a Case against a Policy and returns the result
func (c *Case) Evaluate(policy *Policy) (*EvaluationResult, error) {
	if policy == nil {
		return nil, fmt.Errorf("policy cannot be nil")
	}

	result := &EvaluationResult{
		AllowedPackages: make([]PackageResult, 0),
		DeniedPackages:  make([]PackageResult, 0),
		IgnoredPackages: make([]PackageResult, 0),
	}

	// Get all licenses and packages from the case
	licensePackages, _, packagesNoLicenses, declared := c.getLicenses(policy.IgnoreConcludedLicenses)

	// An SBOM can catalog the same package more than once: the same
	// version may appear with a license from one source and without a license from
	// another(syft gap). We merge those entries into a single package, unioning their licenses,
	// so each real package is evaluated and counted exactly once.
	matcher := newLicenseMatcher(policy)
	packages, mergedDeclared := mergeDuplicatePackages(licensePackages, packagesNoLicenses, declared)
	for _, pkg := range packages {
		var packageResult PackageResult
		if len(pkg.Licenses) == 0 {
			packageResult = c.evaluatePackageNoLicense(pkg, policy)
		} else {
			packageResult = c.evaluatePackage(pkg, mergedDeclared[pkg], policy, matcher)
		}
		c.categorizePackageResult(&packageResult, result)
	}

	// Calculate summary
	result.Summary = EvaluationSummary{
		CatalogedPackages: c.catalogedPackageCount(),
		TotalPackages:     len(result.AllowedPackages) + len(result.DeniedPackages) + len(result.IgnoredPackages),
		AllowedPackages:   len(result.AllowedPackages),
		DeniedPackages:    len(result.DeniedPackages),
		IgnoredPackages:   len(result.IgnoredPackages),
	}

	return result, nil
}

// catalogedPackageCount returns the number of packages
// cataloged across a case's SBOMs, before duplicate entries are merged.
func (c *Case) catalogedPackageCount() int {
	count := 0
	for _, sb := range c.SBOMS {
		count += sb.Artifacts.Packages.PackageCount()
	}
	return count
}

// packageKey identifies a package for deduplication. The qualified name (see
// Package.QualifiedName), version, and type together distinguish a real package
func packageKey(group, name, version, pkgType string) string {
	return qualifyName(group, name) + "@" + version + "@" + pkgType
}

// mergeDuplicatePackages collapses every cataloged entry for a given package
// (see packageKey) into a single package, unioning licenses and locations (each
// de-duplicated). Declarations are carried over to the merged package.
func mergeDuplicatePackages(licensePackages map[string][]*Package, packagesNoLicenses []Package, declared declarations) ([]*Package, declarations) {
	order := make([]string, 0)
	merged := make(map[string]*Package)
	mergedDeclared := make(declarations)
	seenLicenses := make(map[string]map[string]bool)
	seenLocations := make(map[string]map[string]bool)

	add := func(pkg Package, terms []licenseTerm) {
		key := packageKey(pkg.Group, pkg.Name, pkg.Version, pkg.Type)
		current, ok := merged[key]
		if !ok {
			clone := pkg
			clone.Licenses = make([]License, 0, len(pkg.Licenses))
			clone.Locations = make([]string, 0, len(pkg.Locations))
			merged[key] = &clone
			seenLicenses[key] = make(map[string]bool)
			seenLocations[key] = make(map[string]bool)
			order = append(order, key)
			current = &clone
		}
		// every declaration of every entry must pass, so all of them are kept (a duplicate just
		// evaluates the same way twice)
		mergedDeclared[current] = append(mergedDeclared[current], terms...)
		for _, license := range pkg.Licenses {
			id := license.key()
			if seenLicenses[key][id] {
				continue
			}
			seenLicenses[key][id] = true
			current.Licenses = append(current.Licenses, license)
		}
		// Union locations too: the same package is often cataloged from several
		// sources (e.g. an installed dist-info and a lock file), each contributing
		// distinct evidence paths. Keeping them all preserves location evidence
		// without affecting the license decision.
		for _, location := range pkg.Locations {
			if seenLocations[key][location] {
				continue
			}
			seenLocations[key][location] = true
			current.Locations = append(current.Locations, location)
		}
	}

	// licensePackages files a package under each of its licenses, so the same pointer shows up once
	// per license. Merging it again would repeat its declarations (quadratic in the license count).
	visited := make(map[*Package]bool)
	for _, packages := range licensePackages {
		for _, pkg := range packages {
			if visited[pkg] {
				continue
			}
			visited[pkg] = true
			add(*pkg, declared[pkg])
		}
	}
	for _, pkg := range packagesNoLicenses {
		add(pkg, nil)
	}

	unique := make([]*Package, 0, len(order))
	for _, key := range order {
		unique = append(unique, merged[key])
	}
	// licensePackages is keyed by license and syft enumerates its package collection by type, so
	// both are maps and the entries above arrive in a different order on every run. Order them by
	// the identity they were merged on, so the evaluation result and the findings of list are the
	// same every time.
	sort.Slice(unique, func(i, j int) bool {
		a, b := unique[i], unique[j]
		return packageKey(a.Group, a.Name, a.Version, a.Type) < packageKey(b.Group, b.Name, b.Version, b.Type)
	})
	return unique, mergedDeclared
}

// evaluatePackage evaluates a single package with licenses against the policy
func (c *Case) evaluatePackage(pkg *Package, declared []licenseTerm, policy *Policy, matcher *licenseMatcher) PackageResult {
	// Check if package should be ignored
	if policy.isPackageIgnored(*pkg) {
		return PackageResult{
			Package: *pkg,
			Reason:  reasonPackageIgnored,
		}
	}

	// Categorize licenses
	var allowedLicenses []License
	var deniedLicenses []License
	var unknownLicenses []License

	byID := make(map[string]License, len(pkg.Licenses))
	for _, license := range pkg.Licenses {
		byID[license.key()] = license
	}

	// the package passes only when every declaration passes. Licenses are reported per leaf: a leaf
	// that passes is allowed, a leaf that made a declaration fail is denied, and the rest (alternatives
	// a passing OR did not need, or an OR that passed inside a failed AND) are neither. Two leaves can
	// share one license ("MPL-1.1+" and "MPL-1.1" both flatten to MPL-1.1), so a license any failing
	// leaf denies is denied.
	leafAllowed := func(leaf licenseTerm) bool {
		license, ok := byID[leaf.key()]
		return ok && matcher.leafAllowed(license, leaf.atom)
	}
	failedDeclarations := 0
	covered := make(map[string]bool)
	allowedKeys := make(map[string]bool)
	deniedKeys := make(map[string]bool)
	for _, declaration := range declared {
		if !declaration.satisfied(leafAllowed) {
			failedDeclarations++
			declaration.failedLeaves(leafAllowed, func(leaf licenseTerm) {
				deniedKeys[leaf.key()] = true
			})
		}
		declaration.leaves(func(leaf licenseTerm) {
			key := leaf.key()
			covered[key] = true
			if leafAllowed(leaf) {
				allowedKeys[key] = true
			}
		})
	}

	for _, license := range pkg.Licenses {
		key := license.key()

		switch {
		case !covered[key]:
			// not from a declaration, so judged on its own (strict)
			switch {
			case policy.RequireKnownLicense && !license.IsSPDX():
				unknownLicenses = append(unknownLicenses, license)
				deniedLicenses = append(deniedLicenses, license)
			case matcher.allowed(license):
				allowedLicenses = append(allowedLicenses, license)
			default:
				deniedLicenses = append(deniedLicenses, license)
			}
		case deniedKeys[key]:
			if policy.RequireKnownLicense && !license.IsSPDX() {
				unknownLicenses = append(unknownLicenses, license)
			}
			deniedLicenses = append(deniedLicenses, license)
		case allowedKeys[key]:
			allowedLicenses = append(allowedLicenses, license)
		}
	}

	// Determine overall package result
	switch {
	case len(unknownLicenses) > 0:
		// If any license is unknown and RequireKnownLicense is true
		return PackageResult{
			Package:         *pkg,
			AllowedLicenses: allowedLicenses,
			DeniedLicenses:  deniedLicenses,
			Reason:          fmt.Sprintf(reasonPackageDenied+" due to %d unknown licenses", len(unknownLicenses)),
		}
	case failedDeclarations > 0 || len(deniedLicenses) > 0:
		// If any declaration fails or any license is denied, the whole package is denied
		return PackageResult{
			Package:         *pkg,
			AllowedLicenses: allowedLicenses,
			DeniedLicenses:  deniedLicenses,
			Reason:          fmt.Sprintf(reasonPackageDenied+" due to %d denied licenses", len(deniedLicenses)),
		}
	case len(allowedLicenses) > 0:
		// All licenses are allowed
		return PackageResult{
			Package:         *pkg,
			AllowedLicenses: allowedLicenses,
			Reason:          "all licenses allowed",
		}
	default:
		// No licenses found (shouldn't happen in this path, but just in case)
		return PackageResult{
			Package: *pkg,
			Reason:  "no licenses found",
		}
	}
}

// evaluatePackageNoLicense evaluates a package that has no licenses
func (c *Case) evaluatePackageNoLicense(pkg *Package, policy *Policy) PackageResult {
	// Check if package should be ignored
	if policy.isPackageIgnored(*pkg) {
		return PackageResult{
			Package: *pkg,
			Reason:  reasonPackageIgnored,
		}
	}

	// Check if RequireLicense is enabled
	if policy.RequireLicense {
		// Deny packages without licenses when RequireLicense is true
		return PackageResult{
			Package: *pkg,
			Reason:  reasonPackageDenied + " - no licenses found",
		}
	}

	// Allow packages without licenses when RequireLicense is false
	return PackageResult{
		Package: *pkg,
		Reason:  "package allowed - no license requirement",
	}
}

// categorizePackageResult adds the package result to the appropriate category
func (c *Case) categorizePackageResult(packageResult *PackageResult, result *EvaluationResult) {
	switch {
	case packageResult.Reason == reasonPackageIgnored:
		result.IgnoredPackages = append(result.IgnoredPackages, *packageResult)
	case len(packageResult.DeniedLicenses) > 0 || strings.HasPrefix(packageResult.Reason, reasonPackageDenied):
		result.DeniedPackages = append(result.DeniedPackages, *packageResult)
	case packageResult.Reason == "package allowed - no license requirement":
		result.AllowedPackages = append(result.AllowedPackages, *packageResult)
	default:
		result.AllowedPackages = append(result.AllowedPackages, *packageResult)
	}
}

// HasDeniedPackages returns true if there are any denied packages
func (r *EvaluationResult) HasDeniedPackages() bool {
	return len(r.DeniedPackages) > 0
}

// IsCompliant returns true if all packages are either allowed or ignored (none denied)
func (r *EvaluationResult) IsCompliant() bool {
	return len(r.DeniedPackages) == 0
}
