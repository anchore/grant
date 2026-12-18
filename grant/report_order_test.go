package grant

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A report must not depend on Go map iteration order. Both inputs to the merge step are maps
// (getLicenses keys packages by license, and syft enumerates its collection by package type) and
// the findings were collected into a map of their own, so a run could report the same packages in
// any order. Several licenses and several package types are needed to see it, and a single run
// passes by chance, so every assertion below is made repeatedly.
func TestReportPackageOrderIsStable(t *testing.T) {
	packages := []Package{
		{Name: "zeta", Version: "1.0.0", Type: "npm", Licenses: []License{{SPDXExpression: "MIT"}}},
		{Name: "alpha", Version: "2.0.0", Type: "deb", Licenses: []License{{SPDXExpression: "Apache-2.0"}}},
		{Name: "mu", Version: "1.0.0", Type: "gem", Licenses: []License{{SPDXExpression: "ISC"}}},
		{Name: "alpha", Version: "1.0.0", Type: "deb", Licenses: []License{{SPDXExpression: "Zlib"}}},
		{Name: "kappa", Version: "1.0.0", Type: "go-module", Licenses: []License{{SPDXExpression: "MPL-2.0"}}},
		{Name: "beta", Version: "1.0.0", Type: "python", Licenses: []License{{SPDXExpression: "BSD-3-Clause"}}},
		{Name: "omega", Version: "1.0.0", Type: "rpm", Licenses: []License{}},
		{Name: "iota", Version: "1.0.0", Type: "npm", Licenses: []License{{SPDXExpression: "MIT"}}},
	}

	// allowing MIT and ignoring one package spreads the packages over the allowed, denied and
	// ignored results, which are three separate slices the findings are built from
	policy := &Policy{Allow: []string{"MIT"}, IgnorePackages: []string{"mu"}}

	c := createCaseFromPackages(packages)

	t.Run("merged packages", func(t *testing.T) {
		want := []string{
			"alpha@1.0.0", "alpha@2.0.0", "beta@1.0.0", "iota@1.0.0",
			"kappa@1.0.0", "mu@1.0.0", "omega@1.0.0", "zeta@1.0.0",
		}
		for i := 0; i < 25; i++ {
			licensePackages, _, packagesNoLicenses, declared := c.getLicenses(false)
			merged, _ := mergeDuplicatePackages(licensePackages, packagesNoLicenses, declared)

			got := make([]string, 0, len(want))
			for _, pkg := range merged {
				got = append(got, pkg.Name+"@"+pkg.Version)
			}
			require.Equal(t, want, got, "run %d merged the packages in a different order", i)
		}
	})

	t.Run("report findings", func(t *testing.T) {
		// allowed first, then denied, then ignored, each in merge order
		want := []string{
			"iota@1.0.0", "omega@1.0.0", "zeta@1.0.0",
			"alpha@1.0.0", "alpha@2.0.0", "beta@1.0.0", "kappa@1.0.0",
			"mu@1.0.0",
		}
		for i := 0; i < 25; i++ {
			result, err := c.Evaluate(policy)
			require.NoError(t, err)

			got := make([]string, 0, len(want))
			for _, finding := range ConvertEvaluationToTarget(result, policy).Findings.Packages {
				got = append(got, finding.Name+"@"+finding.Version)
			}
			require.Equal(t, want, got, "run %d reported the packages in a different order", i)
		}
	})
}
