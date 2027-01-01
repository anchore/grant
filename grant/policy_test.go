package grant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadPolicy(t *testing.T) {
	tests := []struct {
		name     string
		yaml     string
		expected Policy
		wantErr  bool
	}{
		{
			name: "minimal config",
			yaml: `allow:
  - MIT
  - Apache-2.0
  - BSD-*`,
			expected: Policy{
				Allow: []string{"MIT", "Apache-2.0", "BSD-*"},
			},
		},
		{
			name: "config with ignore-packages",
			yaml: `allow:
  - MIT
  - Apache-2.0
ignore-packages:
  - github.com/mycompany/*
  - "@mycompany/*"
  - internal-*`,
			expected: Policy{
				Allow:          []string{"MIT", "Apache-2.0"},
				IgnorePackages: []string{"github.com/mycompany/*", "@mycompany/*", "internal-*"},
			},
		},
		{
			name:     "empty config",
			yaml:     ``,
			expected: Policy{},
		},
		{
			name: "only ignore-packages",
			yaml: `ignore-packages:
  - github.com/anchore/*`,
			expected: Policy{
				IgnorePackages: []string{"github.com/anchore/*"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, err := LoadPolicy([]byte(tt.yaml))
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadPolicy() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !policiesEqual(*policy, tt.expected) {
				t.Errorf("LoadPolicy() = %v, want %v", *policy, tt.expected)
			}
		})
	}
}

func TestPolicy_IsLicensePermitted(t *testing.T) {
	policy := &Policy{
		Allow: []string{"MIT", "Apache-2.0", "BSD-*", "GPL-3.0+"},
	}

	tests := []struct {
		name    string
		license string
		want    bool
	}{
		{"exact match MIT", "MIT", true},
		{"exact match Apache", "Apache-2.0", true},
		{"glob match BSD-2", "BSD-2-Clause", true},
		{"glob match BSD-3", "BSD-3-Clause", true},
		{"exact match GPL with plus", "GPL-3.0+", true},
		{"denied license GPL-2.0", "GPL-2.0", false},
		{"denied license ISC", "ISC", false},
		{"empty license", "", false},
		{"case sensitive", "mit", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := policy.IsLicensePermitted(tt.license); got != tt.want {
				t.Errorf("Policy.IsLicensePermitted(%q) = %v, want %v", tt.license, got, tt.want)
			}
		})
	}
}

func TestPolicy_IsLicensePermitted_RegexStyle(t *testing.T) {
	policy := &Policy{
		Allow: []string{"MIT.*", "Apache.*", "BSD.*", "CC0.*", "MPL.*"},
	}

	tests := []struct {
		name    string
		license string
		want    bool
	}{
		{"regex style MIT", "MIT", true},
		{"regex style MIT-0", "MIT-0", true},
		{"regex style Apache-2.0", "Apache-2.0", true},
		{"regex style Apache-1.0", "Apache-1.0", true},
		{"regex style BSD-2-Clause", "BSD-2-Clause", true},
		{"regex style BSD-3-Clause", "BSD-3-Clause", true},
		{"regex style BSD-4-Clause", "BSD-4-Clause", true},
		{"regex style CC0-1.0", "CC0-1.0", true},
		{"regex style MPL-2.0", "MPL-2.0", true},
		{"denied license GPL", "GPL-2.0", false},
		{"denied license ISC", "ISC", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := policy.IsLicensePermitted(tt.license); got != tt.want {
				t.Errorf("Policy.IsLicensePermitted(%q) = %v, want %v", tt.license, got, tt.want)
			}
		})
	}
}

func TestPolicy_IsLicensePermitted_MixedRegexStyle(t *testing.T) {
	policy := &Policy{
		Allow: []string{".*BSD.+", "GPL.+.*-only"},
	}

	tests := []struct {
		name    string
		license string
		want    bool
	}{
		{"leading .* and trailing .+ BSD-3-Clause", "BSD-3-Clause", true},
		{"leading .* and trailing .+ FreeBSD-DOC", "FreeBSD-DOC", true},
		{".+ before .* GPL-2.0-only", "GPL-2.0-only", true},
		{".+ before .* keeps the literal suffix", "GPL-2.0-or-later", false},
		{"denied license MIT", "MIT", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := policy.IsLicensePermitted(tt.license); got != tt.want {
				t.Errorf("Policy.IsLicensePermitted(%q) = %v, want %v", tt.license, got, tt.want)
			}
		})
	}
}

func TestPolicy_IsLicensePermitted_EmptyAllow(t *testing.T) {
	policy := &Policy{
		Allow: []string{},
	}

	tests := []struct {
		license string
		want    bool
	}{
		{"MIT", false},
		{"Apache-2.0", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.license, func(t *testing.T) {
			if got := policy.IsLicensePermitted(tt.license); got != tt.want {
				t.Errorf("Policy.IsLicensePermitted(%q) with empty allow = %v, want %v", tt.license, got, tt.want)
			}
		})
	}
}

func TestPolicy_IsPackageIgnored(t *testing.T) {
	policy := &Policy{
		IgnorePackages: []string{
			"github.com/mycompany/*",
			"@mycompany/*",
			"internal",
			"test-*",
			"crew",
		},
	}

	tests := []struct {
		name        string
		packageName string
		want        bool
	}{
		// Exact matches
		{"exact match internal", "internal", true},
		{"exact match crew", "crew", true},

		// Glob patterns with /*
		{"github glob match", "github.com/mycompany/repo", true},
		{"github glob match nested", "github.com/mycompany/deep/repo", true},
		{"npm scoped package match", "@mycompany/utils", true},
		{"npm scoped package nested", "@mycompany/deep/utils", true},

		// Glob patterns with *
		{"prefix match test", "test-utils", true},
		{"prefix match test-package", "test-package-name", true},

		// Non-matches
		{"similar but not matching github", "github.com/mycompany", false},
		{"different org", "github.com/other/repo", false},
		{"different npm scope", "@other/utils", false},
		{"partial prefix", "tes", false},
		{"empty package", "", false},
		{"case sensitive", "Internal", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := policy.IsPackageIgnored(tt.packageName); got != tt.want {
				t.Errorf("Policy.IsPackageIgnored(%q) = %v, want %v", tt.packageName, got, tt.want)
			}
		})
	}
}

func TestPolicy_IsPackageIgnored_EmptyIgnorePackages(t *testing.T) {
	policy := &Policy{
		IgnorePackages: []string{},
	}

	tests := []string{"github.com/mycompany/repo", "internal", "test", ""}
	for _, packageName := range tests {
		t.Run(packageName, func(t *testing.T) {
			if got := policy.IsPackageIgnored(packageName); got != false {
				t.Errorf("Policy.IsPackageIgnored(%q) with empty ignore = %v, want false", packageName, got)
			}
		})
	}
}

func policiesEqual(a, b Policy) bool {
	if !stringSlicesEqual(a.Allow, b.Allow) {
		return false
	}
	if !stringSlicesEqual(a.IgnorePackages, b.IgnorePackages) {
		return false
	}
	return true
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i, v := range a {
		if v != b[i] {
			return false
		}
	}
	return true
}

// TestPolicy_PatternSyntax pins the pattern contract documented on Policy for both allow and ignore-packages.
// These cases differ between path.Match and filepath.Match on windows, so the windows CI runner catches a regression.
func TestPolicy_PatternSyntax(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"star matches within a segment", "github.com/*/pinned", "github.com/org/pinned", true},
		{"star does not cross separator", "github.com/*/pinned", "github.com/org/nested/pinned", false},
		{"trailing star does not cross separator", "LicenseRef-*", "LicenseRef-a/b", false},
		{"backslash escapes star", `a\*`, "a*", true},
		{"escaped star is literal", `a\*`, "ab", false},
		{"malformed pattern never matches", `foo[`, "foox", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allow := &Policy{Allow: []string{tt.pattern}}
			if got := allow.IsLicensePermitted(tt.input); got != tt.want {
				t.Errorf("IsLicensePermitted(%q) with allow %q = %v, want %v", tt.input, tt.pattern, got, tt.want)
			}

			ignore := &Policy{IgnorePackages: []string{tt.pattern}}
			if got := ignore.IsPackageIgnored(tt.input); got != tt.want {
				t.Errorf("IsPackageIgnored(%q) with ignore %q = %v, want %v", tt.input, tt.pattern, got, tt.want)
			}
		})
	}
}

func TestUnknownPolicyFields(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{
			name: "no unknown fields",
			yaml: "allow:\n  - MIT\nrequire-license: true\n",
		},
		{
			name: "a mistyped key",
			yaml: "allow:\n  - MIT\nrequre-license: true\n",
			want: []string{"requre-license"},
		},
		{
			name: "unknown keys keep document order",
			yaml: "zeta: 1\nallow: [MIT]\nalpha: 2\n",
			want: []string{"zeta", "alpha"},
		},
		{
			name: "invalid yaml is left to the loader",
			yaml: "allow: [\n",
		},
		{
			name: "not a mapping",
			yaml: "- MIT\n",
		},
		{
			name: "empty document",
			yaml: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, UnknownPolicyFields([]byte(tt.yaml)))
		})
	}
}

func TestLoadPolicy_keepsKnownFieldsWhenAKeyIsUnknown(t *testing.T) {
	policy, err := LoadPolicy([]byte("allow:\n  - MIT\nrequre-license: true\n"))
	require.NoError(t, err)

	// the typo does nothing, which is why it has to be reported; the rest of the policy still applies
	assert.Equal(t, []string{"MIT"}, policy.Allow)
	assert.False(t, policy.RequireLicense)
}

func TestLoadPolicyStrict_rejectsUnknownFields(t *testing.T) {
	_, err := LoadPolicyStrict([]byte("allow:\n  - MIT\nrequre-license: true\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requre-license")
}

func TestLoadPolicyStrict_acceptsKnownFields(t *testing.T) {
	policy, err := LoadPolicyStrict([]byte("allow:\n  - MIT\nrequire-license: true\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"MIT"}, policy.Allow)
	assert.True(t, policy.RequireLicense)
}
