package cli

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// orderSBOM has several licenses and several component types, which is what it takes for the maps
// behind a report to hand their entries over in a different order from one run to the next
const orderSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
{"type":"library","name":"zeta","version":"1.0.0","purl":"pkg:npm/zeta@1.0.0","licenses":[{"license":{"id":"MIT"}}]},
{"type":"library","name":"alpha","version":"2.0.0","purl":"pkg:deb/alpha@2.0.0","licenses":[{"license":{"id":"Apache-2.0"}}]},
{"type":"library","name":"mu","version":"1.0.0","purl":"pkg:gem/mu@1.0.0","licenses":[{"license":{"id":"ISC"}}]},
{"type":"library","name":"alpha","version":"1.0.0","purl":"pkg:deb/alpha@1.0.0","licenses":[{"license":{"id":"Zlib"}}]},
{"type":"library","name":"kappa","version":"1.0.0","purl":"pkg:golang/kappa@1.0.0","licenses":[{"license":{"id":"MPL-2.0"}}]},
{"type":"library","name":"beta","version":"1.0.0","purl":"pkg:pypi/beta@1.0.0","licenses":[{"license":{"id":"BSD-3-Clause"}}]},
{"type":"library","name":"iota","version":"1.0.0","purl":"pkg:npm/iota@1.0.0","licenses":[{"license":{"id":"MIT"}}]},
{"type":"library","name":"omega","version":"1.0.0","purl":"pkg:rpm/omega@1.0.0","licenses":[{"license":{"id":"MIT"}}]},
{"type":"library","name":"sigma","version":"1.0.0","purl":"pkg:pypi/sigma@1.0.0","licenses":[{"license":{"id":"MIT"}}]},
{"type":"library","name":"tau","version":"1.0.0","purl":"pkg:gem/tau@1.0.0","licenses":[{"license":{"id":"MIT"}}]}
]}`

// reportPackageOrder reads the package names of the single target in a JSON report, in order
func reportPackageOrder(t *testing.T, stdout, stderr string) []string {
	t.Helper()

	var report struct {
		Run struct {
			Targets []struct {
				Evaluation struct {
					Findings struct {
						Packages []struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"packages"`
					} `json:"findings"`
				} `json:"evaluation"`
			} `json:"targets"`
		} `json:"run"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &report), "stdout: %s\nstderr: %s", stdout, stderr)
	require.Len(t, report.Run.Targets, 1)

	order := make([]string, 0, len(report.Run.Targets[0].Evaluation.Findings.Packages))
	for _, p := range report.Run.Targets[0].Evaluation.Findings.Packages {
		order = append(order, p.Name+"@"+p.Version)
	}
	return order
}

// the same SBOM and the same policy must produce byte-identical reports, so a report can be diffed
// between runs and checked into a repository
func TestReportPackageOrderDoesNotVaryBetweenRuns(t *testing.T) {
	config := writeConfig(t, "allow:\n  - MIT\n")

	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "check", args: []string{"-c", config, "-o", "json", "check", "-"}},
		{name: "list", args: []string{"-c", config, "-o", "json", "list", "-"}},
		{name: "list with a license filter", args: []string{"-c", config, "-o", "json", "list", "-", "MIT"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, _ := runGrant(t, orderSBOM, tt.args...)
			want := reportPackageOrder(t, stdout, stderr)
			require.NotEmpty(t, want, "no packages in the report")

			for i := 0; i < 10; i++ {
				stdout, stderr, _ := runGrant(t, orderSBOM, tt.args...)
				require.Equal(t, want, reportPackageOrder(t, stdout, stderr), "run %d reported a different order", i)
			}
		})
	}
}
