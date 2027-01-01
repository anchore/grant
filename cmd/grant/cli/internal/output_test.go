package internal

import (
	"bytes"
	"encoding/csv"
	"testing"

	"github.com/anchore/grant/grant"
)

func TestWriteCSV(t *testing.T) {
	result := &grant.RunResponse{Run: grant.RunDetails{Targets: []grant.TargetResult{{
		Source: grant.SourceInfo{Ref: "sbom.spdx.json"},
		Evaluation: grant.TargetEvaluation{Findings: grant.EvaluationFindings{Packages: []grant.PackageFinding{
			{
				Name: "example,inc", Type: "npm", Version: "1.0.0", Decision: grant.DecisionDeny,
				Licenses:  []grant.LicenseDetail{{ID: "MIT"}, {ID: "Apache-2.0"}},
				Locations: []string{"/app/package.json"},
			},
			{Name: "unlicensed", Type: "npm", Version: "2.0.0", Decision: grant.DecisionDeny},
		}}},
	}}}}

	var buf bytes.Buffer
	if err := writeCSV(&buf, result); err != nil {
		t.Fatalf("writeCSV: %v", err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected header + 2 rows, got %d: %v", len(rows), rows)
	}
	if rows[1][1] != "example,inc" || rows[1][6] != "MIT;Apache-2.0" {
		t.Errorf("unexpected first row: %v", rows[1])
	}
	if rows[2][6] != "" {
		t.Errorf("unlicensed package should have empty licenses, got %q", rows[2][6])
	}
}
