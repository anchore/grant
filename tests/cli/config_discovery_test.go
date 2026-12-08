package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const gplSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"type":"library","name":"gpl-pkg","version":"1.0.0","licenses":[{"license":{"id":"GPL-3.0-only"}}]}]}`

// A discovered config file that cannot be parsed is skipped in favor of the next
// location, here a home config that allows everything. The skip must be visible,
// since the project's own policy is not the one being applied.
func TestCheckCmdWarnsOnSkippedInvalidConfig(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	home := filepath.Join(root, "home")
	require.NoError(t, os.MkdirAll(project, 0o750))
	require.NoError(t, os.MkdirAll(home, 0o750))

	// allow must be a list, so this file fails to load
	require.NoError(t, os.WriteFile(filepath.Join(project, ".grant.yaml"), []byte("allow: MIT\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".grant.yaml"), []byte("allow:\n  - \"*\"\nrequire-license: false\n"), 0o600))

	env := []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_CONFIG_DIRS=" + filepath.Join(root, "xdg"),
	}
	stdout, stderr, exitCode := runGrantIn(t, project, env, gplSBOM, "check", "-")

	for _, a := range []traitAssertion{
		assertInOutput("skipping invalid config file .grant.yaml"),
		assertInOutput("cannot unmarshal"),
		assertSuccessfulReturnCode,
	} {
		a(t, stdout, stderr, exitCode)
	}
}
