package internal

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultConfigLocations_SystemConfigDir(t *testing.T) {
	// empty is treated the same as unset
	t.Setenv("XDG_CONFIG_DIRS", "")
	// pin XDG_CONFIG_HOME so the runner's environment cannot produce a stray etc/xdg match
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	hasEtcXDG := false
	for _, loc := range DefaultConfigLocations() {
		if strings.Contains(filepath.ToSlash(loc), "etc/xdg/grant/") {
			hasEtcXDG = true
		}
	}

	// on windows "/etc/xdg" lands at a drive root any user can create, so there must be no default there
	want := runtime.GOOS != "windows"
	if hasEtcXDG != want {
		t.Errorf("etc/xdg in default config locations = %v, want %v (GOOS=%s)", hasEtcXDG, want, runtime.GOOS)
	}
}

func TestDefaultConfigLocations_ExplicitConfigDirs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_DIRS", dir)

	want := filepath.Join(dir, "grant", "grant.yaml")
	if !slices.Contains(DefaultConfigLocations(), want) {
		t.Errorf("explicit XDG_CONFIG_DIRS entry %q missing from default config locations", want)
	}
}

func TestLoadPolicyConfig_explicitFileRejectsUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant.yaml")
	require.NoError(t, os.WriteFile(path, []byte("allow:\n  - MIT\nrequre-license: true\n"), 0o600))

	// the file was named on the command line, so a key that does nothing must fail the load rather than
	// leave the user with a policy weaker than the one they wrote
	_, err := loadPolicyConfig(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requre-license")
}

func TestLoadPolicyConfig_discoveredFileToleratesUnknownField(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "grant"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "grant", "grant.yaml"), []byte("allow:\n  - MIT\nrequre-license: true\n"), 0o600))
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_CONFIG_DIRS", "")

	// a discovered file has no other reader: dropping it over one unknown key would silently fall back to
	// the default policy, so it loads and the rest of the policy applies
	policy, err := loadPolicyConfig("")
	require.NoError(t, err)
	assert.Equal(t, []string{"MIT"}, policy.Allow)
}
