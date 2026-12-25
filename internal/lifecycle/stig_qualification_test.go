package lifecycle

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestDISASTIGHardenedHostQualification verifies EvaluatePrerequisites verdicts, EPERM explanation
// strings, and ParsePolicy strict/strip semantics as unit tests. It does not emulate live enforcing
// SELinux, fapolicyd, or IMA/EVM kernels.
func TestDISASTIGHardenedHostQualification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		cpuLevel     string
		memfdPassed  bool
		cachePassed  bool
		strict       bool
		wantReady    bool
		wantWarnings int
		wantErrors   int
	}{
		{
			name:        "enforcing_host_both_paths_available",
			cpuLevel:    "v3",
			memfdPassed: true,
			cachePassed: true,
			strict:      true,
			wantReady:   true,
		},
		{
			name:         "seccomp_or_selinux_memfd_eperm_cache_ok_non_strict",
			cpuLevel:     "v3",
			memfdPassed:  false,
			cachePassed:  true,
			strict:       false,
			wantReady:    true,
			wantWarnings: 1,
		},
		{
			name:        "seccomp_or_selinux_memfd_eperm_cache_ok_strict_fails",
			cpuLevel:    "v3",
			memfdPassed: false,
			cachePassed: true,
			strict:      true,
			wantReady:   false,
			wantErrors:  1,
		},
		{
			name:         "noexec_or_readonly_cache_memfd_ok_non_strict",
			cpuLevel:     "v3",
			memfdPassed:  true,
			cachePassed:  false,
			strict:       false,
			wantReady:    true,
			wantWarnings: 1,
		},
		{
			name:        "noexec_cache_and_memfd_denied_fails_closed",
			cpuLevel:    "v3",
			memfdPassed: false,
			cachePassed: false,
			strict:      false,
			wantReady:   false,
			wantErrors:  1,
		},
		{
			name:        "noexec_cache_and_memfd_denied_strict_reports_both",
			cpuLevel:    "v3",
			memfdPassed: false,
			cachePassed: false,
			strict:      true,
			wantReady:   false,
			wantErrors:  2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verdict := EvaluatePrerequisites(tc.cpuLevel, tc.memfdPassed, tc.cachePassed, tc.strict, nil)
			assert.Equal(t, tc.wantReady, verdict.Ready)
			assert.Len(t, verdict.Warnings, tc.wantWarnings)
			assert.Len(t, verdict.Errors, tc.wantErrors)
		})
	}

	t.Run("eperm_candidate_explanation_mentions_lsm_and_seccomp", func(t *testing.T) {
		t.Parallel()
		name, code, hints := ResolveCandidateExplanations(unix.EPERM)
		assert.Equal(t, "EPERM", name)
		assert.Equal(t, int(unix.EPERM), code)
		require.NotEmpty(t, hints)
		assert.Contains(t, hints[0], "LSM confinement")
		assert.Contains(t, hints[0], "seccomp")
	})

	t.Run("metadata_policy_strict_vs_strip_semantics", func(t *testing.T) {
		t.Parallel()
		strictPolicy, err := ParsePolicy("strict")
		require.NoError(t, err)
		assert.Equal(t, PolicyStrict, strictPolicy)

		stripPolicy, err := ParsePolicy("strip")
		require.NoError(t, err)
		assert.Equal(t, PolicyStrip, stripPolicy)

		_, err = ParsePolicy("ignore-ima")
		require.ErrorIs(t, err, ErrInvalidMetadataPolicy)
	})
}
