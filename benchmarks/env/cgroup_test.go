package env

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectorCgroupWhitespaceOnlyLimitFiles(t *testing.T) {
	t.Parallel()

	t.Run("v2_whitespace_memory_and_cpu", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeCgroupBoundaryFixture(t, root, cgroupV2ControllersFile, "cpu memory\n")
		writeCgroupBoundaryFixture(t, root, cgroupV2MemoryMaxFile, "   \n")
		writeCgroupBoundaryFixture(t, root, cgroupV2CPUMaxFile, "\t \n")

		procFile := filepath.Join(t.TempDir(), "cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("0::/\n"), 0o600))

		snap, err := NewCustomDetector(root, procFile, t.TempDir(), t.TempDir()).Detect()
		require.NoError(t, err)
		assert.Equal(t, cgroupVersionV2, snap.Host.Cgroup.Version)
		assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.MemoryMaxBytes.State)
		assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.CPUQuotaUs.State)
		assert.GreaterOrEqual(t, len(snap.Warnings), 2)
	})

	t.Run("v1_whitespace_memory_and_cpu", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeCgroupBoundaryFixture(t, root, filepath.Join("memory", cgroupV1MemoryLimitFile), "  \t\n")
		writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", cgroupV1CPUQuotaFile), "   \n")
		writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", cgroupV1CPUPeriodFile), "100000\n")

		procFile := filepath.Join(t.TempDir(), "cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("2:memory:/\n1:cpu:/\n"), 0o600))

		snap, err := NewCustomDetector(root, procFile, t.TempDir(), t.TempDir()).Detect()
		require.NoError(t, err)
		assert.Equal(t, cgroupVersionV1, snap.Host.Cgroup.Version)
		assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.MemoryMaxBytes.State)
		assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.CPUQuotaUs.State)
		assert.GreaterOrEqual(t, len(snap.Warnings), 2)
	})
}

func TestDetectorCgroupNoRootFallbackOnEscapeOrMissingSubpath(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		version string
		proc    string
	}{
		{name: "v2_dotdot_escape", version: cgroupVersionV2, proc: "0::/../escape\n"},
		{name: "v2_missing_subpath", version: cgroupVersionV2, proc: "0::/missing\n"},
		{name: "v1_dotdot_escape", version: cgroupVersionV1, proc: "2:memory:/../escape\n1:cpu:/../escape\n"},
		{name: "v1_missing_subpath", version: cgroupVersionV1, proc: "2:memory:/missing\n1:cpu:/missing\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if tc.version == cgroupVersionV2 {
				writeCgroupBoundaryFixture(t, root, cgroupV2ControllersFile, "cpu memory\n")
				writeCgroupBoundaryFixture(t, root, cgroupV2MemoryMaxFile, "1073741824\n")
				writeCgroupBoundaryFixture(t, root, cgroupV2CPUMaxFile, "200000 100000\n")
			} else {
				writeCgroupBoundaryFixture(t, root, filepath.Join("memory", cgroupV1MemoryLimitFile), "1073741824\n")
				writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", cgroupV1CPUQuotaFile), "200000\n")
				writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", cgroupV1CPUPeriodFile), "100000\n")
			}

			procFile := filepath.Join(t.TempDir(), "cgroup")
			require.NoError(t, os.WriteFile(procFile, []byte(tc.proc), 0o600))

			snap, err := NewCustomDetector(root, procFile, t.TempDir(), t.TempDir()).Detect()
			require.NoError(t, err)
			assert.Equal(t, cgroupVersionUnavailable, snap.Host.Cgroup.Version)
			assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.MemoryMaxBytes.State)
			assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.CPUQuotaUs.State)
			assert.Nil(t, snap.Host.Cgroup.CPUPeriodUs)
			assert.NotEmpty(t, snap.Warnings)
		})
	}

	t.Run("v1_missing_memory_preserves_valid_cpu_without_root_fallback", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeCgroupBoundaryFixture(t, root, filepath.Join("memory", cgroupV1MemoryLimitFile), "1073741824\n")
		writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", "app", cgroupV1CPUQuotaFile), "50000\n")
		writeCgroupBoundaryFixture(t, root, filepath.Join("cpu", "app", cgroupV1CPUPeriodFile), "100000\n")

		procFile := filepath.Join(t.TempDir(), "cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("2:memory:/missing\n1:cpu:/app\n"), 0o600))

		snap, err := NewCustomDetector(root, procFile, t.TempDir(), t.TempDir()).Detect()
		require.NoError(t, err)
		assert.Equal(t, cgroupVersionV1, snap.Host.Cgroup.Version)
		assert.Equal(t, schema.LimitStateUnavailable, snap.Host.Cgroup.MemoryMaxBytes.State)
		assert.Equal(t, schema.NewFiniteLimit(testQuota50ms), snap.Host.Cgroup.CPUQuotaUs)
		assert.NotEmpty(t, snap.Warnings)
	})
}

func TestReadTrimmedLine_WhitespaceOnly(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "ws.txt")
	require.NoError(t, os.WriteFile(path, []byte(" \t \n"), 0o600))
	_, err := readTrimmedLine(path)
	require.Error(t, err)
}
