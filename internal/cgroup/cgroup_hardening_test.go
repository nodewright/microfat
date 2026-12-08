package cgroup

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveTuningPlan_RetainedExhaustionEmitsZeroGOMEMLIMIT(t *testing.T) {
	t.Parallel()

	t.Run("DefaultProfileEmits0B", func(t *testing.T) {
		t.Parallel()
		limits := Limits{
			MemoryLimitBytes:        64 << 20,
			RetainedExecutableBytes: 64 << 20,
		}
		plan := ResolveTuningPlan(limits, "", DefaultMemoryRatio, DefaultMinHeadroomBytes)
		assert.Equal(t, int64(0), plan.GOMEMLIMITBytes)
		assert.Equal(t, "0B", plan.GOMEMLIMITStr)
		assert.Equal(t, LimitConstraintMax, plan.ConstrainingLimit)
	})

	t.Run("HighConstrainingExhaustedEmits0BWithHighConstraint", func(t *testing.T) {
		t.Parallel()
		limits := Limits{
			MemoryLimitBytes:        128 << 20,
			MemoryHighBytes:         32 << 20,
			MemoryLimitFinite:       true,
			MemoryHighFinite:        true,
			RetainedExecutableBytes: 40 << 20,
		}
		plan := ResolveTuningPlan(limits, "", DefaultMemoryRatio, DefaultMinHeadroomBytes)
		assert.Equal(t, int64(0), plan.GOMEMLIMITBytes)
		assert.Equal(t, "0B", plan.GOMEMLIMITStr)
		assert.Equal(t, LimitConstraintHigh, plan.ConstrainingLimit)
	})

	t.Run("BatchETLKeepsGOGCOffSuppressedWhenExhausted", func(t *testing.T) {
		t.Parallel()
		limits := Limits{
			MemoryLimitBytes:        64 << 20,
			RetainedExecutableBytes: 64 << 20,
		}
		plan := ResolveTuningPlanWithProfile(
			limits, "", DefaultMemoryRatio, DefaultMinHeadroomBytes, GCProfileBatchETL, 0,
		)
		assert.Equal(t, "0B", plan.GOMEMLIMITStr)
		assert.Equal(t, int64(0), plan.GOMEMLIMITBytes)
		assert.False(t, plan.GOGCApplied)
		assert.Empty(t, plan.GOGCStr)
		assert.NotEmpty(t, plan.GOGCSkippedReason)
	})

	t.Run("TinyPositiveBudgetFlooringToZeroEmits0B", func(t *testing.T) {
		t.Parallel()
		limits := Limits{
			MemoryLimitBytes:  1,
			MemoryLimitFinite: true,
		}
		plan := ResolveTuningPlan(limits, "", DefaultMemoryRatio, DefaultMinHeadroomBytes)
		assert.Equal(t, int64(0), plan.GOMEMLIMITBytes)
		assert.Equal(t, "0B", plan.GOMEMLIMITStr)
		assert.Equal(t, LimitConstraintMax, plan.ConstrainingLimit)
	})

	t.Run("LegacyEffectiveOnlyLimitsDefaultsConstrainingToMax", func(t *testing.T) {
		t.Parallel()
		limits := Limits{
			EffectiveMemoryLimitBytes: 128 << 20,
		}
		plan := ResolveTuningPlan(limits, "", DefaultMemoryRatio, DefaultMinHeadroomBytes)
		assert.Positive(t, plan.GOMEMLIMITBytes)
		assert.Equal(t, LimitConstraintMax, plan.ConstrainingLimit)
	})
}

func TestReadCgroupV2CPU_StrictIntegerParsingAndParentPreservation(t *testing.T) {
	t.Parallel()

	invalidPayloads := []struct {
		name    string
		content string
	}{
		{name: "NaNQuota", content: "NaN 100000\n"},
		{name: "InfQuota", content: "Inf 100000\n"},
		{name: "InfPeriod", content: "100000 Inf\n"},
		{name: "MaxNaNPeriod", content: "max NaN\n"},
		{name: "MaxInfPeriod", content: "max +Inf\n"},
		{name: "DecimalQuota", content: "100000.5 100000\n"},
		{name: "ScientificQuota", content: "1e5 100000\n"},
		{name: "ZeroQuota", content: "0 100000\n"},
		{name: "NegativeQuota", content: "-100 100000\n"},
		{name: "ZeroPeriod", content: "100000 0\n"},
	}

	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			child := filepath.Join(root, "child")
			require.NoError(t, os.MkdirAll(child, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(root, "cpu.max"), []byte("200000 100000\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(child, "cpu.max"), []byte(tc.content), 0o600))
			procFile := filepath.Join(root, "proc_cgroup")
			require.NoError(t, os.WriteFile(procFile, []byte("0::/child\n"), 0o600))

			_, err := ReadLimitsCustom(root, procFile)
			require.ErrorIs(t, err, ErrCgroupLimitCorrupted)
		})
	}

	t.Run("ValidParentQuotaPreservedWhenChildUnlimited", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		child := filepath.Join(root, "child")
		require.NoError(t, os.MkdirAll(child, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "cpu.max"), []byte("200000 100000\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(child, "cpu.max"), []byte("max 100000\n"), 0o600))
		procFile := filepath.Join(root, "proc_cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("0::/child\n"), 0o600))

		limits, err := ReadLimitsCustom(root, procFile)
		require.NoError(t, err)
		assert.InDelta(t, 2.0, limits.CPUQuota, 1e-9)
		assert.Equal(t, 2, limits.CPUs)
	})
}

func TestReadCgroupV1CPU_StrictIntegerAndMissingPeriodFailsClosed(t *testing.T) {
	t.Parallel()

	t.Run("MissingPeriodWithFiniteQuotaFailsClosed", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		cpuDir := filepath.Join(root, "cpu", "app")
		require.NoError(t, os.MkdirAll(cpuDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, "cpu", "cpu.cfs_quota_us"), []byte("-1\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "cpu", "cpu.cfs_period_us"), []byte("100000\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(cpuDir, "cpu.cfs_quota_us"), []byte("200000\n"), 0o600))
		procFile := filepath.Join(root, "proc_cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("2:cpu:/app\n"), 0o600))

		_, err := ReadLimitsCustom(root, procFile)
		require.ErrorIs(t, err, ErrCgroupLimitCorrupted)
	})

	for _, tc := range []struct {
		name   string
		quota  string
		period string
	}{
		{name: "NaNQuota", quota: "NaN\n", period: "100000\n"},
		{name: "InfPeriod", quota: "100000\n", period: "Inf\n"},
		{name: "DecimalQuota", quota: "100000.5\n", period: "100000\n"},
		{name: "UnlimitedWithNaNPeriod", quota: "-1\n", period: "NaN\n"},
		{name: "UnlimitedWithEmptyPeriodFile", quota: "-1\n", period: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			cpuDir := filepath.Join(root, "cpu", "app")
			require.NoError(t, os.MkdirAll(cpuDir, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, "cpu", "cpu.cfs_quota_us"), []byte("-1\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(root, "cpu", "cpu.cfs_period_us"), []byte("100000\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(cpuDir, "cpu.cfs_quota_us"), []byte(tc.quota), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(cpuDir, "cpu.cfs_period_us"), []byte(tc.period), 0o600))
			procFile := filepath.Join(root, "proc_cgroup")
			require.NoError(t, os.WriteFile(procFile, []byte("2:cpu:/app\n"), 0o600))

			_, err := ReadLimitsCustom(root, procFile)
			require.ErrorIs(t, err, ErrCgroupLimitCorrupted)
		})
	}
}

func TestCalculateGOMAXPROCSAndUnlimitedThresholdRetainedSafety(t *testing.T) {
	t.Parallel()

	// Extreme valid int64 CPU quota (MaxInt64/1 -> float64 rounds up to 2^63) must saturate, never wrap negative.
	cpus, ok := CalculateGOMAXPROCS(float64(math.MaxInt64))
	require.True(t, ok)
	assert.Equal(t, math.MaxInt, cpus)

	// Cgroup v2 limit at UNLIMITED_CGROUP_V1_THRESHOLD (1 PiB) with memfd retained bytes must remain unlimited.
	plan := ResolveTuningPlanWithProfile(
		Limits{
			CgroupVersion:           VersionV2,
			MemoryLimitBytes:        UnlimitedCgroupV1MemoryThreshold,
			MemoryLimitFinite:       true,
			RetainedExecutableBytes: 32 << 20,
		},
		"",
		DefaultMemoryRatio,
		DefaultMinHeadroomBytes,
		GCProfileDefault,
		0,
	)
	assert.Empty(t, plan.GOMEMLIMITStr)
	assert.Zero(t, plan.GOMEMLIMITBytes)
}
