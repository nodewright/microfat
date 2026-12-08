package runtimeinit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/cgroup"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyTuningPlan_RetainedExhaustionCallsSetMemoryLimitZero(t *testing.T) {
	origSetMem := setMemoryLimitFunc
	origGetenv := getenvFunc
	origStderr := stderrWriter
	t.Cleanup(func() {
		setMemoryLimitFunc = origSetMem
		getenvFunc = origGetenv
		stderrWriter = origStderr
	})

	var called bool
	var appliedBytes int64 = -1
	setMemoryLimitFunc = func(limit int64) int64 {
		called = true
		appliedBytes = limit
		return limit
	}
	getenvFunc = func(k string) string {
		if k == format.EnvLog {
			return envValLogJSON
		}
		return ""
	}

	limits := cgroup.Limits{
		MemoryLimitBytes:        64 << 20,
		RetainedExecutableBytes: 64 << 20,
	}
	plan := cgroup.ResolveTuningPlan(limits, "", cgroup.DefaultMemoryRatio, cgroup.DefaultMinHeadroomBytes)
	require.Equal(t, "0B", plan.GOMEMLIMITStr)

	var res Result
	applyTuningPlan(plan, ProfileDefault, 0, false, &res)
	assert.True(t, called, "debug.SetMemoryLimit(0) must be called when retained executable exhausts ceiling")
	assert.Equal(t, int64(0), appliedBytes)
	assert.True(t, res.MemLimitApplied)
	assert.Equal(t, int64(0), res.GOMEMLIMIT)

	var logBuf bytes.Buffer
	stderrWriter = &logBuf
	logResult(&config{}, res, plan.GOMEMLIMITStr)
	var telem Telemetry
	jsonLine := strings.TrimPrefix(strings.TrimSpace(logBuf.String()), "[microfat] ")
	require.NoError(t, json.Unmarshal([]byte(jsonLine), &telem))
	assert.Equal(t, "0B", telem.GOMEMLIMIT)
	assert.True(t, telem.MemLimitApplied)

	// Dry-run mode with 0B planned budget must also emit "gomemlimit": "0B" in JSON telemetry.
	logBuf.Reset()
	dryRes := Result{DryRun: true}
	applyTuningPlan(plan, ProfileDefault, 0, true, &dryRes)
	assert.False(t, dryRes.MemLimitApplied)
	assert.Equal(t, int64(0), dryRes.GOMEMLIMIT)
	logResult(&config{dryRun: true}, dryRes, plan.GOMEMLIMITStr)
	var dryTelem Telemetry
	dryJSON := strings.TrimPrefix(strings.TrimSpace(logBuf.String()), "[microfat] ")
	require.NoError(t, json.Unmarshal([]byte(dryJSON), &dryTelem))
	assert.Equal(t, "0B", dryTelem.GOMEMLIMIT)
	assert.True(t, dryTelem.DryRun)
	assert.False(t, dryTelem.MemLimitApplied)
}
