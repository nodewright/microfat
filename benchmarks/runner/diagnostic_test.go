package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/benchmarks/system"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const diagnosticPartial = "partial"

func TestMissingPayloadExecDoesNotAttributePhases(t *testing.T) {
	t.Parallel()
	const observed, memfd = "observed", "memfd"
	for _, tt := range []struct {
		name, mode, status, want string
		entries                  int
	}{
		{"native payload captured", nativeMode, observed, observed, 2},
		{"native helper only", nativeMode, observed, diagnosticPartial, 1},
		{"memfd payload captured", memfd, observed, observed, 3},
		{"memfd launcher only", memfd, observed, diagnosticPartial, 2},
		{"cache launcher only", "cache", observed, diagnosticPartial, 2},
		{"trace unavailable", memfd, "unavailable", "unavailable", 0},
		{"failed child", memfd, "failed", "failed", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			diagnostic := system.ExecDiagnostic{Status: tt.status, Events: make([]system.ExecEvent, tt.entries),
				Samples: []schema.ResourceSample{{Phase: "exec-stage-2", Metrics: map[string]schema.Measurement{
					"rss_bytes": schema.Measured(4096, "bytes", "exec-stage-2", "proc/status"),
				}}}}
			qualifyExecDiagnostic(&diagnostic, tt.mode)
			assert.Equal(t, tt.want, diagnostic.Status)
			assert.Len(t, diagnostic.Events, tt.entries)
			if tt.want == "partial" {
				assert.Contains(t, diagnostic.Reason, "payload exec entry was not captured")
				assert.Equal(t, "unknown-exec-stage", diagnostic.Samples[0].Phase)
				assert.Equal(t, "unknown-exec-stage", diagnostic.Samples[0].Metrics["rss_bytes"].Phase)
			} else {
				assert.Equal(t, "exec-stage-2", diagnostic.Samples[0].Phase)
			}
		})
	}
}

func TestAddPhaseMetricsSeparatesLifetimeHighWaterMarks(t *testing.T) {
	t.Parallel()
	const (
		startupPeakBytes = 64 * 1024 * 1024
		steadyRSSBytes   = 24 * 1024 * 1024
	)
	samples := []schema.ResourceSample{
		{
			Phase: "steady_state",
			Metrics: map[string]schema.Measurement{
				"rss_bytes":               schema.Measured(steadyRSSBytes, "bytes", "steady_state", "proc/status"),
				"lifetime_peak_rss_bytes": schema.Measured(startupPeakBytes, "bytes", "steady_state", "proc/status"),
				"memory.peak":             schema.Measured(startupPeakBytes, "bytes", "steady_state", "cgroup/memory.peak"),
				"memory.max_usage_in_bytes": schema.Measured(
					startupPeakBytes, "bytes", "steady_state", "cgroup/memory.max_usage_in_bytes"),
			},
		},
	}
	metrics := make(map[string]schema.Measurement)
	addPhaseMetrics(metrics, samples)

	assert.Contains(t, metrics, "steady_state_sampled_peak_rss_bytes")
	assert.NotContains(t, metrics, "steady_state_sampled_peak_lifetime_peak_rss_bytes")
	assert.NotContains(t, metrics, "steady_state_sampled_peak_memory.peak")
	assert.NotContains(t, metrics, "steady_state_sampled_peak_memory.max_usage_in_bytes")

	for _, name := range []string{"lifetime_peak_rss_bytes", "memory.peak", "memory.max_usage_in_bytes"} {
		m, ok := metrics["lifetime_high_water_"+name]
		require.True(t, ok, "expected lifetime_high_water_%s", name)
		assert.Equal(t, "lifetime", m.Phase)
		assert.Equal(t, "derived", m.Kind)
		require.NotNil(t, m.Value)
		assert.Equal(t, float64(startupPeakBytes), *m.Value)
	}
}

func TestDiagnosticsClosesHTTPConnection(t *testing.T) {
	t.Parallel()
	var sawClose bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawClose = r.Close
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"level":"v3"}`))
	}))
	defer srv.Close()

	got, err := diagnostics(context.Background(), srv.URL)
	require.NoError(t, err)
	assert.True(t, sawClose, "diagnostics must set request.Close = true so no idle keep-alive socket remains open")
	assert.Equal(t, "v3", got["level"])
}

func TestTrialAndDiagnosticCacheDirsCleanedUp(t *testing.T) {
	t.Parallel()

	t.Run("runProcessTrial_removes_trial_cache_dir_on_exit", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		missingArtifact := filepath.Join(root, "does-not-exist")
		built := &builtArtifacts{
			Artifacts: []schema.Artifact{{ID: "art-1", Path: missingArtifact}},
			Configurations: []schema.Configuration{{
				ID:         "cfg-1",
				ArtifactID: "art-1",
				Mode:       nativeMode,
				Cache:      "cold",
			}},
		}
		trial, _ := runProcessTrial(
			context.Background(),
			ExperimentConfig{DurationMS: 100, WarmupMS: 50, SampleMS: 50, PayloadBytes: 64, Iterations: 1, Concurrency: 1},
			RunOptions{},
			root,
			built,
			schema.ScheduledTrial{ID: "trial-cleanup-check", ConfigurationID: "cfg-1"},
		)
		assert.Equal(t, schema.OutcomeFailed, trial.Outcome)
		_, statErr := os.Stat(filepath.Join(root, "trial-cleanup-check-cache"))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "per-trial *-cache directory must be removed when runProcessTrial returns")
	})

	t.Run("diagnose_removes_diagnostic_cache_dirs_on_cold_and_warm_paths", func(t *testing.T) {
		t.Parallel()
		for _, cacheState := range []string{"cold", "warm"} {
			t.Run(cacheState, func(t *testing.T) {
				t.Parallel()
				diagDir := t.TempDir()
				artifactPath := filepath.Join(diagDir, "missing-target")
				trial := &schema.ProcessTrial{
					ScheduledTrial: schema.ScheduledTrial{ID: "diag-" + cacheState},
					Metrics:        make(map[string]schema.Measurement),
				}
				cleanup := trialCleanup{
					ctx:         context.Background(),
					target:      &system.Sandbox{},
					artifact:    schema.Artifact{Path: artifactPath},
					environment: []string{"MICROFAT_CACHE_DIR=/stale"},
					trial:       trial,
					files:       make(map[string][]byte),
					config:      schema.Configuration{Mode: nativeMode, Cache: cacheState, Level: "v1"},
				}
				cleanup.diagnose()
				leftover, err := filepath.Glob(filepath.Join(diagDir, "diagnostic-cache-*"))
				require.NoError(t, err)
				assert.Empty(t, leftover, "diagnostic-cache-* directory must be removed when diagnose returns")
			})
		}
	})
}
