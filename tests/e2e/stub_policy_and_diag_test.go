//go:build linux

package e2e_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFullStubUnrecognizedMetaCommandsAndMutationFlagsFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("FullStubRejectsMisspelledMetaCommandsAndBadInfoFormat", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{name: "MisspelledInfo", args: []string{"--microfat:inf"}, wantErr: "unrecognized microfat meta-command"},
			{name: "TrimWithValue", args: []string{"--microfat:trim=v3"}, wantErr: "unrecognized microfat meta-command"},
			{name: "OptimizeWithValue", args: []string{"--microfat:optimize=out"}, wantErr: "unrecognized microfat meta-command"},
			{name: "UnknownVersion", args: []string{"--microfat:version"}, wantErr: "unrecognized microfat meta-command"},
			{name: "InfoBogusFormat", args: []string{"--microfat:info=bogus"}, wantErr: "invalid --microfat:info format"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				stdout, stderr, code, err := executeFatBinary(t, goldenFatBin, nil, tc.args...)
				require.Error(t, err)
				assert.NotEqual(t, 0, code)
				assert.Empty(t, stdout, "child payload must not execute on invalid --microfat:* argv[1]")
				assert.Contains(t, stderr, tc.wantErr)
			})
		}
	})

	t.Run("FullStubRejectsUnknownMutationFlagsAndMissingEquals", func(t *testing.T) {
		t.Parallel()
		const rustFullFlagTrim = "--microfat:trim"
		workDir := t.TempDir()
		outPath := filepath.Join(workDir, "out.bin")

		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name:    "MetadataPolicyMissingEquals",
				args:    []string{rustFullFlagTrimTo, "--microfat:metadata-policy", "strip", outPath},
				wantErr: "missing value",
			},
			{
				name:    "UnknownDryRunFlag",
				args:    []string{rustFullFlagTrimTo, "--microfat:dry-run", outPath},
				wantErr: "unrecognized lifecycle option",
			},
			{
				name:    "TypoBreakHardlinkFlag",
				args:    []string{rustFullFlagTrimTo, "--microfat:break-hardlink", outPath},
				wantErr: "unrecognized lifecycle option",
			},
			{
				name:    "UnprefixedFlagBeforeTrimToTarget",
				args:    []string{rustFullFlagTrimTo, "--metadata-policy=strip", outPath},
				wantErr: "unrecognized lifecycle option",
			},
			{
				name:    "ExtraPositionalOnTrimTo",
				args:    []string{rustFullFlagTrimTo, outPath, filepath.Join(workDir, "extra.bin")},
				wantErr: "unexpected extra argument",
			},
			{
				name:    "InPlaceTrimRejectsDestinationPath",
				args:    []string{rustFullFlagTrim, outPath},
				wantErr: rustFullFlagTrimTo,
			},
			{
				name:    "InPlaceTrimRejectsUnprefixedFlag",
				args:    []string{rustFullFlagTrim, "--dry-run"},
				wantErr: "unrecognized lifecycle option",
			},
			{
				name:    "EmptyPrewarmEquals",
				args:    []string{"--microfat:prewarm="},
				wantErr: "requires a non-empty",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				subDir := t.TempDir()
				stdout, stderr, err := runCmdInDir(t, subDir, os.Environ(), goldenFatBin, tc.args...)
				require.Error(t, err)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, tc.wantErr)
				assert.NoFileExists(t, filepath.Join(subDir, "strip"), "misplaced flag value must not be created as output file")
				assert.NoFileExists(t, filepath.Join(subDir, "--metadata-policy=strip"), "unprefixed flag must not become output filename")
				assert.NoFileExists(t, outPath)
			})
		}

		// Double-dash allows writing a destination file starting with '-'.
		t.Run("DoubleDashAllowsLeadingDashOutputPath", func(t *testing.T) {
			t.Parallel()
			subDir := t.TempDir()
			stdout, stderr, err := runCmdInDir(t, subDir, os.Environ(), goldenFatBin, rustFullFlagTrimTo, "--", "-dash-out.fat")
			require.NoError(t, err, "stdout=%s stderr=%s", stdout, stderr)
			assert.FileExists(t, filepath.Join(subDir, "-dash-out.fat"))
		})
	})

	t.Run("MinimalStubReportsHintWithoutDeadScaffolding", func(t *testing.T) {
		t.Parallel()
		minFat := filepath.Join(t.TempDir(), "minimal.fat")
		require.NoError(t, packBinaryWithFormat(
			cliPath, minimalStubPath, "minimal-hint", minFat, format.FormatVersion2, goldenVariantBins,
		))
		_, stderr, code, err := executeFatBinary(t, minFat, nil, "--microfat:info")
		require.Error(t, err)
		assert.NotEqual(t, 0, code)
		assert.Contains(t, stderr, "meta-commands are disabled in minimal launcher stub profile")
		assert.Contains(t, stderr, "--stub-profile=full")
		assert.NotContains(t, stderr, "#534")
	})
}

func TestFullStubPrewarmJSONStrictUTF8AndUnicodeRoundTrip(t *testing.T) {
	t.Parallel()

	for _, fmtCase := range []struct {
		name    string
		version int
	}{
		{name: "FormatV2", version: format.FormatVersion2},
		{name: "FormatV3", version: format.FormatVersion3},
	} {
		t.Run(fmtCase.name, func(t *testing.T) {
			t.Parallel()
			bundlePath := filepath.Join(t.TempDir(), "prewarm-utf8.fat")
			require.NoError(t, packBinaryWithFormat(
				cliPath, stubPath, "prewarm-utf8", bundlePath, fmtCase.version, goldenVariantBins,
			))

			t.Run("InvalidNonUTF8CacheDirFailsClosed", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				badCache := filepath.Join(root, "cache-\xff")
				require.NoError(t, os.Mkdir(badCache, privateDirPerm))

				env := []string{
					"PATH=" + os.Getenv("PATH"),
					"HOME=" + root,
					"TMPDIR=" + root,
					"MICROFAT_CACHE_DIR=" + badCache,
				}
				stdout, stderr, err := runCmdInDir(t, root, env, bundlePath, "--microfat:prewarm=all,json")
				require.Error(t, err, "non-UTF-8 cache_dir must exit nonzero in JSON mode")
				assert.Empty(t, stdout, "invalid UTF-8 JSON must never be written to stdout")
				assert.Contains(t, stderr, "/cache_dir")

				// Non-existent non-UTF-8 cache_dir must fail closed WITHOUT creating the directory on disk.
				missingBadCache := filepath.Join(root, "missing-cache-\xff")
				envMissing := []string{
					"PATH=" + os.Getenv("PATH"),
					"HOME=" + root,
					"TMPDIR=" + root,
					"MICROFAT_CACHE_DIR=" + missingBadCache,
				}
				stdout2, stderr2, err2 := runCmdInDir(t, root, envMissing, bundlePath, "--microfat:prewarm=all,json")
				require.Error(t, err2)
				assert.Empty(t, stdout2)
				assert.Contains(t, stderr2, "/cache_dir")
				assert.NoDirExists(t, missingBadCache, "failed JSON prewarm must not create non-UTF-8 cache dir")
			})

			t.Run("UnicodeAndJSONEscapesRoundTripStrictly", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				uniCache := filepath.Join(root, `cache-日本語-"q"\slash`)
				require.NoError(t, os.Mkdir(uniCache, privateDirPerm))

				env := []string{
					"PATH=" + os.Getenv("PATH"),
					"HOME=" + root,
					"TMPDIR=" + root,
					"MICROFAT_CACHE_DIR=" + uniCache,
				}
				stdout, stderr, err := runCmdInDir(t, root, env, bundlePath, "--microfat:prewarm=all,json")
				require.NoError(t, err, "stdout=%s stderr=%s", stdout, stderr)
				require.True(t, utf8.ValidString(stdout), "stdout must be valid UTF-8")

				var decoded struct {
					CacheDir string `json:"cache_dir"`
					Results  []struct {
						CachedPath string `json:"cached_path"`
						Valid      bool   `json:"valid"`
					} `json:"results"`
				}
				require.NoError(t, json.Unmarshal([]byte(stdout), &decoded), "raw=%s", stdout)
				assert.Equal(t, uniCache, decoded.CacheDir)
				require.NotEmpty(t, decoded.Results)
				for _, r := range decoded.Results {
					assert.True(t, r.Valid)
					assert.Equal(t, uniCache, filepath.Dir(r.CachedPath))
				}
			})
		})
	}
}

func TestARM64DisableVariantsHonorsNinthAndAllSixteenRanks(t *testing.T) {
	t.Parallel()

	qemuPath := ""
	if runtime.GOARCH != archARM64 {
		for _, candidate := range []string{"qemu-aarch64", "qemu-aarch64-static"} {
			if p, err := exec.LookPath(candidate); err == nil {
				qemuPath = p
				break
			}
		}
		if qemuPath == "" {
			t.Skip("arm64 host or qemu-aarch64 required for ARM64 launcher test")
		}
	}

	dir := t.TempDir()
	armStub := filepath.Join(dir, "microfat-stub-arm64")
	require.NoError(t, testutil.BuildRustStub(e2eRepoRoot, archARM64, "full", armStub))

	armPayload := filepath.Join(dir, "golden-arm64-v8.0")
	require.NoError(t, compileBinary(goldenAppPkg, armPayload, []string{"GOOS=linux", "GOARCH=" + archARM64, "GOARM64=v8.0"}))

	armBundle := filepath.Join(dir, "arm64-v8.0.fat")
	packCmd := exec.Command(
		cliPath, "pack",
		"--arch", archARM64,
		"--stub", armStub,
		"--name", "arm64-disable-test",
		"-o", armBundle,
		"-v", "v8.0="+armPayload,
	)
	packOut, packErr := packCmd.CombinedOutput()
	require.NoError(t, packErr, string(packOut))

	runArmInfo := func(t *testing.T, disableEnv string) (string, string) {
		t.Helper()
		var cmd *exec.Cmd
		if qemuPath != "" {
			cmd = exec.Command(qemuPath, armBundle, "--microfat:info", "--json")
		} else {
			cmd = exec.Command(armBundle, "--microfat:info", "--json")
		}
		ambient := os.Environ()
		env := make([]string, 0, len(ambient)+1)
		for _, kv := range ambient {
			if strings.HasPrefix(kv, "MICROFAT_DISABLE_VARIANTS=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "MICROFAT_DISABLE_VARIANTS="+disableEnv)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "disable=%q out=%s", disableEnv, out)

		var info struct {
			SelectedVariant string `json:"selected_variant"`
			SelectionError  string `json:"selection_error"`
		}
		require.NoError(t, json.Unmarshal(out, &info), "raw=%s", out)
		return info.SelectedVariant, info.SelectionError
	}

	selControl, errControl := runArmInfo(t, "")
	assert.Equal(t, "v8.0", selControl)
	assert.Empty(t, errControl)

	for _, disableList := range []string{
		"v8.1,v8.2,v8.3,v8.4,v8.5,v8.6,v8.7,v8.8,v8.0",
		"v8.0,v8.1,v8.2,v8.3,v8.4,v8.5,v8.6,v8.7,v8.8",
		"v8.1,v8.2,v8.3,v8.4,v8.5,v8.6,v8.7,v8.8,v8.9,v9.0,v9.1,v9.2,v9.3,v9.4,v9.5,v8.0",
	} {
		sel, selErr := runArmInfo(t, disableList)
		assert.Empty(t, sel, "v8.0 must not be selected when disabled in %q", disableList)
		assert.NotEmpty(t, selErr, "selection_error must be reported when sole tier is disabled in %q", disableList)
	}
}
