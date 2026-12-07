package builder_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/builder"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testMissingGoBinary = "/nonexistent/go"

func TestBuildAndPack_RelativeCLIOutputAndAbsolutePGOPaths(t *testing.T) {
	// Uses t.Chdir; keep serial.
	work := t.TempDir()
	t.Chdir(work)

	// Minimal Go module with subdirectory package ./cmd/app.
	require.NoError(t, os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/pgoapp\n\ngo 1.24\n"), 0o600))
	pkgDir := filepath.Join(work, "cmd", "app")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))

	// Stub file and subdirectory manifest configs/microfat.yaml.
	stubPath := filepath.Join(work, "stub.bin")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), 0o755))

	cfgDir := filepath.Join(work, "configs")
	require.NoError(t, os.MkdirAll(cfgDir, 0o755))
	manifestYAML := `app_name: pgoapp
target_os: linux
target_arch: amd64
package: ../cmd/app
output: manifest-default.fat
variants:
  - level: v1
`
	manifestPath := filepath.Join(cfgDir, "microfat.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestYAML), 0o600))

	m, err := builder.LoadManifest(manifestPath)
	require.NoError(t, err)

	// 1. Relative CLI OutputPath resolves against CWD, NOT configs/ (m.Dir).
	relCLIOut := "./dist/cli-out.fat"
	res, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		OutputPath:        relCLIOut,
		StubPath:          stubPath,
		SkipELFValidation: true,
	})
	require.NoError(t, err)
	assert.Equal(t, filepath.Clean(relCLIOut), res.OutputPath)
	_, statErr := os.Stat(filepath.Join(work, "dist", "cli-out.fat"))
	require.NoError(t, statErr, "relative CLI --output must be written relative to CWD")
	_, wrongErr := os.Stat(filepath.Join(cfgDir, "dist", "cli-out.fat"))
	assert.True(t, os.IsNotExist(wrongErr), "relative CLI --output must not be joined with manifest dir")

	// 2. Omitting CLI OutputPath still resolves relative m.Output against m.Dir.
	res2, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		StubPath:          stubPath,
		SkipELFValidation: true,
	})
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(cfgDir, "manifest-default.fat"), res2.OutputPath)
	_, statErr = os.Stat(filepath.Join(cfgDir, "manifest-default.fat"))
	require.NoError(t, statErr)

	// 3. Relative DefaultPGO/PGO with subdirectory m.Package and empty m.Dir absolutizes -pgo=...
	profDir := filepath.Join(work, "profiles")
	require.NoError(t, os.MkdirAll(profDir, 0o755))
	profFile := filepath.Join(profDir, "empty.pgo")
	require.NoError(t, os.WriteFile(profFile, nil, 0o600))

	argsLog := filepath.Join(work, "go-args.txt")
	fakeGo := filepath.Join(work, "fake-go.sh")
	script := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' \"$@\" > '" + argsLog + "'\n" +
		"args=()\nfor a in \"$@\"; do\n  if [[ \"$a\" == -pgo=* ]]; then args+=('-pgo=off'); else args+=(\"$a\"); fi\ndone\n" +
		"exec go \"${args[@]}\"\n"
	require.NoError(t, os.WriteFile(fakeGo, []byte(script), 0o755))

	progManifest := &builder.Manifest{
		AppName:    "pgoapp",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Package:    "./cmd/app",
		DefaultPGO: "profiles/empty.pgo",
		Output:     "prog-out.fat",
		Variants:   []builder.VariantConfig{{Level: "v1"}},
	}
	res3, err := builder.BuildAndPack(t.Context(), progManifest, builder.BuildOptions{
		StubPath:          stubPath,
		GoBinary:          fakeGo,
		SkipELFValidation: true,
	})
	require.NoError(t, err)
	pgoFlag := res3.VariantPGOApplied["v1"]
	assert.Equal(t, "-pgo="+profFile, pgoFlag, "resolved PGO path must be absolute")
	logged, err := os.ReadFile(argsLog)
	require.NoError(t, err)
	assert.Contains(t, string(logged), "-pgo="+profFile)
}

func TestBuilderUpfrontValidationAndStubProfileNormalization(t *testing.T) {
	t.Parallel()

	// CLI --stub-profile normalization matches manifest stub_profile (#697).
	stubDir := t.TempDir()
	fullStub := filepath.Join(stubDir, builder.StubBinaryFull)
	require.NoError(t, os.WriteFile(fullStub, []byte("STUB"), 0o755))
	got, err := builder.ResolveStubWithOptions(builder.ResolveStubOptions{
		CLIStub:    fullStub,
		CLIProfile: "  FULL  ",
		WarnFunc:   func(string, ...any) {},
	})
	require.NoError(t, err)
	assert.Equal(t, fullStub, got)

	cases := []struct {
		name string
		m    *builder.Manifest
	}{
		{
			name: "negative manifest dict_size",
			m: &builder.Manifest{
				AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64,
				Compression: &builder.CompressionConfig{DictSize: -100},
				Variants:    []builder.VariantConfig{{Level: "v1"}},
			},
		},
		{
			name: "oversized manifest dict_size",
			m: &builder.Manifest{
				AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64,
				Compression: &builder.CompressionConfig{DictSize: codec.MaxDictSize + 1},
				Variants:    []builder.VariantConfig{{Level: "v1"}},
			},
		},
		{
			name: "invalid manifest compression.level",
			m: &builder.Manifest{
				AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64,
				Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmZstd, Level: "bogus"},
				Variants:    []builder.VariantConfig{{Level: "v1"}},
			},
		},
		{
			name: "manifest none codec with level",
			m: &builder.Manifest{
				AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64,
				Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmNone, Level: "best"},
				Variants:    []builder.VariantConfig{{Level: "v1"}},
			},
		},
		{
			name: "foreign arch prefix in variant level",
			m: &builder.Manifest{
				AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64,
				Variants: []builder.VariantConfig{{Level: "arm64_v3"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Error(t, builder.ValidateManifest(tc.m))
		})
	}

	validManifest := &builder.Manifest{
		AppName: "a", TargetOS: testOSLinux, TargetArch: testArchAMD64, Output: "out.fat",
		Variants: []builder.VariantConfig{{Level: "v1"}},
	}
	badCases := []struct {
		name      string
		opts      builder.BuildOptions
		wantErrIs error
		wantSub   string
	}{
		{
			name:      "invalid profile",
			opts:      builder.BuildOptions{Profile: "bogus", StubPath: fullStub, GoBinary: testMissingGoBinary},
			wantErrIs: codec.ErrUnsupportedProfile,
		},
		{
			name:      "invalid compression codec",
			opts:      builder.BuildOptions{Compression: "bogus", StubPath: fullStub, GoBinary: testMissingGoBinary},
			wantErrIs: codec.ErrUnsupportedCodec,
		},
		{
			name: "invalid zstd compression level",
			opts: builder.BuildOptions{
				Compression: codec.AlgorithmZstd, CompressionLevel: "bogus",
				StubPath: fullStub, GoBinary: testMissingGoBinary,
			},
			wantErrIs: codec.ErrInvalidCompressionLevel,
		},
		{
			name:    "negative dict size",
			opts:    builder.BuildOptions{DictSize: -5, StubPath: fullStub, GoBinary: testMissingGoBinary},
			wantSub: "invalid dictionary size",
		},
		{
			name:    "oversized dict size",
			opts:    builder.BuildOptions{DictSize: codec.MaxDictSize + 1, StubPath: fullStub, GoBinary: testMissingGoBinary},
			wantSub: "invalid dictionary size",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, bErr := builder.BuildAndPack(t.Context(), validManifest, tc.opts)
			require.Error(t, bErr)
			assert.NotErrorIs(t, bErr, builder.ErrStubNotFound)
			if tc.wantErrIs != nil {
				assert.ErrorIs(t, bErr, tc.wantErrIs)
			}
			if tc.wantSub != "" {
				assert.Contains(t, bErr.Error(), tc.wantSub)
			}
		})
	}
}

func TestBuildAndPack_CLICompressionOverrideClearsManifestLevel(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/compoverride\n\ngo 1.24\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(work, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))
	stubPath := filepath.Join(work, "stub.bin")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), 0o755))

	for _, algo := range []string{codec.AlgorithmLZ4, codec.AlgorithmNone} {
		t.Run("override_zstd_standard_with_"+algo, func(t *testing.T) {
			t.Parallel()
			outPath := filepath.Join(work, "out-"+algo+".fat")
			m := &builder.Manifest{
				Dir:        work,
				AppName:    "compoverride",
				TargetOS:   testOSLinux,
				TargetArch: testArchAMD64,
				Package:    ".",
				Output:     outPath,
				Compression: &builder.CompressionConfig{
					Algorithm: codec.AlgorithmZstd,
					Level:     "standard",
				},
				Variants: []builder.VariantConfig{{Level: "v1"}},
			}
			res, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
				Compression:       algo,
				StubPath:          stubPath,
				SkipELFValidation: true,
			})
			require.NoError(t, err, "overriding manifest zstd/standard with %s must not carry over stale level", algo)
			f, err := os.Open(res.OutputPath)
			require.NoError(t, err)
			defer func() { _ = f.Close() }()
			st, err := f.Stat()
			require.NoError(t, err)
			idx, err := format.ReadTrailerAndIndex(f, st.Size())
			require.NoError(t, err)
			require.Len(t, idx.Variants, 1)
			assert.Equal(t, algo, idx.Variants[0].Compression)
		})
	}
}
