package pack

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackVerifyOutput_SuccessAndAtomicDriftFailure(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	sameDeps := zlibCompress(t, []byte(`{"packages":[
		{"name":"svc","version":"1.0.0","root":true},
		{"name":"libc","version":"0.2.192"}
	]}`))
	otherDeps := zlibCompress(t, []byte(`{"packages":[
		{"name":"svc","version":"1.0.0","root":true},
		{"name":"libc","version":"0.2.190"}
	]}`))

	v1Same := filepath.Join(work, "v1-same")
	v3Same := filepath.Join(work, "v3-same")
	v3Diff := filepath.Join(work, "v3-diff")
	require.NoError(t, os.WriteFile(v1Same, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: sameDeps}), 0o755))
	require.NoError(t, os.WriteFile(v3Same, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: sameDeps}), 0o755))
	require.NoError(t, os.WriteFile(v3Diff, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: otherDeps}), 0o755))

	for _, tc := range []struct {
		name           string
		fmtVer         int
		dictProfitable bool
	}{
		{"format_v2", format.FormatVersion2, false},
		{"format_v2_dict_profitable", format.FormatVersion2, true},
		{"format_v3", format.FormatVersion3, false},
	} {
		t.Run(tc.name+"/pass", func(t *testing.T) {
			t.Parallel()
			outDir := t.TempDir()
			outPath := filepath.Join(outDir, "app")
			var gotReport *PostPackVerifyReport
			opts := DefaultOptions()
			opts.StubPath = stubPath
			opts.OutputPath = outPath
			opts.TargetOS = testOSLinux
			opts.TargetArch = testArchAMD64
			opts.FormatVersion = tc.fmtVer
			opts.Compression = codec.AlgorithmZstd
			opts.DictProfitable = tc.dictProfitable
			opts.SkipELFValidation = true
			opts.VerifyOutput = true
			opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
			opts.Variants = map[string]string{"v1": v1Same, "v3": v3Same}

			_, err := Pack(opts)
			require.NoError(t, err)
			require.NotNil(t, gotReport)
			assert.Len(t, gotReport.Results, 2)
			assert.False(t, gotReport.BuildInfo.HasDrift)
		})

		t.Run(tc.name+"/drift_leaves_existing_output_untouched", func(t *testing.T) {
			t.Parallel()
			outDir := t.TempDir()
			outPath := filepath.Join(outDir, "app")
			sentinel := []byte("existing-good-release-binary")
			require.NoError(t, os.WriteFile(outPath, sentinel, 0o755))

			var gotReport *PostPackVerifyReport
			opts := DefaultOptions()
			opts.StubPath = stubPath
			opts.OutputPath = outPath
			opts.TargetOS = testOSLinux
			opts.TargetArch = testArchAMD64
			opts.FormatVersion = tc.fmtVer
			opts.Compression = codec.AlgorithmZstd
			opts.DictProfitable = tc.dictProfitable
			opts.SkipELFValidation = true
			opts.VerifyOutput = true
			opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
			opts.Variants = map[string]string{"v1": v1Same, "v3": v3Diff}

			_, err := Pack(opts)
			require.ErrorIs(t, err, ErrPostPackVerificationFailed)
			assert.ErrorContains(t, err, "pkg:cargo/libc")
			require.NotNil(t, gotReport)
			assert.True(t, gotReport.BuildInfo.HasDrift)

			after, readErr := os.ReadFile(outPath)
			require.NoError(t, readErr)
			assert.Equal(t, sentinel, after)

			entries, dirErr := os.ReadDir(outDir)
			require.NoError(t, dirErr)
			assert.Len(t, entries, 1, "staged temp file must be cleaned up on verify failure")
		})
	}
}

func TestVerifyStagedArtifact_IntegrityAndDriftSummary(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))
	v1Path := filepath.Join(work, "v1")
	require.NoError(t, os.WriteFile(v1Path, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{}), 0o755))

	outPath := filepath.Join(work, "fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": v1Path}
	idx, err := Pack(opts)
	require.NoError(t, err)

	// Corrupt a byte inside the embedded uncompressed variant payload.
	corruptBytes, err := os.ReadFile(outPath)
	require.NoError(t, err)
	corruptBytes[idx.Variants[0].Offset] ^= 0xff
	corruptPath := filepath.Join(work, "corrupt")
	require.NoError(t, os.WriteFile(corruptPath, corruptBytes, 0o600))

	cf, err := os.Open(corruptPath)
	require.NoError(t, err)
	rep, err := verifyStagedArtifact(cf)
	_ = cf.Close()
	require.ErrorIs(t, err, ErrPostPackVerificationFailed)
	assert.ErrorContains(t, err, "failed integrity check")
	require.NotNil(t, rep)

	// Closed file fails Sync.
	_, err = verifyStagedArtifact(cf)
	require.ErrorIs(t, err, ErrPostPackVerificationFailed)

	// Invalid trailer fails VerifyBinary.
	junkPath := filepath.Join(work, "junk")
	require.NoError(t, os.WriteFile(junkPath, []byte("not-a-fat-binary"), 0o600))
	jf, err := os.Open(junkPath)
	require.NoError(t, err)
	defer func() { _ = jf.Close() }()
	_, err = verifyStagedArtifact(jf)
	require.ErrorIs(t, err, ErrPostPackVerificationFailed)

	summary := formatPostVerifyDriftSummary([]DependencyDrift{
		{Path: "a"}, {Path: "b"}, {Path: "c"}, {Path: "d"}, {Path: "e"}, {Path: "f"},
	})
	assert.Equal(t, "a, b, c, d, e, +1 more", summary)

	require.ErrorContains(t, finalizeVerifiedOutputFile(nil, "", nil), "output options cannot be nil")
}

func TestV3StreamPackerVerifyOutput_PassAndAtomicDriftFailure(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	sameDeps := zlibCompress(t, []byte(`{"packages":[
		{"name":"svc","version":"1.0.0","root":true},
		{"name":"libc","version":"0.2.192"}
	]}`))
	otherDeps := zlibCompress(t, []byte(`{"packages":[
		{"name":"svc","version":"1.0.0","root":true},
		{"name":"libc","version":"0.2.190"}
	]}`))

	v1Same := filepath.Join(work, "v1-same")
	v3Same := filepath.Join(work, "v3-same")
	v3Diff := filepath.Join(work, "v3-diff")
	require.NoError(t, os.WriteFile(v1Same, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: sameDeps}), 0o755))
	require.NoError(t, os.WriteFile(v3Same, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: sameDeps}), 0o755))
	require.NoError(t, os.WriteFile(v3Diff, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: otherDeps}), 0o755))

	t.Run("pass", func(t *testing.T) {
		t.Parallel()
		outPath := filepath.Join(t.TempDir(), "app-v3")
		var gotReport *PostPackVerifyReport
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = format.FormatVersion3
		opts.Compression = codec.AlgorithmZstd
		opts.SkipELFValidation = true
		opts.VerifyOutput = true
		opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
		opts.Variants = map[string]string{"v1": v1Same, "v3": v3Same}

		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()
		require.NoError(t, sp.AddVariant(t.Context(), "v1", v1Same))
		require.NoError(t, sp.AddVariant(t.Context(), "v3", v3Same))
		_, err = sp.Finish(t.Context())
		require.NoError(t, err)
		require.NotNil(t, gotReport)
		assert.Len(t, gotReport.Results, 2)
		assert.False(t, gotReport.BuildInfo.HasDrift)
	})

	t.Run("drift_leaves_existing_output_untouched", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()
		outPath := filepath.Join(outDir, "app-v3")
		sentinel := []byte("existing-v3-binary")
		require.NoError(t, os.WriteFile(outPath, sentinel, 0o755))

		var gotReport *PostPackVerifyReport
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = format.FormatVersion3
		opts.Compression = codec.AlgorithmZstd
		opts.SkipELFValidation = true
		opts.VerifyOutput = true
		opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
		opts.Variants = map[string]string{"v1": v1Same, "v3": v3Diff}

		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()
		require.NoError(t, sp.AddVariant(t.Context(), "v1", v1Same))
		require.NoError(t, sp.AddVariant(t.Context(), "v3", v3Diff))
		_, err = sp.Finish(t.Context())
		require.ErrorIs(t, err, ErrPostPackVerificationFailed)
		assert.ErrorContains(t, err, "pkg:cargo/libc")
		require.NotNil(t, gotReport)
		assert.True(t, gotReport.BuildInfo.HasDrift)

		after, readErr := os.ReadFile(outPath)
		require.NoError(t, readErr)
		assert.Equal(t, sentinel, after)
		entries, dirErr := os.ReadDir(outDir)
		require.NoError(t, dirErr)
		assert.Len(t, entries, 1)
	})
}

func TestVerifyStagedArtifact_MetadataErrorsAndAsymmetry(t *testing.T) {
	t.Parallel()

	t.Run("corrupt_rust_deps_and_fdo_metadata_fail_closed", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath := filepath.Join(work, "rust-stub")
		require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

		badDepPath := filepath.Join(work, "bad-dep")
		require.NoError(t, os.WriteFile(badDepPath, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{
			depV0Raw: []byte("not-zlib"),
		}), 0o755))

		badFDOPath := filepath.Join(work, "bad-fdo")
		require.NoError(t, os.WriteFile(badFDOPath, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{
			fdoInSection: []byte("{bad-json"),
		}), 0o755))

		for _, tc := range []struct {
			name    string
			varPath string
			wantMsg string
		}{
			{name: "rust_deps_error", varPath: badDepPath, wantMsg: "unreadable Rust dependency metadata"},
			{name: "fdo_package_error", varPath: badFDOPath, wantMsg: "unreadable FDO packaging metadata"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				outDir := t.TempDir()
				outPath := filepath.Join(outDir, "app")
				sentinel := []byte("keep-release")
				require.NoError(t, os.WriteFile(outPath, sentinel, 0o755))

				var gotReport *PostPackVerifyReport
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = outPath
				opts.TargetOS = testOSLinux
				opts.TargetArch = testArchAMD64
				opts.Compression = codec.AlgorithmNone
				opts.SkipELFValidation = true
				opts.VerifyOutput = true
				opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
				opts.Variants = map[string]string{"v1": tc.varPath}

				_, err := Pack(opts)
				require.ErrorIs(t, err, ErrPostPackVerificationFailed)
				assert.ErrorContains(t, err, tc.wantMsg)
				require.NotNil(t, gotReport)

				after, readErr := os.ReadFile(outPath)
				require.NoError(t, readErr)
				assert.Equal(t, sentinel, after)
			})
		}
	})

	t.Run("asymmetric_go_buildinfo_and_rust_deps_fail_closed", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath := filepath.Join(work, "rust-stub")
		require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

		goVarPath, _ := testutil.WriteTinyGoBinary(t, work, "tiny-go-elf")
		rustVarPath := filepath.Join(work, "rust-var")
		require.NoError(t, os.WriteFile(rustVarPath, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{
			depV0Raw: zlibCompress(t, []byte(`{"packages":[{"name":"app","version":"1.0.0","root":true}]}`)),
		}), 0o755))
		plainVarPath := filepath.Join(work, "plain-var")
		require.NoError(t, os.WriteFile(plainVarPath, buildSyntheticRustVariantELF(t, syntheticRustELFOpts{}), 0o755))

		for _, tc := range []struct {
			name    string
			v1      string
			v3      string
			wantMsg string
		}{
			{
				name:    "asymmetric_go_buildinfo",
				v1:      goVarPath,
				v3:      plainVarPath,
				wantMsg: "asymmetric Go buildinfo across variants",
			},
			{
				name:    "asymmetric_rust_deps",
				v1:      rustVarPath,
				v3:      plainVarPath,
				wantMsg: "asymmetric Rust dependency metadata across variants",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				outDir := t.TempDir()
				outPath := filepath.Join(outDir, "app")
				var gotReport *PostPackVerifyReport
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = outPath
				opts.TargetOS = testOSLinux
				opts.TargetArch = testArchAMD64
				opts.Compression = codec.AlgorithmNone
				opts.SkipELFValidation = true
				opts.VerifyOutput = true
				opts.VerifyReportCallback = func(rep *PostPackVerifyReport) { gotReport = rep }
				opts.Variants = map[string]string{"v1": tc.v1, "v3": tc.v3}

				_, err := Pack(opts)
				require.ErrorIs(t, err, ErrPostPackVerificationFailed)
				assert.ErrorContains(t, err, tc.wantMsg)
				require.NotNil(t, gotReport)
				_, statErr := os.Stat(outPath)
				assert.ErrorIs(t, statErr, os.ErrNotExist)
			})
		}
	})
}
