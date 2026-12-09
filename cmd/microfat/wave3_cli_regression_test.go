package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/nodewright/microfat/internal/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sha256FileHex(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestExtractAndSBOMRejectInputOverwriteAliases(t *testing.T) {
	t.Parallel()

	const (
		cmdExtract = "extract"
		cmdSBOM    = "sbom"
	)

	for _, fmtVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		t.Run("format-v"+string(rune('0'+fmtVer)), func(t *testing.T) {
			t.Parallel()
			work := t.TempDir()
			fatPath, _, _, exeBytes := packSupplyChainFixture(t, work, fmtVer)
			origHash := sha256FileHex(t, fatPath)

			subDir := filepath.Join(work, "sub")
			require.NoError(t, os.MkdirAll(subDir, 0o755))
			equivPath := filepath.Join(subDir, "..", filepath.Base(fatPath))
			symlinkPath := filepath.Join(work, "alias-sym.fat")
			require.NoError(t, os.Symlink(fatPath, symlinkPath))
			hardlinkPath := filepath.Join(work, "alias-hard.fat")
			require.NoError(t, os.Link(fatPath, hardlinkPath))

			aliases := []struct {
				name string
				dest string
			}{
				{name: "same-path", dest: fatPath},
				{name: "equivalent-spelling", dest: equivPath},
				{name: "symlink-alias", dest: symlinkPath},
				{name: "hardlink-alias", dest: hardlinkPath},
			}

			for _, op := range []string{cmdExtract, cmdSBOM} {
				for _, al := range aliases {
					t.Run(op+"/"+al.name, func(t *testing.T) {
						cmd := newRootCmd()
						cmd.SetOut(io.Discard)
						cmd.SetErr(io.Discard)
						args := []string{op, fatPath, flagOutput, al.dest}
						if op == cmdExtract {
							args = append(args, flagLevel, "v1")
						}
						cmd.SetArgs(args)
						err := cmd.Execute()
						require.Error(t, err)
						assert.Equal(t, origHash, sha256FileHex(t, fatPath), "input bundle must remain unchanged")

						f, oErr := os.Open(fatPath)
						require.NoError(t, oErr)
						defer func() { _ = f.Close() }()
						st, sErr := f.Stat()
						require.NoError(t, sErr)
						_, verRes, vErr := pack.VerifyBinary(f, st.Size())
						require.NoError(t, vErr)
						for _, vr := range verRes {
							assert.True(t, vr.Valid)
						}
					})
				}
			}

			// Positive controls: distinct output path and -o - succeed for both extract and sbom.
			distinctELF := filepath.Join(work, "extracted.elf")
			cmd := newRootCmd()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{cmdExtract, fatPath, flagLevel, "v1", flagOutput, distinctELF})
			require.NoError(t, cmd.Execute())
			gotELF, err := os.ReadFile(distinctELF)
			require.NoError(t, err)
			assert.Equal(t, exeBytes, gotELF)

			var stdoutELF bytes.Buffer
			cmd = newRootCmd()
			cmd.SetOut(&stdoutELF)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{cmdExtract, fatPath, flagLevel, "v1", flagOutput, "-"})
			require.NoError(t, cmd.Execute())
			assert.Equal(t, exeBytes, stdoutELF.Bytes())

			distinctSBOM := filepath.Join(work, "app.cdx.json")
			cmd = newRootCmd()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{cmdSBOM, fatPath, flagOutput, distinctSBOM})
			require.NoError(t, cmd.Execute())
			sbomBytes, err := os.ReadFile(distinctSBOM)
			require.NoError(t, err)
			assert.Contains(t, string(sbomBytes), "CycloneDX")

			var stdoutSBOM bytes.Buffer
			cmd = newRootCmd()
			cmd.SetOut(&stdoutSBOM)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{cmdSBOM, fatPath, flagOutput, "-"})
			require.NoError(t, cmd.Execute())
			assert.Contains(t, stdoutSBOM.String(), "CycloneDX")
		})
	}
}

func TestTrimPrewarmExtractRejectEmptyAndForeignLevelsAndConflicts(t *testing.T) {
	t.Parallel()

	const (
		cmdTrim             = "trim"
		cmdExtract          = "extract"
		flagMaxLevel        = "--max-level"
		flagPolicy          = "--policy"
		flagDisableVariants = "--disable-variants"
	)
	blankSpaces := strings.Repeat(" ", 3)

	work := t.TempDir()
	fatPath, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)
	origHash := sha256FileHex(t, fatPath)

	badTrimArgs := [][]string{
		{cmdTrim, flagLevel, "", fatPath},
		{cmdTrim, flagLevel, blankSpaces, fatPath},
		{cmdTrim, flagLevel, "amd64_", fatPath},
		{cmdTrim, flagLevel, "arm64_v3", fatPath},
		{cmdTrim, flagMaxLevel, "", fatPath},
		{cmdTrim, flagMaxLevel, blankSpaces, fatPath},
		{cmdTrim, flagMaxLevel, "amd64_", fatPath},
		{cmdTrim, flagMaxLevel, "arm64_v3", fatPath},
		{cmdTrim, flagLevel, "v1", flagMaxLevel, "v3", fatPath},
		{cmdTrim, flagLevel, "v1", flagDisableVariants, "v3", fatPath},
		{cmdTrim, flagLevel, "v1", flagPolicy, "safe_avx512", fatPath},
		{cmdTrim, flagPolicy, "", fatPath},
		{cmdTrim, flagPolicy, "unknown-policy", fatPath},
		{cmdTrim, flagPolicy, "safe-avx512", fatPath},
		{cmdTrim, flagDisableVariants, "", fatPath},
		{cmdTrim, flagDisableVariants, "v3,", fatPath},
		{cmdTrim, flagDisableVariants, "unknown-tier", fatPath},
		{cmdTrim, flagDisableVariants, "arm64_v3", fatPath},
		{cmdTrim, flagOutput, "", fatPath},
	}
	for _, args := range badTrimArgs {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		require.Error(t, cmd.Execute(), "expected failure for args=%v", args)
		assert.Equal(t, origHash, sha256FileHex(t, fatPath), "failed trim must not modify input bundle")
	}

	cacheDir := filepath.Join(work, "cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	cmdEmptyCache := newRootCmd()
	cmdEmptyCache.SetOut(io.Discard)
	cmdEmptyCache.SetErr(io.Discard)
	cmdEmptyCache.SetArgs([]string{"prewarm", flagCacheDir, "", fatPath})
	require.Error(t, cmdEmptyCache.Execute(), "prewarm must reject empty --cache-dir")
	for _, badLevel := range []string{"", blankSpaces, "amd64_", "arm64_v3"} {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"prewarm", flagCacheDir, cacheDir, flagLevel, badLevel, fatPath})
		require.Error(t, cmd.Execute(), "prewarm must reject --level=%q", badLevel)

		cmd = newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{cmdExtract, flagLevel, badLevel, flagOutput, filepath.Join(work, "out.elf"), fatPath})
		require.Error(t, cmd.Execute(), "extract must reject --level=%q", badLevel)
	}
}

func TestPackCLIRejectsManifestConflictsAndBadDictOrCompression(t *testing.T) {
	t.Parallel()

	const (
		flagDictSize  = "--dict-size"
		flagCompLevel = "--compression-level"
	)

	work := t.TempDir()
	manifestPath := filepath.Join(work, "microfat.yaml")
	manifestContent := "app_name: app\ntarget_os: linux\ntarget_arch: amd64\nvariants:\n  - level: v1\n"
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o600))
	stubPath := filepath.Join(work, "stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), 0o755))
	v1Path := filepath.Join(work, "v1")
	require.NoError(t, os.WriteFile(v1Path, []byte("PAYLOAD"), 0o755))
	outFat := filepath.Join(work, "a.fat")

	cases := [][]string{
		{subcmdPack, flagManifest, ""},
		{subcmdPack, flagManifest, manifestPath, "--name", "other"},
		{subcmdPack, flagManifest, manifestPath, "--os", "linux"},
		{subcmdPack, flagManifest, manifestPath, flagArch, testArchAMD64},
		{subcmdPack, flagManifest, manifestPath, "-v", "v1=" + v1Path},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat, flagDictSize, "0"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat, flagDictSize, "-5"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat, flagDictSize, "2097152"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat, "--profile", "bogus"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat, precedenceCompression, "bogus"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat,
			precedenceCompression, codec.AlgorithmZstd, flagCompLevel, "bogus"},
		{subcmdPack, flagStub, stubPath, "-v", "v1=" + v1Path, flagOutput, outFat,
			precedenceCompression, codec.AlgorithmNone, flagCompLevel, "best"},
		{subcmdPack, flagStub, stubPath, "-v", "arm64_v3=" + v1Path, flagOutput, outFat, flagSkipELF},
	}
	for _, args := range cases {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		require.Error(t, cmd.Execute(), "expected validation failure for %v", args)
	}

	// Verify pack.Options directly rejects negative and oversized DictSize too.
	for _, badDict := range []int{-1, codec.MaxDictSize + 1} {
		opts := pack.DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(work, "bad-dict.fat")
		opts.SkipELFValidation = true
		opts.DictSize = badDict
		opts.Variants = map[string]string{"v1": v1Path}
		_, err := pack.Pack(opts)
		require.Error(t, err)
	}
}

func TestSBOMCLISupplierFlagsAndValidation(t *testing.T) {
	t.Parallel()

	const (
		cmdSBOM         = "sbom"
		flagSupplier    = "--supplier"
		flagSupplierURL = "--supplier-url"
	)

	work := t.TempDir()
	fatPath, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)

	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{cmdSBOM, fatPath, flagSupplier, "Acme Corp", flagSupplierURL, "https://acme.example", flagOutput, "-"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), `"Acme Corp"`)
	assert.Contains(t, out.String(), `"https://acme.example"`)

	for _, badArgs := range [][]string{
		{cmdSBOM, fatPath, flagSupplier, strings.Repeat(" ", 3)},
		{cmdSBOM, fatPath, flagSupplierURL, ""},
		{cmdSBOM, fatPath, flagSupplierURL, "ftp://acme.example"},
		{cmdSBOM, fatPath, flagSupplierURL, "not-a-url"},
		{cmdSBOM, fatPath, flagSupplierURL, "https://:443"},
		{cmdSBOM, fatPath, flagSupplierURL, "https://acme.example/my org"},
	} {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(badArgs)
		require.Error(t, cmd.Execute(), "expected validation failure for %v", badArgs)
	}
}

func TestSBOMCLIAppVersionFlagAndValidation(t *testing.T) {
	t.Parallel()

	const (
		cmdSBOM        = "sbom"
		flagAppVersion = "--app-version"
		flagFormat     = "--format"
		wantVersion    = "v2.3.4"
	)

	work := t.TempDir()
	fatPath, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)

	for _, tc := range []struct {
		name     string
		format   string
		wantSPDX bool
	}{
		{name: "cyclonedx", format: sbom.FormatCycloneDX},
		{name: "spdx", format: sbom.FormatSPDX, wantSPDX: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			cmd := newRootCmd()
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{cmdSBOM, fatPath, flagAppVersion, wantVersion, flagFormat, tc.format, flagOutput, "-"})
			require.NoError(t, cmd.Execute())

			var cat *sbom.Catalog
			if tc.wantSPDX {
				graph, err := sbom.ReadSPDX(out.Bytes())
				require.NoError(t, err)
				cat, err = graph.Catalog()
				require.NoError(t, err)
			} else {
				var err error
				cat, err = sbom.ReadCycloneDX(out.Bytes())
				require.NoError(t, err)
			}

			root := cat.Components[cat.Root]
			assert.Equal(t, wantVersion, root.Version)
			rootProps, err := sbom.Properties(root)
			require.NoError(t, err)
			assert.Equal(t, wantVersion, rootProps["microfat:release_version"])

			sawVariant := false
			for ref, comp := range cat.Components {
				if !strings.HasPrefix(ref, "variant-") {
					continue
				}
				sawVariant = true
				assert.Equal(t, wantVersion, comp.Version)
				assert.True(t, strings.HasSuffix(comp.PackageURL, "@"+wantVersion),
					"expected %s PackageURL %q to end with @%s", ref, comp.PackageURL, wantVersion)
			}
			assert.True(t, sawVariant)
		})
	}

	const whitespacePadding = 3
	for _, badVer := range []string{"", strings.Repeat(" ", whitespacePadding), "v1.0 2.0", "v1.0\nbad", "\xff", "v1.0\xfe"} {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{cmdSBOM, fatPath, flagAppVersion, badVer, flagOutput, "-"})
		require.Error(t, cmd.Execute(), "expected validation failure for %q", badVer)
	}
}

func TestTrimCLIExplicitMaxLevelOverridesAmbientForceLevel(t *testing.T) {
	work := t.TempDir()
	fatPath, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)
	outPath := filepath.Join(work, "trimmed.fat")

	// Ambient MICROFAT_FORCE_LEVEL must not override explicit --max-level on microfat trim.
	t.Setenv("MICROFAT_FORCE_LEVEL", "v3")
	cmd := newRootCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"trim", "--max-level", "v1", flagOutput, outPath, fatPath})
	require.NoError(t, cmd.Execute())

	f, err := os.Open(outPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	require.NoError(t, err)
	idx, err := format.ReadTrailerAndIndex(f, st.Size())
	require.NoError(t, err)
	require.Equal(t, []string{"v1"}, idx.VariantLevels())
}
