package main

import (
	"bytes"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLI_V3FsVerityFlagAndManifest(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	fakeStub := make([]byte, 64)
	copy(fakeStub, "\x7fELF\x02\x01\x01")
	require.NoError(t, os.WriteFile(stub, fakeStub, 0o755))

	payload := make([]byte, 64*1024)
	for i := range payload {
		payload[i] = byte((i*41 + (i >> 4)) & 0xff)
	}
	p1 := filepath.Join(dir, "v1")
	require.NoError(t, os.WriteFile(p1, payload, 0o755))
	wantVerity := format.ComputeFsVeritySHA256(payload)
	wantVerityHex := format.NewFsVerityHasher()
	_, _ = wantVerityHex.Write(payload)
	require.Equal(t, wantVerity, wantVerityHex.Sum())

	t.Run("flag_validation_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name: "default_v2_rejects_fsverity",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "f0.fat"),
					"--fs-verity", "-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "--fs-verity requires --format-version 3",
			},
			{
				name: "explicit_v2_rejects_fsverity",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "f1.fat"),
					flagFormatVersion, "2", "--fs-verity", "-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "--fs-verity requires --format-version 3",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmd := newPackCmd()
				cmd.SilenceErrors, cmd.SilenceUsage = true, true
				cmd.SetArgs(tc.args)
				err := cmd.Execute()
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	})

	t.Run("direct_pack_inspect_verify_trim_prewarm", func(t *testing.T) {
		verityFat := filepath.Join(dir, "verity-v3.fat")
		packCmd := newPackCmd()
		packCmd.SetArgs([]string{
			flagStub, stub, "-o", verityFat, flagName, "verity-cli",
			flagFormatVersion, "3", "--fs-verity", "-v", "v1=" + p1, flagSkipELF,
		})
		require.NoError(t, packCmd.Execute())

		var inspJSON bytes.Buffer
		inspCmd := newInspectCmd()
		inspCmd.SetOut(&inspJSON)
		inspCmd.SetArgs([]string{verityFat, flagJSON})
		require.NoError(t, inspCmd.Execute())

		var decoded struct {
			Variants []struct {
				Level          string `json:"level"`
				FsVeritySHA256 string `json:"fsverity_sha256"`
			} `json:"variants"`
		}
		require.NoError(t, json.Unmarshal(inspJSON.Bytes(), &decoded))
		require.Len(t, decoded.Variants, 1)
		assert.Len(t, decoded.Variants[0].FsVeritySHA256, 64)

		verCmd := newVerifyCmd()
		verCmd.SetArgs([]string{verityFat})
		require.NoError(t, verCmd.Execute())

		trimmedFat := filepath.Join(dir, "verity-trimmed.fat")
		trimCmd := newTrimCmd()
		trimCmd.SetArgs([]string{verityFat, "-o", trimmedFat, "--level", "v1"})
		require.NoError(t, trimCmd.Execute())

		var trimInspJSON bytes.Buffer
		trimInspCmd := newInspectCmd()
		trimInspCmd.SetOut(&trimInspJSON)
		trimInspCmd.SetArgs([]string{trimmedFat, flagJSON})
		require.NoError(t, trimInspCmd.Execute())
		assert.Contains(t, trimInspJSON.String(), decoded.Variants[0].FsVeritySHA256)

		cacheDir := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		pwCmd := newPrewarmCmd()
		pwCmd.SetArgs([]string{verityFat, flagAll, flagCacheDir, cacheDir})
		require.NoError(t, pwCmd.Execute())

		pwVerCmd := newPrewarmCmd()
		pwVerCmd.SetArgs([]string{verityFat, flagAll, "--verify", flagCacheDir, cacheDir})
		require.NoError(t, pwVerCmd.Execute())

		// Without --fs-verity, inspect --json must omit fsverity_sha256.
		plainFat := filepath.Join(dir, "plain-v3.fat")
		plainCmd := newPackCmd()
		plainCmd.SetArgs([]string{
			flagStub, stub, "-o", plainFat,
			flagFormatVersion, "3", "-v", "v1=" + p1, flagSkipELF,
		})
		require.NoError(t, plainCmd.Execute())

		var plainJSON bytes.Buffer
		plainInsp := newInspectCmd()
		plainInsp.SetOut(&plainJSON)
		plainInsp.SetArgs([]string{plainFat, flagJSON})
		require.NoError(t, plainInsp.Execute())
		assert.NotContains(t, plainJSON.String(), "fsverity_sha256")
	})

	t.Run("manifest_and_pgo_pack_fsverity_precedence", func(t *testing.T) {
		pkgDir := filepath.Join(dir, "veritypkg")
		require.NoError(t, os.MkdirAll(pkgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
			[]byte("module veritypkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		// Manifest with fs_verity: true and omitted format_version fails closed unless CLI supplies --format-version 3.
		omittedManifest := filepath.Join(dir, "manifest-omitted.yaml")
		omittedContent := "name: verity-omitted\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"fs_verity: true\nstub: " + stub + "\noutput: " + filepath.Join(dir, "omitted.fat") + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(omittedManifest, []byte(omittedContent), 0o644))

		badPack := newPackCmd()
		badPack.SilenceErrors, badPack.SilenceUsage = true, true
		badPack.SetArgs([]string{flagManifest, omittedManifest, flagSkipELF})
		require.ErrorContains(t, badPack.Execute(), "--fs-verity requires --format-version 3")

		// Supplying --format-version 3 via CLI succeeds with manifest fs_verity: true.
		overrideOut := filepath.Join(dir, "manifest-override.fat")
		okPack := newPackCmd()
		okPack.SetArgs([]string{flagManifest, omittedManifest, "-o", overrideOut, flagFormatVersion, "3", flagSkipELF})
		require.NoError(t, okPack.Execute())

		var overrideJSON bytes.Buffer
		overrideInsp := newInspectCmd()
		overrideInsp.SetOut(&overrideJSON)
		overrideInsp.SetArgs([]string{overrideOut, flagJSON})
		require.NoError(t, overrideInsp.Execute())
		assert.Contains(t, overrideJSON.String(), "fsverity_sha256")

		// Manifest with format_version: 2 and fs_verity: true is rejected at manifest validation.
		v2Manifest := filepath.Join(dir, "manifest-v2.yaml")
		v2Content := "name: verity-v2\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"format_version: 2\nfs_verity: true\nstub: " + stub + "\noutput: " + filepath.Join(dir, "v2.fat") + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(v2Manifest, []byte(v2Content), 0o644))
		v2Pgo := newPgoPackCmd()
		v2Pgo.SilenceErrors, v2Pgo.SilenceUsage = true, true
		v2Pgo.SetArgs([]string{flagManifest, v2Manifest, flagSkipELF})
		require.ErrorContains(t, v2Pgo.Execute(), "fs_verity is only supported with format_version 3")

		// pgo-pack with format_version: 3 and --fs-verity CLI flag succeeds.
		v3Manifest := filepath.Join(dir, "manifest-v3.yaml")
		v3Content := "name: verity-pgo\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"format_version: 3\nstub: " + stub + "\noutput: " + filepath.Join(dir, "pgo-v3.fat") + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(v3Manifest, []byte(v3Content), 0o644))

		pgoOut := filepath.Join(dir, "pgo-fsverity.fat")
		pgoCmd := newPgoPackCmd()
		pgoCmd.SetArgs([]string{flagManifest, v3Manifest, "-o", pgoOut, "--fs-verity", flagSkipELF})
		require.NoError(t, pgoCmd.Execute())

		var pgoJSON bytes.Buffer
		pgoInsp := newInspectCmd()
		pgoInsp.SetOut(&pgoJSON)
		pgoInsp.SetArgs([]string{pgoOut, flagJSON})
		require.NoError(t, pgoInsp.Execute())
		assert.Contains(t, pgoJSON.String(), "fsverity_sha256")
	})
}
