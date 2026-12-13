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

func TestCLI_V3VariantContributionsAndPruneRedundant(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	fakeStub := make([]byte, 64)
	copy(fakeStub, "\x7fELF\x02\x01\x01")
	require.NoError(t, os.WriteFile(stub, fakeStub, 0o755))

	basePayload := make([]byte, 180*1024)
	for i := range basePayload {
		basePayload[i] = byte((i*29 + (i >> 7)) & 0xff)
	}
	v4Extra := append(bytes.Clone(basePayload), bytes.Repeat([]byte{0x5A}, 20*1024)...)

	p1 := filepath.Join(dir, "v1")
	p3 := filepath.Join(dir, "v3")
	p4 := filepath.Join(dir, "v4")
	require.NoError(t, os.WriteFile(p1, basePayload, 0o755))
	require.NoError(t, os.WriteFile(p3, basePayload, 0o755))
	require.NoError(t, os.WriteFile(p4, v4Extra, 0o755))

	t.Run("flag_validation_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name: "threshold_zero",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "e1.fat"),
					flagFormatVersion, "3", "--prune-redundant", "--prune-min-unique-blocks=0",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "must be >= 1",
			},
			{
				name: "threshold_without_prune",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "e2.fat"),
					flagFormatVersion, "3", "--prune-min-unique-blocks=2",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "requires --prune-redundant",
			},
			{
				name: "prune_on_v2",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "e3.fat"),
					flagFormatVersion, "2", "--prune-redundant",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "only supported with Format v3",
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

	t.Run("direct_pack_prune_and_inspect_outputs", func(t *testing.T) {
		outFat := filepath.Join(dir, "pruned-direct.fat")
		packCmd := newPackCmd()
		packCmd.SetArgs([]string{
			flagStub, stub,
			"-o", outFat,
			flagName, "prune-cli",
			flagFormatVersion, "3",
			"--prune-redundant",
			"--prune-min-unique-blocks", "2",
			"-v", "v1=" + p1,
			"-v", "v3=" + p3,
			"-v", "v4=" + p4,
			flagSkipELF,
		})
		require.NoError(t, packCmd.Execute())

		var inspText bytes.Buffer
		textCmd := newInspectCmd()
		textCmd.SetOut(&inspText)
		textCmd.SetArgs([]string{outFat})
		require.NoError(t, textCmd.Execute())
		assert.Contains(t, inspText.String(), "blocks:")
		assert.Contains(t, inspText.String(), "0 unique (+0 B marginal)")

		var inspJSON bytes.Buffer
		jsonCmd := newInspectCmd()
		jsonCmd.SetOut(&inspJSON)
		jsonCmd.SetArgs([]string{outFat, flagJSON})
		require.NoError(t, jsonCmd.Execute())

		var decoded struct {
			ContainerFormat      string                         `json:"container_format"`
			VariantContributions []format.V3VariantContribution `json:"variant_contributions"`
		}
		require.NoError(t, json.Unmarshal(inspJSON.Bytes(), &decoded))
		assert.Equal(t, "v3", decoded.ContainerFormat)
		require.Len(t, decoded.VariantContributions, 3)
		for _, c := range decoded.VariantContributions {
			assert.Equal(t, 0, c.UniqueBlockCount)
			assert.Equal(t, int64(0), c.MarginalCompressedBytes)
		}

		// Raw JSON must keep zero fields explicit (not omitted).
		assert.Contains(t, inspJSON.String(), `"unique_blocks": 0`)
		assert.Contains(t, inspJSON.String(), `"marginal_compressed_bytes": 0`)
	})

	t.Run("manifest_pack_and_pgo_pack_prune", func(t *testing.T) {
		pkgDir := filepath.Join(dir, "prunepkg")
		require.NoError(t, os.MkdirAll(pkgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
			[]byte("module prunepkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		manifestOut := filepath.Join(dir, "manifest-pruned.fat")
		manifestPath := filepath.Join(dir, "manifest.yaml")
		manifestContent := "name: prune-manifest\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"format_version: 3\nprune_redundant: true\nprune_min_unique_blocks: 2\n" +
			"skip_elf_validation: true\nstub: " + stub + "\noutput: " + manifestOut + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n  - level: v3\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o644))

		mPack := newPackCmd()
		mPack.SetArgs([]string{flagManifest, manifestPath, flagSkipELF})
		require.NoError(t, mPack.Execute())

		pgoOut := filepath.Join(dir, "pgo-pruned.fat")
		pgoCmd := newPgoPackCmd()
		pgoCmd.SetArgs([]string{
			flagManifest, manifestPath, "-o", pgoOut,
			flagFormatVersion, "3", "--prune-redundant", "--prune-min-unique-blocks", "2", flagSkipELF,
		})
		require.NoError(t, pgoCmd.Execute())

		var verJSON bytes.Buffer
		verCmd := newVerifyCmd()
		verCmd.SetOut(&verJSON)
		verCmd.SetArgs([]string{pgoOut, flagJSON})
		require.NoError(t, verCmd.Execute())
		assert.Contains(t, verJSON.String(), `"valid": true`)

		// Verify Format v2 inspect omits variant_contributions and preserves legacy lines.
		v2Out := filepath.Join(dir, "plain-v2.fat")
		v2Pack := newPackCmd()
		v2Pack.SetArgs([]string{
			flagStub, stub, "-o", v2Out, flagFormatVersion, "2", "-v", "v1=" + p1, flagSkipELF,
		})
		require.NoError(t, v2Pack.Execute())

		var v2Text, v2JSON bytes.Buffer
		v2TextCmd := newInspectCmd()
		v2TextCmd.SetOut(&v2Text)
		v2TextCmd.SetArgs([]string{v2Out})
		require.NoError(t, v2TextCmd.Execute())
		assert.NotContains(t, v2Text.String(), "blocks:")

		v2JSONCmd := newInspectCmd()
		v2JSONCmd.SetOut(&v2JSON)
		v2JSONCmd.SetArgs([]string{v2Out, flagJSON})
		require.NoError(t, v2JSONCmd.Execute())
		assert.NotContains(t, v2JSON.String(), `"variant_contributions"`)
	})
}
