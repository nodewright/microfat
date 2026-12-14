package main

import (
	"bytes"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLI_V3ChunkSizeFlagAndManifest(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	fakeStub := make([]byte, 64)
	copy(fakeStub, "\x7fELF\x02\x01\x01")
	require.NoError(t, os.WriteFile(stub, fakeStub, 0o755))

	// Deterministic 320 KiB payload so 16 KiB / 32 KiB / 128 KiB produce distinct block counts.
	payload := make([]byte, 320*1024)
	for i := range payload {
		payload[i] = byte((i*37 + (i >> 6) ^ (i >> 11)) & 0xff)
	}
	p1 := filepath.Join(dir, "v1")
	require.NoError(t, os.WriteFile(p1, payload, 0o755))

	t.Run("flag_validation_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name: "explicit_zero",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "c0.fat"),
					flagFormatVersion, "3", "--v3-chunk-size=0",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "must be between 16384 and 2097152",
			},
			{
				name: "below_min",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "c1.fat"),
					flagFormatVersion, "3", "--v3-chunk-size=16383",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "must be between 16384 and 2097152",
			},
			{
				name: "above_max",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "c2.fat"),
					flagFormatVersion, "3", "--v3-chunk-size=2097153",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "must be between 16384 and 2097152",
			},
			{
				name: "default_v2_rejects_chunk_size",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "c3.fat"),
					"--v3-chunk-size=65536",
					"-v", "v1=" + p1, flagSkipELF,
				},
				wantErr: "only supported with Format v3",
			},
			{
				name: "explicit_v2_rejects_chunk_size",
				args: []string{
					flagStub, stub, "-o", filepath.Join(dir, "c4.fat"),
					flagFormatVersion, "2", "--v3-chunk-size=65536",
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

	inspectUniqueBlocks := func(t *testing.T, fatPath string) int {
		t.Helper()
		var out bytes.Buffer
		insp := newInspectCmd()
		insp.SetOut(&out)
		insp.SetArgs([]string{fatPath, flagJSON})
		require.NoError(t, insp.Execute())
		var decoded struct {
			UniqueBlockCount int `json:"unique_block_count"`
		}
		require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))
		return decoded.UniqueBlockCount
	}

	t.Run("direct_pack_chunk_sizes_and_verify", func(t *testing.T) {
		defaultOut := filepath.Join(dir, "default.fat")
		cmdDefault := newPackCmd()
		cmdDefault.SetArgs([]string{
			flagStub, stub, "-o", defaultOut, flagFormatVersion, "3", "-v", "v1=" + p1, flagSkipELF,
		})
		require.NoError(t, cmdDefault.Execute())

		smallOut := filepath.Join(dir, "small.fat")
		cmdSmall := newPackCmd()
		cmdSmall.SetArgs([]string{
			flagStub, stub, "-o", smallOut, flagFormatVersion, "3", "--v3-chunk-size=16384",
			"-v", "v1=" + p1, flagSkipELF,
		})
		require.NoError(t, cmdSmall.Execute())

		verCmd := newVerifyCmd()
		verCmd.SetArgs([]string{smallOut})
		require.NoError(t, verCmd.Execute())

		assert.Greater(t, inspectUniqueBlocks(t, smallOut), inspectUniqueBlocks(t, defaultOut))
	})

	t.Run("manifest_pack_and_pgo_pack_chunk_size_precedence", func(t *testing.T) {
		pkgDir := filepath.Join(dir, "chunkpkg")
		require.NoError(t, os.MkdirAll(pkgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
			[]byte("module chunkpkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		manifestOut := filepath.Join(dir, "manifest-64k.fat")
		manifestPath := filepath.Join(dir, "manifest.yaml")
		manifestContent := "name: chunk-manifest\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"format_version: 3\nv3_chunk_size: 65536\n" +
			"skip_elf_validation: true\nstub: " + stub + "\noutput: " + manifestOut + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o644))

		mPack := newPackCmd()
		mPack.SetArgs([]string{flagManifest, manifestPath, flagSkipELF})
		require.NoError(t, mPack.Execute())

		pgoOverrideOut := filepath.Join(dir, "pgo-16k.fat")
		pgoCmd := newPgoPackCmd()
		pgoCmd.SetArgs([]string{
			flagManifest, manifestPath, "-o", pgoOverrideOut,
			"--v3-chunk-size=16384", flagSkipELF,
		})
		require.NoError(t, pgoCmd.Execute())

		assert.Greater(t, inspectUniqueBlocks(t, pgoOverrideOut), inspectUniqueBlocks(t, manifestOut))

		// Explicit --v3-chunk-size=0 on pgo-pack fails closed.
		pgoBad := newPgoPackCmd()
		pgoBad.SilenceErrors, pgoBad.SilenceUsage = true, true
		pgoBad.SetArgs([]string{flagManifest, manifestPath, "-o", filepath.Join(dir, "pgo-bad.fat"), "--v3-chunk-size=0"})
		require.ErrorContains(t, pgoBad.Execute(), "must be between 16384 and 2097152")

		// Manifest with format_version 2 rejects --v3-chunk-size on pgo-pack.
		v2ManifestPath := filepath.Join(dir, "manifest-v2.yaml")
		v2Manifest := "name: chunk-v2\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
			"format_version: 2\nstub: " + stub + "\noutput: " + filepath.Join(dir, "v2.fat") + "\n" +
			"variants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(v2ManifestPath, []byte(v2Manifest), 0o644))

		pgoV2Bad := newPgoPackCmd()
		pgoV2Bad.SilenceErrors, pgoV2Bad.SilenceUsage = true, true
		pgoV2Bad.SetArgs([]string{flagManifest, v2ManifestPath, "--v3-chunk-size=32768", flagSkipELF})
		require.ErrorContains(t, pgoV2Bad.Execute(), "only supported with Format v3")
	})
}
