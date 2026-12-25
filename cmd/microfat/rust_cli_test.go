package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cliTestISA1MaskV1 = uint32(1 << 0)
	cliTestISA1MaskV3 = uint32(1 << 2)
)

func createCLIX86PropertyELF(t *testing.T, dir, name string, isaMask uint32) string {
	t.Helper()
	const (
		ehdrSize        = 64
		phdrSize        = 56
		phCount         = 2
		baseAddr        = uint64(0x400000)
		pageAlign       = uint64(0x1000)
		noteAlign       = uint64(8)
		noteTypeProp    = uint32(5)
		propX86ISA1Need = uint32(0xc0008002)
		propDescSize    = 16
		noteTotalSize   = 32
		elfHeaderPhoff  = 64
		ptLoad          = uint32(1)
		ptNote          = uint32(4)
		pfRX            = uint32(5)
		pfR             = uint32(4)
		x86RetOpcode    = byte(0xc3)
	)

	hdrEnd := ehdrSize + phCount*phdrSize
	codeSize := 8
	noteOff := hdrEnd + codeSize
	totalSize := noteOff + noteTotalSize

	buf := make([]byte, totalSize)
	copy(buf[0:4], "\x7fELF")
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[24:32], baseAddr+uint64(hdrEnd))
	binary.LittleEndian.PutUint64(buf[32:40], elfHeaderPhoff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)
	binary.LittleEndian.PutUint16(buf[56:58], phCount)

	writePhdr := func(idx int, pType, flags uint32, off, vaddr, filesz, align uint64) {
		p := buf[ehdrSize+idx*phdrSize : ehdrSize+(idx+1)*phdrSize]
		binary.LittleEndian.PutUint32(p[0:4], pType)
		binary.LittleEndian.PutUint32(p[4:8], flags)
		binary.LittleEndian.PutUint64(p[8:16], off)
		binary.LittleEndian.PutUint64(p[16:24], vaddr)
		binary.LittleEndian.PutUint64(p[24:32], vaddr)
		binary.LittleEndian.PutUint64(p[32:40], filesz)
		binary.LittleEndian.PutUint64(p[40:48], filesz)
		binary.LittleEndian.PutUint64(p[48:56], align)
	}
	writePhdr(0, ptLoad, pfRX, 0, baseAddr, uint64(totalSize), pageAlign)
	writePhdr(1, ptNote, pfR, uint64(noteOff), baseAddr+uint64(noteOff), noteTotalSize, noteAlign)

	buf[hdrEnd] = x86RetOpcode

	n := buf[noteOff:]
	binary.LittleEndian.PutUint32(n[0:4], 4)
	binary.LittleEndian.PutUint32(n[4:8], propDescSize)
	binary.LittleEndian.PutUint32(n[8:12], noteTypeProp)
	copy(n[12:16], "GNU\x00")
	binary.LittleEndian.PutUint32(n[16:20], propX86ISA1Need)
	binary.LittleEndian.PutUint32(n[20:24], 4)
	binary.LittleEndian.PutUint32(n[24:28], isaMask)

	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, buf, 0o755))
	return p
}

func TestCLI_AllowTierMismatchAndCargoBinaryFlags(t *testing.T) {
	t.Run("direct_pack_allow_tier_mismatch", func(t *testing.T) {
		tmpDir := t.TempDir()
		stub := createCLIX86PropertyELF(t, tmpDir, "stub", cliTestISA1MaskV1)
		v3Bin := createCLIX86PropertyELF(t, tmpDir, "app_v3", cliTestISA1MaskV3)
		outBin := filepath.Join(tmpDir, "fat_out")

		// Default fails closed when v3 binary is packed into v1 slot.
		failCmd := newPackCmd()
		failCmd.SetArgs([]string{
			flagStub, stub,
			flagArch, testArchAMD64,
			"-v", "v1=" + v3Bin,
			flagOutput, outBin,
		})
		err := failCmd.Execute()
		require.ErrorIs(t, err, pack.ErrInvalidELF)

		// --allow-tier-mismatch succeeds with [OVERRIDDEN] warning.
		okCmd := newPackCmd()
		var stderr bytes.Buffer
		okCmd.SetErr(&stderr)
		okCmd.SetArgs([]string{
			flagStub, stub,
			flagArch, testArchAMD64,
			"-v", "v1=" + v3Bin,
			flagOutput, outBin,
			"--allow-tier-mismatch",
		})
		require.NoError(t, okCmd.Execute())
		assert.Contains(t, stderr.String(), "[OVERRIDDEN]")
		require.FileExists(t, outBin)
	})

	t.Run("manifest_pack_and_pgo_pack_with_cargo_binary_and_allow_tier_mismatch", func(t *testing.T) {
		tmpDir := t.TempDir()
		crateDir := filepath.Join(tmpDir, "crate")
		require.NoError(t, os.MkdirAll(crateDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(crateDir, "Cargo.toml"), []byte("[package]\nname=\"demo\"\n"), 0o644))

		stub := createCLIX86PropertyELF(t, tmpDir, "stub", cliTestISA1MaskV1)
		v3Bin := createCLIX86PropertyELF(t, tmpDir, "v3_bin", cliTestISA1MaskV3)

		// Fake cargo emitting a valid NDJSON compiler-artifact message pointing to v3_bin.
		fakeCargo := filepath.Join(tmpDir, "fake-cargo.sh")
		script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf '{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"demo"},"executable":%q}\n'
`, v3Bin)
		require.NoError(t, os.WriteFile(fakeCargo, []byte(script), 0o755))

		manifestPath := filepath.Join(tmpDir, "microfat.yaml")
		manifestBody := fmt.Sprintf(`name: rust-cli-test
toolchain: cargo
package: crate
stub: %q
target_os: linux
target_arch: amd64
variants:
  - level: v1
`, stub)
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestBody), 0o644))

		// Missing --cargo-binary fails cleanly.
		missingCmd := newPackCmd()
		missingCmd.SetArgs([]string{
			flagManifest, manifestPath,
			flagOutput, filepath.Join(tmpDir, "missing_out"),
			"--cargo-binary", filepath.Join(tmpDir, "does-not-exist-cargo"),
		})
		require.Error(t, missingCmd.Execute())

		// Without --allow-tier-mismatch, v3 ELF in v1 slot fails closed.
		failPack := newPackCmd()
		failPack.SetArgs([]string{
			flagManifest, manifestPath,
			flagOutput, filepath.Join(tmpDir, "fail_out"),
			"--cargo-binary", fakeCargo,
		})
		require.ErrorIs(t, failPack.Execute(), pack.ErrInvalidELF)

		// With --cargo-binary and --allow-tier-mismatch, both pack and pgo-pack succeed.
		packOut := filepath.Join(tmpDir, "pack_out")
		packCmd := newPackCmd()
		var packErr bytes.Buffer
		packCmd.SetErr(&packErr)
		packCmd.SetArgs([]string{
			flagManifest, manifestPath,
			flagOutput, packOut,
			"--cargo-binary", fakeCargo,
			"--allow-tier-mismatch",
		})
		require.NoError(t, packCmd.Execute())
		assert.Contains(t, packErr.String(), "[OVERRIDDEN]")
		require.FileExists(t, packOut)

		pgoOut := filepath.Join(tmpDir, "pgo_out")
		pgoCmd := newPgoPackCmd()
		var pgoErr bytes.Buffer
		pgoCmd.SetErr(&pgoErr)
		pgoCmd.SetArgs([]string{
			flagManifest, manifestPath,
			flagOutput, pgoOut,
			"--cargo-binary", fakeCargo,
			"--allow-tier-mismatch",
		})
		require.NoError(t, pgoCmd.Execute())
		assert.Contains(t, pgoErr.String(), "[OVERRIDDEN]")
		require.FileExists(t, pgoOut)
	})
}
