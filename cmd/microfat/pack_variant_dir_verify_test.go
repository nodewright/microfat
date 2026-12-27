package main

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flagVariantDir = "--variant-dir"
	flagPackVerify = "--verify"
	flagSkipELFVal = "--skip-elf-validation"
)

func zlibCompressCLI(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func buildCLIPropAndDepELF(t *testing.T, isaMask uint32, depJSON []byte) []byte {
	t.Helper()
	const (
		ehdrSize  = 64
		phdrSize  = 56
		shdrSize  = 64
		loadVaddr = uint64(0x400000)
		gnuOwner  = "GNU"
		gnuType   = uint32(5)
		isaProp   = uint32(0xc0008002)
	)
	le := binary.LittleEndian

	var prop bytes.Buffer
	_ = binary.Write(&prop, le, isaProp)
	_ = binary.Write(&prop, le, uint32(4))
	_ = binary.Write(&prop, le, isaMask)
	for prop.Len()%8 != 0 {
		prop.WriteByte(0)
	}
	var note bytes.Buffer
	appendSupplyNoteRecord(&note, gnuOwner, gnuType, prop.Bytes())
	compressed := zlibCompressCLI(t, depJSON)

	var body bytes.Buffer
	codeOff := uint64(ehdrSize + 2*phdrSize)
	body.Write([]byte{0xc3, 0x90, 0x90, 0x90})
	noteOff := uint64(ehdrSize+2*phdrSize) + uint64(body.Len())
	body.Write(note.Bytes())
	depOff := uint64(ehdrSize+2*phdrSize) + uint64(body.Len())
	body.Write(compressed)

	var shstr bytes.Buffer
	shstr.WriteByte(0)
	depNameOff := uint32(shstr.Len())
	shstr.WriteString(".dep-v0\x00")
	strNameOff := uint32(shstr.Len())
	shstr.WriteString(".shstrtab\x00")
	shstrOff := uint64(ehdrSize+2*phdrSize) + uint64(body.Len())
	body.Write(shstr.Bytes())
	for (ehdrSize+2*phdrSize+body.Len())%8 != 0 {
		body.WriteByte(0)
	}
	shoff := uint64(ehdrSize + 2*phdrSize + body.Len())

	out := make([]byte, int(shoff)+3*shdrSize)
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4], out[5], out[6] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[24:32], loadVaddr+codeOff)
	le.PutUint64(out[32:40], ehdrSize)
	le.PutUint64(out[40:48], shoff)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], 2)
	le.PutUint16(out[58:60], shdrSize)
	le.PutUint16(out[60:62], 3)
	le.PutUint16(out[62:64], 2)

	ph0 := out[ehdrSize : ehdrSize+phdrSize]
	le.PutUint32(ph0[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph0[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph0[16:24], loadVaddr)
	le.PutUint64(ph0[24:32], loadVaddr)
	le.PutUint64(ph0[32:40], codeOff+4)
	le.PutUint64(ph0[40:48], codeOff+4)
	le.PutUint64(ph0[48:56], 0x1000)

	ph1 := out[ehdrSize+phdrSize : ehdrSize+2*phdrSize]
	le.PutUint32(ph1[0:4], uint32(elf.PT_NOTE))
	le.PutUint32(ph1[4:8], uint32(elf.PF_R))
	le.PutUint64(ph1[8:16], noteOff)
	le.PutUint64(ph1[32:40], uint64(note.Len()))
	le.PutUint64(ph1[40:48], uint64(note.Len()))
	le.PutUint64(ph1[48:56], 4)

	copy(out[ehdrSize+2*phdrSize:], body.Bytes())

	sh1 := out[int(shoff)+shdrSize : int(shoff)+2*shdrSize]
	le.PutUint32(sh1[0:4], depNameOff)
	le.PutUint32(sh1[4:8], uint32(elf.SHT_PROGBITS))
	le.PutUint64(sh1[24:32], depOff)
	le.PutUint64(sh1[32:40], uint64(len(compressed)))
	le.PutUint64(sh1[48:56], 1)

	sh2 := out[int(shoff)+2*shdrSize : int(shoff)+3*shdrSize]
	le.PutUint32(sh2[0:4], strNameOff)
	le.PutUint32(sh2[4:8], uint32(elf.SHT_STRTAB))
	le.PutUint64(sh2[24:32], shstrOff)
	le.PutUint64(sh2[32:40], uint64(shstr.Len()))
	le.PutUint64(sh2[48:56], 1)

	return out
}

func buildCLIExecutableRustStub(t *testing.T, profile string) []byte {
	t.Helper()
	const (
		ehdrSize  = 64
		phdrSize  = 56
		loadVaddr = uint64(0x400000)
	)
	le := binary.LittleEndian
	var note bytes.Buffer
	appendSupplyNoteRecord(&note, format.MicrofatNoteOwner, format.MicrofatStubNoteType, []byte(
		"stub_impl=rust\nprofile="+profile+"\nrustc_version=1.100.1\n"+
			"target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"+
			"crate_version=0.6.0\ncommit=abc1234\n",
	))
	codeOff := uint64(ehdrSize + 2*phdrSize)
	code := []byte{0xc3, 0x90, 0x90, 0x90}
	noteOff := codeOff + uint64(len(code))
	out := make([]byte, noteOff+uint64(note.Len()))
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4], out[5], out[6] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[24:32], loadVaddr+codeOff)
	le.PutUint64(out[32:40], ehdrSize)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], 2)

	ph0 := out[ehdrSize : ehdrSize+phdrSize]
	le.PutUint32(ph0[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph0[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph0[16:24], loadVaddr)
	le.PutUint64(ph0[24:32], loadVaddr)
	le.PutUint64(ph0[32:40], codeOff+uint64(len(code)))
	le.PutUint64(ph0[40:48], codeOff+uint64(len(code)))
	le.PutUint64(ph0[48:56], 0x1000)

	ph1 := out[ehdrSize+phdrSize : ehdrSize+2*phdrSize]
	le.PutUint32(ph1[0:4], uint32(elf.PT_NOTE))
	le.PutUint32(ph1[4:8], uint32(elf.PF_R))
	le.PutUint64(ph1[8:16], noteOff)
	le.PutUint64(ph1[32:40], uint64(note.Len()))
	le.PutUint64(ph1[40:48], uint64(note.Len()))
	le.PutUint64(ph1[48:56], 4)

	copy(out[codeOff:], code)
	copy(out[noteOff:], note.Bytes())
	return out
}

func TestCLIPackVariantDirAndAtomicVerify(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	distDir := filepath.Join(work, "dist")
	require.NoError(t, os.MkdirAll(filepath.Join(distDir, "app_v1"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(distDir, "app_v3"), 0o750))

	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildCLIExecutableRustStub(t, "minimal"), 0o755))

	sameDeps := []byte(`{"packages":[{"name":"app","version":"1.0.0","root":true},{"name":"libc","version":"0.2.192"}]}`)
	driftDeps := []byte(`{"packages":[{"name":"app","version":"1.0.0","root":true},{"name":"libc","version":"0.2.190"}]}`)
	require.NoError(t, os.WriteFile(filepath.Join(distDir, "app_v1", "app"), buildCLIPropAndDepELF(t, 1, sameDeps), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(distDir, "app_v3", "app"), buildCLIPropAndDepELF(t, 4, sameDeps), 0o755))

	for _, fmtVer := range []string{"2", "3"} {
		outPath := filepath.Join(work, "fat-v"+fmtVer)
		var stdout, stderr bytes.Buffer
		cmd := newPackCmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{
			flagStub, stubPath,
			flagVariantDir, distDir,
			flagPackVerify,
			flagFormatVersion, fmtVer,
			flagOutput, outPath,
		})
		require.NoError(t, cmd.Execute())
		assert.Contains(t, stderr.String(), "Discovered 2 variant(s)")
		assert.Contains(t, stdout.String(), "Verified: 2 variant(s) passed SHA-256 integrity and buildinfo drift checks")
		_, err := os.Stat(outPath)
		require.NoError(t, err)
	}

	// Drift fails atomically without modifying an existing output binary.
	driftDir := filepath.Join(work, "drift-dist")
	require.NoError(t, os.MkdirAll(driftDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(driftDir, "app_v1"), buildCLIPropAndDepELF(t, 1, sameDeps), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(driftDir, "app_v3"), buildCLIPropAndDepELF(t, 4, driftDeps), 0o755))
	existing := filepath.Join(work, "existing-release")
	sentinel := []byte("keep-me")
	require.NoError(t, os.WriteFile(existing, sentinel, 0o755))

	cmd := newPackCmd()
	cmd.SetArgs([]string{
		flagStub, stubPath,
		flagVariantDir, driftDir,
		flagPackVerify,
		flagOutput, existing,
	})
	err := cmd.Execute()
	require.ErrorIs(t, err, pack.ErrPostPackVerificationFailed)
	after, readErr := os.ReadFile(existing)
	require.NoError(t, readErr)
	assert.Equal(t, sentinel, after)

	// Invalid --variant-compression with --variant-dir fails after discovery.
	badCompCmd := newPackCmd()
	badCompCmd.SetArgs([]string{
		flagStub, stubPath,
		flagVariantDir, distDir,
		"--variant-compression", "v1=bogus",
		flagOutput, filepath.Join(work, "bad-comp-out"),
	})
	require.ErrorContains(t, badCompCmd.Execute(), "bogus")
}

func TestCLIPackVariantDirFlagConflicts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"empty_variant_dir", []string{flagVariantDir, "  ", flagOutput, testOutPath}, "cannot be empty"},
		{"with_manifest", []string{"--manifest", "pgo.yaml", flagVariantDir, "dist"}, "cannot be combined"},
		{"with_variant", []string{flagVariantDir, "dist", "-v", "v1=a", flagOutput, testOutPath}, "cannot be combined"},
		{"with_skip_elf", []string{flagVariantDir, "dist", flagSkipELFVal, flagOutput, testOutPath}, "cannot be combined"},
		{
			"missing_dir",
			[]string{
				flagStub, filepath.Join(t.TempDir(), "stub"),
				flagVariantDir, filepath.Join(t.TempDir(), "nope"),
				flagOutput, testOutPath,
			},
			"auto-discovering",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.name == "missing_dir" {
				// Write a dummy stub so stub resolution succeeds and we exercise resolveDirectPackVariants error wrapping.
				require.NoError(t, os.WriteFile(tc.args[1], syntheticRustStubBinary(t, "minimal"), 0o755))
			}
			cmd := newPackCmd()
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}
	var nilBuf bytes.Buffer
	printPostPackVerifySummary(&nilBuf, nil)
	assert.Empty(t, nilBuf.String())
}
