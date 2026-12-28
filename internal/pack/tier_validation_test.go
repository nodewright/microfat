package pack

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inlineArchPlatformELF(t *testing.T, machine elf.Machine, module string) []byte {
	t.Helper()
	data := inlinePlatformELF(t, module)
	binary.LittleEndian.PutUint16(data[elfEhdrMachineOff:elfEhdrMachineEnd], uint16(machine))
	return data
}

func appendPTNoteToDummyELF(t *testing.T, machine elf.Machine, notePayload []byte, oversized bool) []byte {
	t.Helper()
	path := createDummyELF(t, t.TempDir(), "rust-stub", uint16(machine), byte(elf.ELFCLASS64))
	base, err := os.ReadFile(path)
	require.NoError(t, err)

	// Rebuild a minimal valid 64-bit ELF with PT_LOAD + PT_NOTE without section headers.
	const phoff = 64
	const phCount = 2
	const phSize = 56
	hdrEnd := phoff + phCount*phSize
	text := []byte{0xc3} // ret
	textOff := uint64(hdrEnd)
	if len(base) > hdrEnd {
		text = base[64:]
	}
	noteOff := textOff + uint64(len(text))

	out := make([]byte, noteOff+uint64(len(notePayload)))
	copy(out[0:4], "\x7fELF")
	out[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	out[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	out[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(out[elfEhdrTypeOff:elfEhdrTypeEnd], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(out[elfEhdrMachineOff:elfEhdrMachineEnd], uint16(machine))
	binary.LittleEndian.PutUint32(out[elfEhdrVersionOff:elfEhdrVersionEnd], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(out[elfEhdrEntryOff:elfEhdrEntryEnd], platformBaseAddress+textOff)
	binary.LittleEndian.PutUint64(out[elfEhdrPhoffOff:elfEhdrPhoffEnd], phoff)
	binary.LittleEndian.PutUint16(out[elfEhdrEhsizeOff:elfEhdrEhsizeEnd], phoff)
	binary.LittleEndian.PutUint16(out[elfEhdrPhentsizeOff:elfEhdrPhentsizeEnd], phSize)
	binary.LittleEndian.PutUint16(out[elfEhdrPhnumOff:elfEhdrPhnumEnd], phCount)

	loadFilesz := noteOff - textOff + uint64(len(notePayload))
	writePhdr := func(idx int, pType elf.ProgType, flags elf.ProgFlag, off, vaddr, filesz, align uint64) {
		p := out[phoff+idx*phSize : phoff+(idx+1)*phSize]
		binary.LittleEndian.PutUint32(p[0:4], uint32(pType))
		binary.LittleEndian.PutUint32(p[4:8], uint32(flags))
		binary.LittleEndian.PutUint64(p[8:16], off)
		binary.LittleEndian.PutUint64(p[16:24], vaddr)
		binary.LittleEndian.PutUint64(p[24:32], vaddr)
		binary.LittleEndian.PutUint64(p[32:40], filesz)
		binary.LittleEndian.PutUint64(p[40:48], filesz)
		binary.LittleEndian.PutUint64(p[48:56], align)
	}
	writePhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_X, 0, platformBaseAddress, textOff+loadFilesz, 0x1000)
	noteFilesz := uint64(len(notePayload))
	if oversized {
		noteFilesz = maxStubNoteSegmentBytes + 1
	}
	writePhdr(1, elf.PT_NOTE, elf.PF_R, noteOff, platformBaseAddress+noteOff, noteFilesz, 4)

	copy(out[textOff:], text)
	copy(out[noteOff:], notePayload)
	return out
}

func encodeELFNote(order binary.ByteOrder, name string, noteType uint32, desc []byte) []byte {
	nameBytes := append([]byte(name), 0)
	namePad := make([]byte, alignUp4(uint64(len(nameBytes))))
	copy(namePad, nameBytes)
	descPad := make([]byte, alignUp4(uint64(len(desc))))
	copy(descPad, desc)

	buf := make([]byte, elfNoteHeaderSize+len(namePad)+len(descPad))
	order.PutUint32(buf[0:4], uint32(len(nameBytes)))
	order.PutUint32(buf[4:8], uint32(len(desc)))
	order.PutUint32(buf[8:12], noteType)
	copy(buf[elfNoteHeaderSize:], namePad)
	copy(buf[elfNoteHeaderSize+len(namePad):], descPad)
	return buf
}

func makeInlineTierELF(t *testing.T, machine elf.Machine, goarch, tierKey, tierVal string) string {
	t.Helper()
	mod := "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=" + goarch + "\n"
	if tierKey != "" {
		mod += "build\t" + tierKey + "=" + tierVal + "\n"
	}
	return writePlatformELF(t, inlineArchPlatformELF(t, machine, mod))
}

func TestPackValidateVariantAndStubTiers(t *testing.T) {
	t.Parallel()
	const preservedCanary = "preserve existing output"

	t.Run("amd64 go variants and stub tier enforcement", func(t *testing.T) {
		t.Parallel()
		stubV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v1")
		stubDefaultV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, "", "")
		stubV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")
		varV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v1")
		varV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")
		varV4 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v4")

		// Valid: v1 stub + v1/v3 variants.
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubDefaultV1
		opts.Variants = map[string]string{"v1": varV1, "v3": varV3}
		opts.OutputPath = filepath.Join(t.TempDir(), "ok-v1-stub.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		// Valid: v3 stub + v3/v4 variants (stub <= min(variants)).
		opts.StubPath = stubV3
		opts.Variants = map[string]string{"v3": varV3, "v4": varV4}
		opts.OutputPath = filepath.Join(t.TempDir(), "ok-v3-stub.fat")
		_, err = Pack(opts)
		require.NoError(t, err)

		// Invalid: v3 stub with v1 variant (SIGILL landmine), preserves existing output.
		badStubOut := filepath.Join(t.TempDir(), "bad-stub.fat")
		require.NoError(t, os.WriteFile(badStubOut, []byte(preservedCanary), 0o600))
		opts = DefaultOptions()
		opts.StubPath = stubV3
		opts.Variants = map[string]string{"v1": stubV1, "v3": varV3}
		opts.OutputPath = badStubOut
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "launcher stub compiled for")
		got, err := os.ReadFile(badStubOut)
		require.NoError(t, err)
		assert.Equal(t, preservedCanary, string(got))

		// Invalid: mislabelled GOAMD64=v3 binary in v1 slot.
		badVarOut := filepath.Join(t.TempDir(), "bad-var.fat")
		require.NoError(t, os.WriteFile(badVarOut, []byte(preservedCanary), 0o600))
		opts = DefaultOptions()
		opts.StubPath = stubV1
		opts.Variants = map[string]string{"v1": varV3}
		opts.OutputPath = badVarOut
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "declared as v1 was compiled for v3")
		got, err = os.ReadFile(badVarOut)
		require.NoError(t, err)
		assert.Equal(t, preservedCanary, string(got))

		// SkipELFValidation bypasses tier validation cleanly.
		opts.SkipELFValidation = true
		opts.OutputPath = filepath.Join(t.TempDir(), "skip.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
	})

	t.Run("arm64 DAG dominance and feature suffixes", func(t *testing.T) {
		t.Parallel()
		armArch := microarch.ArchARM64
		stubV80 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, "", "")
		stubV85 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.5")
		stubV86 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.6")
		stubV90 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v9.0")
		stubV80LSE := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.0,lse")
		stubV80Crypto := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.0,crypto")
		varV81LSE := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.1,lse")
		varV82Crypto := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.2,crypto")

		// v8.5 satisfies both v8.6 and v9.0 in ARM64 DAG.
		opts := DefaultOptions()
		opts.TargetArch = armArch
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubV85
		opts.Variants = map[string]string{"v8.6": stubV86, "v9.0": stubV90}
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-dag-ok.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		// v8.6 stub cannot satisfy v9.0 (DAG branch mismatch).
		opts.StubPath = stubV86
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-dag-v86.fat")
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "launcher stub compiled for")

		// v9.0 stub cannot satisfy v8.6.
		opts.StubPath = stubV90
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		// v8.0,lse stub cannot run with plain v8.0 variant, but can run with v8.1+.
		opts.StubPath = stubV80LSE
		opts.Variants = map[string]string{defaultARM64BuildTier: stubV80}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		opts.Variants = map[string]string{"v8.1": varV81LSE}
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-lse-ok.fat")
		_, err = Pack(opts)
		require.NoError(t, err)

		// Optional crypto suffix rejected on stub and on plain variant slot.
		opts.StubPath = stubV80Crypto
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "crypto")

		opts.StubPath = stubV80
		opts.Variants = map[string]string{defaultARM64BuildTier: stubV80LSE}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		opts.Variants = map[string]string{"v8.2": varV82Crypto}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
	})
}

func TestValidateELFBinaryGoArchAndTierSettings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		machine elf.Machine
		arch    string
		module  string
		wantErr string
	}{
		{
			name:    "GOARCH mismatch",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=arm64\n",
			wantErr: "GOARCH",
		},
		{
			name:    "inapplicable GOARM64 on amd64",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0\n",
			wantErr: "architecture-inapplicable GOARM64",
		},
		{
			name:    "inapplicable GOAMD64 on arm64",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\n",
			wantErr: "architecture-inapplicable GOAMD64",
		},
		{
			name:    "invalid GOAMD64 tier",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v9\n",
			wantErr: "invalid GOAMD64",
		},
		{
			name:    "duplicate conflicting GOAMD64",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\nbuild\tGOAMD64=v3\n",
			wantErr: "duplicate conflicting buildinfo setting GOAMD64",
		},
		{
			name:    "invalid GOARM64 base tier",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v7.0\n",
			wantErr: "invalid GOARM64 setting",
		},
		{
			name:    "empty GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,\n",
			wantErr: "empty GOARM64 feature suffix",
		},
		{
			name:    "duplicate GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,lse,lse\n",
			wantErr: "duplicate GOARM64 feature suffix",
		},
		{
			name:    "unknown GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,sve9\n",
			wantErr: "unknown GOARM64 feature suffix",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writePlatformELF(t, inlineArchPlatformELF(t, tc.machine, tc.module))
			err := ValidateELFBinary(path, testOSLinux, tc.arch)
			require.ErrorIs(t, err, ErrInvalidELF)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestMicrofatStubProvenanceNoteValidation(t *testing.T) {
	t.Parallel()
	varAMD64V1 := createDummyELF(t, t.TempDir(), "thirdparty-v1", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))
	varARM64V80 := createDummyELF(t, t.TempDir(), "thirdparty-v80", uint16(elf.EM_AARCH64), byte(elf.ELFCLASS64))

	t.Run("accepts valid amd64 and arm64 rust stub notes", func(t *testing.T) {
		t.Parallel()
		gnuNote := encodeELFNote(binary.LittleEndian, "GNU", 3, []byte{1, 2, 3, 4})
		amdNote := encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
			[]byte("stub_impl=rust\nprofile=minimal\ntarget_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"))
		stubAMD := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64, append(gnuNote, amdNote...), false))

		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubAMD
		opts.Variants = map[string]string{"v1": varAMD64V1}
		opts.OutputPath = filepath.Join(t.TempDir(), "rust-amd.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		armNote := encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
			[]byte("stub_impl=rust\nprofile=full\ntarget_triple=aarch64-unknown-linux-musl\nbaseline_tier=v8.0\n"))
		stubARM := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_AARCH64, armNote, false))
		opts = DefaultOptions()
		opts.TargetArch = microarch.ArchARM64
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubARM
		opts.Variants = map[string]string{defaultARM64BuildTier: varARM64V80}
		opts.OutputPath = filepath.Join(t.TempDir(), "rust-arm.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
	})

	t.Run("accepts third-party non-Go ELF without stub note", func(t *testing.T) {
		t.Parallel()
		gnuOnly := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64,
			encodeELFNote(binary.LittleEndian, "GNU", 3, []byte{9, 8, 7, 6}), false))
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = gnuOnly
		opts.Variants = map[string]string{"v1": varAMD64V1}
		opts.OutputPath = filepath.Join(t.TempDir(), "thirdparty.fat")
		_, err := Pack(opts)
		require.NoError(t, err)
	})

	t.Run("rejects incompatible and malformed stub notes", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			note      []byte
			oversized bool
			wantErr   string
		}{
			{
				name: "incompatible baseline tier",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v3\n")),
				wantErr: "baseline_tier v3",
			},
			{
				name: "mismatched target triple",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=aarch64-unknown-linux-musl\nbaseline_tier=v1\n")),
				wantErr: "target_triple",
			},
			{
				name: "invalid baseline tier",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v99\n")),
				wantErr: "invalid baseline_tier",
			},
			{
				name: "malformed note line",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("not_a_kv_pair\n")),
				wantErr: "malformed key=value line",
			},
			{
				name: "invalid UTF-8 note desc",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte{0xff, 0xfe}),
				wantErr: "invalid UTF-8",
			},
			{
				name: "duplicate conflicting note key",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("profile=minimal\nprofile=full\n")),
				wantErr: "duplicate conflicting key",
			},
			{
				name:    "truncated note header",
				note:    []byte{1, 2, 3},
				wantErr: "truncated ELF note header",
			},
			{
				name: "truncated note name",
				note: func() []byte {
					b := make([]byte, elfNoteHeaderSize)
					binary.LittleEndian.PutUint32(b[0:4], 100)
					return b
				}(),
				wantErr: "truncated ELF note name",
			},
			{
				name: "truncated note descriptor",
				note: func() []byte {
					b := make([]byte, elfNoteHeaderSize+8)
					binary.LittleEndian.PutUint32(b[0:4], 8)
					binary.LittleEndian.PutUint32(b[4:8], 100)
					copy(b[elfNoteHeaderSize:], microfatStubNoteName)
					return b
				}(),
				wantErr: "truncated ELF note descriptor",
			},
			{
				name:      "oversized note segment",
				note:      []byte{0, 0, 0, 0},
				oversized: true,
				wantErr:   "exceeds budget",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				stubPath := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64, tc.note, tc.oversized))
				opts := DefaultOptions()
				opts.Compression = codec.AlgorithmNone
				opts.StubPath = stubPath
				opts.Variants = map[string]string{"v1": varAMD64V1}
				opts.OutputPath = filepath.Join(t.TempDir(), "bad.fat")
				_, err := Pack(opts)
				require.ErrorIs(t, err, ErrInvalidELF)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})
}

func TestRealGoCompiledTierValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(src, []byte("package main\nfunc main() { println(\"ok\") }\n"), 0o600))

	buildGo := func(name, arch, tierEnv string) string {
		out := filepath.Join(dir, name)
		ctx, cancel := context.WithTimeout(t.Context(), platformBuildTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags=-s -w", "-o", out, src)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, tierEnv, "GOTOOLCHAIN=local")
		msg, err := cmd.CombinedOutput()
		require.NoError(t, err, "go build %s failed: %s", name, msg)
		return out
	}

	amdV1 := buildGo("amd-v1", "amd64", "GOAMD64=v1")
	amdV3 := buildGo("amd-v3", "amd64", "GOAMD64=v3")
	armV85 := buildGo("arm-v85", "arm64", "GOARM64=v8.5")
	armV86 := buildGo("arm-v86", "arm64", "GOARM64=v8.6")
	armV90 := buildGo("arm-v90", "arm64", "GOARM64=v9.0")

	// Reject real stripped GOAMD64=v3 stub packed with GOAMD64=v1 variant.
	opts := DefaultOptions()
	opts.Compression = codec.AlgorithmNone
	opts.StubPath = amdV3
	opts.Variants = map[string]string{"v1": amdV1, "v3": amdV3}
	opts.OutputPath = filepath.Join(dir, "amd-bad.fat")
	_, err := Pack(opts)
	require.ErrorIs(t, err, ErrInvalidELF)

	// Accept real stripped GOAMD64=v1 stub packed with GOAMD64=v1 and GOAMD64=v3 variants.
	opts.StubPath = amdV1
	opts.OutputPath = filepath.Join(dir, "amd-ok.fat")
	_, err = Pack(opts)
	require.NoError(t, err)

	// Accept real stripped GOARM64=v8.5 stub with v8.6 + v9.0 variants; reject v8.6 stub.
	opts = DefaultOptions()
	opts.TargetArch = microarch.ArchARM64
	opts.Compression = codec.AlgorithmNone
	opts.StubPath = armV85
	opts.Variants = map[string]string{"v8.6": armV86, "v9.0": armV90}
	opts.OutputPath = filepath.Join(dir, "arm-ok.fat")
	_, err = Pack(opts)
	require.NoError(t, err)

	opts.StubPath = armV86
	opts.OutputPath = filepath.Join(dir, "arm-bad.fat")
	_, err = Pack(opts)
	require.ErrorIs(t, err, ErrInvalidELF)
}

func TestTierHelperEdgeCases(t *testing.T) {
	t.Parallel()
	_, _, _, err := extractGoTierFromBuildInfo(&buildinfo.BuildInfo{}, "mips64")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported target architecture")

	assert.Equal(t, microarch.ArchARM64, canonicalArch("aarch64"))
	assert.Equal(t, microarch.ArchAMD64, canonicalArch("x86-64"))

	// Direct read error paths on missing inputs.
	err = validateVariantMicroarchTier("v1", filepath.Join(t.TempDir(), "missing"), testArchAMD64)
	require.ErrorIs(t, err, ErrInvalidELF)
	err = validateStubMicroarchTier(filepath.Join(t.TempDir(), "missing"), testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)

	// Non-ELF file passed to tier helpers fails cleanly with ErrInvalidELF.
	badELF := writePlatformELF(t, []byte("not-an-elf-binary"))
	err = validateVariantMicroarchTier("v1", badELF, testArchAMD64)
	require.ErrorIs(t, err, ErrInvalidELF)
	err = validateStubMicroarchTier(badELF, testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)

	// PT_NOTE segment beyond EOF fails cleanly.
	beyondEOF := appendPTNoteToDummyELF(t, elf.EM_X86_64, []byte("short"), false)
	// Point PT_NOTE filesz past EOF in the second program header (offset 64+56 = 120).
	binary.LittleEndian.PutUint64(beyondEOF[120+32:120+40], 1024)
	beyondPath := writePlatformELF(t, beyondEOF)
	err = validateStubMicroarchTier(beyondPath, testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)
	assert.Contains(t, err.Error(), "extends beyond file size")
}

func TestValidateELFPlatformWrapper(t *testing.T) {
	t.Parallel()
	data := inlineArchPlatformELF(t, elf.EM_X86_64, "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\n")
	f, err := readExecutableELF(data)
	require.NoError(t, err)
	require.NoError(t, validateELFPlatform(data, f, testOSLinux, testArchAMD64))
	_ = strings.Builder{}
	_ = bytes.NewReader(nil)
}

func encodeGNUPropertyDesc(order binary.ByteOrder, items [][2]any) []byte {
	var buf bytes.Buffer
	for _, item := range items {
		prType := item[0].(uint32)
		prData := item[1].([]byte)
		var hdr [gnuPropHeaderSize]byte
		order.PutUint32(hdr[0:4], prType)
		order.PutUint32(hdr[4:8], uint32(len(prData)))
		buf.Write(hdr[:])
		buf.Write(prData)
		padded := alignUp8(uint64(gnuPropHeaderSize + len(prData)))
		for uint64(gnuPropHeaderSize+len(prData)) < padded {
			buf.WriteByte(0)
			prData = append(prData, 0)
		}
	}
	return buf.Bytes()
}

func encodeELFNoteWithAlign(order binary.ByteOrder, pAlign uint64, name string, noteType uint32, desc []byte) []byte {
	nameBytes := append([]byte(name), 0)
	var nameStep, descStep uint64
	if pAlign == elfNoteAlign8 {
		nameStep = alignUp8(elfNoteHeaderSize+uint64(len(nameBytes))) - elfNoteHeaderSize
		descStep = alignUp8(uint64(len(desc)))
	} else {
		nameStep = alignUp4(uint64(len(nameBytes)))
		descStep = alignUp4(uint64(len(desc)))
	}
	buf := make([]byte, elfNoteHeaderSize+nameStep+descStep)
	order.PutUint32(buf[0:4], uint32(len(nameBytes)))
	order.PutUint32(buf[4:8], uint32(len(desc)))
	order.PutUint32(buf[8:12], noteType)
	copy(buf[elfNoteHeaderSize:], nameBytes)
	copy(buf[elfNoteHeaderSize+nameStep:], desc)
	return buf
}

func encodeX86ISA1Note(order binary.ByteOrder, pAlign uint64, mask uint32) []byte {
	var maskBuf [4]byte
	order.PutUint32(maskBuf[:], mask)
	desc := encodeGNUPropertyDesc(order, [][2]any{
		{uint32(0xc0008000), []byte{1, 0, 0, 0}}, // unrelated GNU_PROPERTY_X86_ISA_1_USED
		{gnuPropertyX86ISA1Needed, maskBuf[:]},
	})
	return encodeELFNoteWithAlign(order, pAlign, gnuNoteOwner, ntGNUPropertyType0, desc)
}

type noteSegmentSpec struct {
	pAlign         uint64
	payload        []byte
	fileszOverride *uint64
	offOverride    *uint64
}

func buildMultiNoteDummyELF(t *testing.T, machine elf.Machine, dataEnc byte, segments []noteSegmentSpec) []byte {
	t.Helper()
	order := binary.ByteOrder(binary.LittleEndian)
	if dataEnc == byte(elf.ELFDATA2MSB) {
		order = binary.BigEndian
	}
	const phoff = 64
	const phSize = 56
	phCount := 1 + len(segments)
	hdrEnd := phoff + phCount*phSize
	text := []byte{0xc3} // ret
	textOff := uint64(hdrEnd)

	var body bytes.Buffer
	body.Write(text)
	// Pad to 8-byte boundary before note segments.
	for (textOff+uint64(body.Len()))%8 != 0 {
		body.WriteByte(0)
	}
	noteOffsets := make([]uint64, len(segments))
	for i, seg := range segments {
		noteOffsets[i] = textOff + uint64(body.Len())
		body.Write(seg.payload)
		for (textOff+uint64(body.Len()))%8 != 0 {
			body.WriteByte(0)
		}
	}

	out := make([]byte, textOff+uint64(body.Len()))
	copy(out[0:4], "\x7fELF")
	out[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	out[elf.EI_DATA] = dataEnc
	out[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	order.PutUint16(out[elfEhdrTypeOff:elfEhdrTypeEnd], uint16(elf.ET_EXEC))
	order.PutUint16(out[elfEhdrMachineOff:elfEhdrMachineEnd], uint16(machine))
	order.PutUint32(out[elfEhdrVersionOff:elfEhdrVersionEnd], uint32(elf.EV_CURRENT))
	order.PutUint64(out[elfEhdrEntryOff:elfEhdrEntryEnd], platformBaseAddress+textOff)
	order.PutUint64(out[elfEhdrPhoffOff:elfEhdrPhoffEnd], phoff)
	order.PutUint16(out[elfEhdrEhsizeOff:elfEhdrEhsizeEnd], phoff)
	order.PutUint16(out[elfEhdrPhentsizeOff:elfEhdrPhentsizeEnd], phSize)
	order.PutUint16(out[elfEhdrPhnumOff:elfEhdrPhnumEnd], uint16(phCount))

	writePhdr := func(idx int, pType elf.ProgType, flags elf.ProgFlag, off, vaddr, filesz, align uint64) {
		p := out[phoff+idx*phSize : phoff+(idx+1)*phSize]
		order.PutUint32(p[0:4], uint32(pType))
		order.PutUint32(p[4:8], uint32(flags))
		order.PutUint64(p[8:16], off)
		order.PutUint64(p[16:24], vaddr)
		order.PutUint64(p[24:32], vaddr)
		order.PutUint64(p[32:40], filesz)
		order.PutUint64(p[40:48], filesz)
		order.PutUint64(p[48:56], align)
	}
	writePhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_X, 0, platformBaseAddress, uint64(len(out)), 0x1000)
	for i, seg := range segments {
		off := noteOffsets[i]
		if seg.offOverride != nil {
			off = *seg.offOverride
		}
		filesz := uint64(len(seg.payload))
		if seg.fileszOverride != nil {
			filesz = *seg.fileszOverride
		}
		writePhdr(1+i, elf.PT_NOTE, elf.PF_R, off, platformBaseAddress+off, filesz, seg.pAlign)
	}
	copy(out[textOff:], body.Bytes())
	return out
}

func TestGNUPropertyX86ISA1TierValidation(t *testing.T) {
	t.Parallel()

	t.Run("p_align 8 and p_align 4 for v1 through v4", func(t *testing.T) {
		t.Parallel()
		masks := []struct {
			tier string
			mask uint32
		}{
			{"v1", gnuPropX86ISA1NeededBase},
			{"v2", gnuPropX86ISA1NeededV2},
			{"v3", gnuPropX86ISA1NeededV3},
			{"v4", gnuPropX86ISA1NeededV4},
		}
		for _, pAlign := range []uint64{4, 8} {
			for _, tc := range masks {
				elfBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
					{pAlign: pAlign, payload: encodeX86ISA1Note(binary.LittleEndian, pAlign, tc.mask)},
				})
				p := writePlatformELF(t, elfBytes)

				var warnings []string
				err := ValidateELFVariantTier(tc.tier, p, microarch.ArchAMD64, TierValidationOptions{
					EmitAbsentNoteWarning: true,
					Warn: func(f string, a ...any) {
						warnings = append(warnings, fmt.Sprintf(f, a...))
					},
				})
				require.NoError(t, err, "pAlign=%d tier=%s", pAlign, tc.tier)
				assert.Empty(t, warnings)
			}
		}
	})

	t.Run("lower tier satisfies higher slot, higher tier rejected fail-closed in lower slot", func(t *testing.T) {
		t.Parallel()
		v1Note := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededBase)},
		})
		v1Path := writePlatformELF(t, v1Note)
		require.NoError(t, ValidateELFVariantTier("v3", v1Path, microarch.ArchAMD64, TierValidationOptions{}))

		v3Note := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededV3)},
		})
		v3Path := writePlatformELF(t, v3Note)

		err := ValidateELFVariantTier("v1", v3Path, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v3 per NT_GNU_PROPERTY_TYPE_0")

		// Combined mask (v1 | v3) requires v3.
		combNote := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededBase)},
			{pAlign: 4, payload: encodeX86ISA1Note(binary.LittleEndian, 4, gnuPropX86ISA1NeededV3)},
		})
		combPath := writePlatformELF(t, combNote)
		err = ValidateELFVariantTier("v2", combPath, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v3 per NT_GNU_PROPERTY_TYPE_0")

		// Zero bitmask in present ISA_1_NEEDED defaults to v1.
		zeroNote := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, 0)},
		})
		zeroPath := writePlatformELF(t, zeroNote)
		require.NoError(t, ValidateELFVariantTier("v1", zeroPath, microarch.ArchAMD64, TierValidationOptions{}))
	})

	t.Run("big endian note decoding", func(t *testing.T) {
		t.Parallel()
		beBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2MSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.BigEndian, 8, gnuPropX86ISA1NeededV4)},
		})
		bePath := writePlatformELF(t, beBytes)
		err := ValidateELFVariantTier("v3", bePath, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v4")
		require.NoError(t, ValidateELFVariantTier("v4", bePath, microarch.ArchAMD64, TierValidationOptions{}))
	})

	t.Run("unknown bitmasks fail closed and override with warning", func(t *testing.T) {
		t.Parallel()
		unknownBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, 0x10)},
		})
		unknownPath := writePlatformELF(t, unknownBytes)
		err := ValidateELFVariantTier("v4", unknownPath, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x10")

		var warnings []string
		err = ValidateELFVariantTier("v4", unknownPath, microarch.ArchAMD64, TierValidationOptions{
			AllowMismatch: true,
			Warn: func(f string, a ...any) {
				warnings = append(warnings, fmt.Sprintf(f, a...))
			},
		})
		require.NoError(t, err)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "[OVERRIDDEN]")
		assert.Contains(t, warnings[0], "0x10")
	})

	t.Run("malformed, truncated, and oversized PT_NOTE fail closed even with AllowMismatch", func(t *testing.T) {
		t.Parallel()
		truncPropHdr := encodeELFNoteWithAlign(binary.LittleEndian, 8, gnuNoteOwner, ntGNUPropertyType0, []byte{1, 2, 3})
		oobPropData := encodeELFNoteWithAlign(binary.LittleEndian, 8, gnuNoteOwner, ntGNUPropertyType0,
			[]byte{0x02, 0x80, 0x00, 0xc0, 0x20, 0x00, 0x00, 0x00, 1, 2})
		badDataSz := encodeELFNoteWithAlign(binary.LittleEndian, 8, gnuNoteOwner, ntGNUPropertyType0,
			encodeGNUPropertyDesc(binary.LittleEndian, [][2]any{{gnuPropertyX86ISA1Needed, []byte{1, 2, 3, 4, 5, 6, 7, 8}}}))
		truncNoteName := []byte{
			10, 0, 0, 0, // namesz=10
			0, 0, 0, 0, // descsz=0
			5, 0, 0, 0, // type=5
			'G', 'N', 'U', 0,
		}
		truncNoteDesc := []byte{
			4, 0, 0, 0, // namesz=4
			32, 0, 0, 0, // descsz=32
			5, 0, 0, 0, // type=5
			'G', 'N', 'U', 0,
			1, 2, 3, 4,
		}

		oversizedSingle := uint64(maxVariantNoteSegmentBytes + 1)
		aggNote := make([]byte, maxVariantNoteSegmentBytes)
		aggExtra := uint64(16)
		beyondEOF := uint64(4096)

		cases := []struct {
			name     string
			segments []noteSegmentSpec
			wantErr  string
		}{
			{
				name:     "truncated GNU property header",
				segments: []noteSegmentSpec{{pAlign: 8, payload: truncPropHdr}},
				wantErr:  "truncated GNU property header",
			},
			{
				name:     "out of bounds GNU property data",
				segments: []noteSegmentSpec{{pAlign: 8, payload: oobPropData}},
				wantErr:  "truncated GNU property data",
			},
			{
				name:     "invalid GNU_PROPERTY_X86_ISA_1_NEEDED size",
				segments: []noteSegmentSpec{{pAlign: 8, payload: badDataSz}},
				wantErr:  "invalid GNU_PROPERTY_X86_ISA_1_NEEDED size",
			},
			{
				name:     "truncated ELF note header",
				segments: []noteSegmentSpec{{pAlign: 8, payload: []byte{1, 2, 3}}},
				wantErr:  "truncated ELF note header",
			},
			{
				name:     "truncated ELF note name in p_align 8",
				segments: []noteSegmentSpec{{pAlign: 8, payload: truncNoteName}},
				wantErr:  "truncated ELF note name",
			},
			{
				name:     "truncated ELF note descriptor in p_align 8",
				segments: []noteSegmentSpec{{pAlign: 8, payload: truncNoteDesc}},
				wantErr:  "truncated ELF note descriptor",
			},
			{
				name:     "single PT_NOTE exceeds 1 MiB budget",
				segments: []noteSegmentSpec{{pAlign: 8, payload: []byte{0, 0, 0, 0}, fileszOverride: &oversizedSingle}},
				wantErr:  "exceeds budget",
			},
			{
				name: "aggregate PT_NOTE exceeds 2 MiB budget",
				segments: []noteSegmentSpec{
					{pAlign: 8, payload: aggNote},
					{pAlign: 8, payload: aggNote},
					{pAlign: 8, payload: []byte{0}, fileszOverride: &aggExtra},
				},
				wantErr: "aggregate PT_NOTE bytes",
			},
			{
				name:     "PT_NOTE extends beyond EOF",
				segments: []noteSegmentSpec{{pAlign: 8, payload: []byte{0}, fileszOverride: &beyondEOF}},
				wantErr:  "extends beyond file size",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				p := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), tc.segments))
				err := ValidateELFVariantTier("v1", p, microarch.ArchAMD64, TierValidationOptions{AllowMismatch: true})
				require.ErrorIs(t, err, ErrInvalidELF)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})

	t.Run("absent note warning restricted to amd64 and gated by EmitAbsentNoteWarning", func(t *testing.T) {
		t.Parallel()
		amdNoNote := createDummyELF(t, t.TempDir(), "amd-no-note", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))
		armNoNote := createDummyELF(t, t.TempDir(), "arm-no-note", uint16(elf.EM_AARCH64), byte(elf.ELFCLASS64))
		armWithNote := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_AARCH64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: 8, payload: encodeELFNoteWithAlign(binary.LittleEndian, 8, gnuNoteOwner, 3, []byte{1, 2, 3, 4})},
		}))

		// amd64 with EmitAbsentNoteWarning=true emits exactly one diagnostic warning.
		var amdWarns []string
		require.NoError(t, ValidateELFVariantTier("v1", amdNoNote, microarch.ArchAMD64, TierValidationOptions{
			EmitAbsentNoteWarning: true,
			Warn: func(f string, a ...any) {
				amdWarns = append(amdWarns, fmt.Sprintf(f, a...))
			},
		}))
		require.Len(t, amdWarns, 1)
		assert.Contains(t, amdWarns[0],
			"has no NT_GNU_PROPERTY_TYPE_0 x86 ISA tier note; declared tier v1 could not be verified from ELF metadata")

		// amd64 with EmitAbsentNoteWarning=false emits zero warnings.
		var silentWarns []string
		require.NoError(t, ValidateELFVariantTier("v1", amdNoNote, microarch.ArchAMD64, TierValidationOptions{
			EmitAbsentNoteWarning: false,
			Warn: func(f string, a ...any) {
				silentWarns = append(silentWarns, fmt.Sprintf(f, a...))
			},
		}))
		assert.Empty(t, silentWarns)

		// arm64 non-Go variants never emit x86 property-note warnings even when EmitAbsentNoteWarning=true.
		for _, armPath := range []string{armNoNote, armWithNote} {
			var armWarns []string
			require.NoError(t, ValidateELFVariantTier(defaultARM64BuildTier, armPath, microarch.ArchARM64, TierValidationOptions{
				EmitAbsentNoteWarning: true,
				Warn: func(f string, a ...any) {
					armWarns = append(armWarns, fmt.Sprintf(f, a...))
				},
			}))
			assert.Empty(t, armWarns)
		}
	})
}

func TestPackAndV3StreamAllowTierMismatchAndStubProperties(t *testing.T) {
	t.Parallel()

	stubV1 := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
		{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededBase)},
	}))
	stubV3 := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
		{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededV3)},
	}))
	stubUnknown := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
		{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, 0x20)},
	}))
	varV1 := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
		{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededBase)},
	}))
	varV3 := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
		{pAlign: 8, payload: encodeX86ISA1Note(binary.LittleEndian, 8, gnuPropX86ISA1NeededV3)},
	}))

	t.Run("format v2 pack rejects v3 in v1 slot and allows with AllowTierMismatch", func(t *testing.T) {
		t.Parallel()
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubV1
		opts.Variants = map[string]string{"v1": varV3, "v3": varV3}
		opts.OutputPath = filepath.Join(t.TempDir(), "fail.fat")
		_, err := Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v3")

		var warnings []string
		opts.AllowTierMismatch = true
		opts.WarnFunc = func(f string, a ...any) {
			warnings = append(warnings, fmt.Sprintf(f, a...))
		}
		opts.OutputPath = filepath.Join(t.TempDir(), "override.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
		require.NotEmpty(t, warnings)
		assert.Contains(t, warnings[0], "[OVERRIDDEN]")
	})

	t.Run("go buildinfo mismatch overridden when AllowTierMismatch is true", func(t *testing.T) {
		t.Parallel()
		goStubV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v1")
		goStubV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")
		goVarV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")

		var warnings []string
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = goStubV3
		opts.Variants = map[string]string{"v1": goVarV3}
		opts.AllowTierMismatch = true
		opts.WarnFunc = func(f string, a ...any) {
			warnings = append(warnings, fmt.Sprintf(f, a...))
		}
		opts.OutputPath = filepath.Join(t.TempDir(), "go-override.fat")
		_, err := Pack(opts)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(warnings), 2)
		assert.Contains(t, warnings[0], "[OVERRIDDEN]")
		assert.Contains(t, warnings[1], "[OVERRIDDEN]")

		// Also verify arm64 optional crypto stub override path.
		armCryptoStub := makeInlineTierELF(t, elf.EM_AARCH64, microarch.ArchARM64, goBuildInfoARM64Key, "v8.0,crypto")
		armV80 := makeInlineTierELF(t, elf.EM_AARCH64, microarch.ArchARM64, goBuildInfoARM64Key, "v8.0")
		var armWarns []string
		armOpts := DefaultOptions()
		armOpts.TargetArch = microarch.ArchARM64
		armOpts.Compression = codec.AlgorithmNone
		armOpts.StubPath = armCryptoStub
		armOpts.Variants = map[string]string{defaultARM64BuildTier: armV80}
		armOpts.AllowTierMismatch = true
		armOpts.WarnFunc = func(f string, a ...any) {
			armWarns = append(armWarns, fmt.Sprintf(f, a...))
		}
		armOpts.OutputPath = filepath.Join(t.TempDir(), "arm-override.fat")
		_, err = Pack(armOpts)
		require.NoError(t, err)
		require.NotEmpty(t, armWarns)
		assert.Contains(t, armWarns[0], "[OVERRIDDEN]")
		_ = goStubV1
	})

	t.Run("stub NT_GNU_PROPERTY_TYPE_0 and MICROFAT provenance checks", func(t *testing.T) {
		t.Parallel()
		// v3 stub rejected with v1 variant.
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubV3
		opts.Variants = map[string]string{"v1": varV1}
		opts.OutputPath = filepath.Join(t.TempDir(), "stub-v3-fail.fat")
		_, err := Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "launcher stub requires x86-64 v3 per NT_GNU_PROPERTY_TYPE_0")

		// v3 stub overridden with AllowTierMismatch.
		var stubWarns []string
		opts.AllowTierMismatch = true
		opts.WarnFunc = func(f string, a ...any) { stubWarns = append(stubWarns, fmt.Sprintf(f, a...)) }
		opts.OutputPath = filepath.Join(t.TempDir(), "stub-v3-override.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
		require.NotEmpty(t, stubWarns)
		assert.Contains(t, stubWarns[0], "[OVERRIDDEN]")

		// Unknown mask on stub rejected and overridden.
		opts.AllowTierMismatch = false
		opts.StubPath = stubUnknown
		opts.WarnFunc = nil
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x20")

		var unkWarns []string
		opts.AllowTierMismatch = true
		opts.WarnFunc = func(f string, a ...any) { unkWarns = append(unkWarns, fmt.Sprintf(f, a...)) }
		opts.OutputPath = filepath.Join(t.TempDir(), "stub-unk-override.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
		require.NotEmpty(t, unkWarns)
		assert.Contains(t, unkWarns[0], "[OVERRIDDEN]")

		// MICROFAT provenance baseline_tier=v3 with v1 variant overridden via AllowTierMismatch.
		provStub := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64,
			encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
				[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v3\n")), false))
		var provWarns []string
		opts.StubPath = provStub
		opts.WarnFunc = func(f string, a ...any) { provWarns = append(provWarns, fmt.Sprintf(f, a...)) }
		opts.OutputPath = filepath.Join(t.TempDir(), "stub-prov-override.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
		require.NotEmpty(t, provWarns)
		assert.Contains(t, provWarns[0], "[OVERRIDDEN]")
	})

	t.Run("V3StreamPacker concurrent AddVariant serializes WarnFunc under -race", func(t *testing.T) {
		t.Parallel()
		noNoteV1 := createDummyELF(t, t.TempDir(), "no-note-v1", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))
		noNoteV2 := createDummyELF(t, t.TempDir(), "no-note-v2", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))
		noNoteV4 := createDummyELF(t, t.TempDir(), "no-note-v4", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))

		// Intentionally share an unsynchronized slice in WarnFunc to prove safeWarnFunc serializes calls under -race.
		var warnings []string
		opts := DefaultOptions()
		opts.FormatVersion = format.FormatVersion3
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubV1
		opts.OutputPath = filepath.Join(t.TempDir(), "stream.fat")
		opts.AllowTierMismatch = true
		opts.Variants = map[string]string{
			"v1": noNoteV1,
			"v2": noNoteV2,
			"v3": varV3,
			"v4": noNoteV4,
		}
		opts.WarnFunc = func(f string, a ...any) {
			warnings = append(warnings, fmt.Sprintf(f, a...))
		}

		packer, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = packer.Close() }()

		var wg sync.WaitGroup
		errs := make(chan error, len(opts.Variants))
		for lvl, p := range opts.Variants {
			wg.Add(1)
			go func(level, path string) {
				defer wg.Done()
				errs <- packer.AddVariant(t.Context(), level, path)
			}(lvl, p)
		}
		wg.Wait()
		close(errs)
		for addErr := range errs {
			require.NoError(t, addErr)
		}
		_, err = packer.Finish(t.Context())
		require.NoError(t, err)
		assert.Len(t, warnings, 3, "each of the 3 variants lacking NT_GNU_PROPERTY_TYPE_0 emits exactly one warning")
	})

	t.Run("real gcc binary with NT_GNU_PROPERTY_TYPE_0", func(t *testing.T) {
		t.Parallel()
		if runtime.GOARCH != microarch.ArchAMD64 {
			t.Skip("real x86-64 gcc note test requires amd64 host")
		}
		if _, err := exec.LookPath("gcc"); err != nil {
			t.Skip("gcc not available")
		}
		dir := t.TempDir()
		src := filepath.Join(dir, "main.c")
		require.NoError(t, os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o600))
		bin := filepath.Join(dir, "prog")
		ctx, cancel := context.WithTimeout(t.Context(), platformBuildTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "gcc", "-march=x86-64-v3", "-Wl,-z,x86-64-v3", src, "-o", bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("gcc -Wl,-z,x86-64-v3 unsupported: %s", out)
		}
		err = ValidateELFVariantTier("v1", bin, microarch.ArchAMD64, TierValidationOptions{})
		if err == nil {
			// Some older linkers ignore -Wl,-z,x86-64-v3 without -fcf-protection / note support.
			t.Skip("linker did not emit x86-64-v3 ISA_1_NEEDED property")
		}
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v3")
		require.NoError(t, ValidateELFVariantTier("v3", bin, microarch.ArchAMD64, TierValidationOptions{}))
	})

	t.Run("stub malformed PT_NOTE and note short-read error paths", func(t *testing.T) {
		t.Parallel()
		// Non-Go amd64 stub with a truncated NT_GNU_PROPERTY_TYPE_0 descriptor fails closed.
		badStubNote := encodeELFNoteWithAlign(binary.LittleEndian, elfNoteAlign8, gnuNoteOwner, ntGNUPropertyType0, []byte{1, 2, 3})
		badStubBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: badStubNote},
		})
		badStubPath := writePlatformELF(t, badStubBytes)
		err := validateStubMicroarchTierWithOptions(badStubPath, microarch.ArchAMD64, []string{"v1"}, false, nil)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "inspecting stub NT_GNU_PROPERTY_TYPE_0")

		// Short read while reading PT_NOTE segment returns error cleanly.
		okNote := encodeX86ISA1Note(binary.LittleEndian, elfNoteAlign8, gnuPropX86ISA1NeededBase)
		okELFBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: okNote},
		})
		ef, err := elf.NewFile(bytes.NewReader(okELFBytes))
		require.NoError(t, err)
		defer func() { _ = ef.Close() }()

		_, _, err = extractX86ISA1NeededReaderAt(shortReadAtStub{}, uint64(len(okELFBytes)), ef)
		require.Error(t, err)
	})
}

type shortReadAtStub struct{}

func (shortReadAtStub) ReadAt([]byte, int64) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestELFNoteUnpaddedFinalDescriptorAndAlignFallback(t *testing.T) {
	t.Parallel()
	le := binary.LittleEndian

	encodeUnpaddedNote := func(owner string, noteType uint32, desc []byte) []byte {
		var buf bytes.Buffer
		nameBytes := append([]byte(owner), 0)
		_ = binary.Write(&buf, le, uint32(len(nameBytes)))
		_ = binary.Write(&buf, le, uint32(len(desc)))
		_ = binary.Write(&buf, le, noteType)
		buf.Write(nameBytes)
		for buf.Len()%4 != 0 {
			buf.WriteByte(0)
		}
		buf.Write(desc)
		return buf.Bytes()
	}

	t.Run("iterateELFNotes_unpadded_eof_and_partial_padding", func(t *testing.T) {
		t.Parallel()
		// 5-byte descriptor ending right at EOF (unpadded) succeeds for both align 4 and align 8.
		desc := []byte{1, 2, 3, 4, 5}
		unpadded := encodeUnpaddedNote("GNU", 1, desc)
		for _, pAlign := range []uint64{elfNoteAlign, elfNoteAlign8} {
			var gotDesc []byte
			err := iterateELFNotes(unpadded, le, pAlign, func(owner string, noteType uint32, d []byte) (bool, error) {
				assert.Equal(t, "GNU", owner)
				assert.Equal(t, uint32(1), noteType)
				gotDesc = append([]byte(nil), d...)
				return false, nil
			})
			require.NoError(t, err)
			assert.Equal(t, desc, gotDesc)
		}

		// Partial alignment padding (1 extra byte, < 4-byte aligned step) must still fail closed.
		partial := append(append([]byte(nil), unpadded...), 0x00)
		err := iterateELFNotes(partial, le, elfNoteAlign, func(string, uint32, []byte) (bool, error) {
			return false, nil
		})
		require.ErrorContains(t, err, "truncated ELF note descriptor")
	})

	t.Run("x86_isa1_align8_to_4_fallback_and_non_isa_8byte_note", func(t *testing.T) {
		t.Parallel()
		// 4-byte aligned non-ISA note (descsz=4) followed by 4-byte aligned NT_GNU_PROPERTY_TYPE_0 inside p_align=8 PT_NOTE.
		var mixed bytes.Buffer
		mixed.Write(encodeELFNoteWithAlign(le, elfNoteAlign, "GNU", 3, []byte{1, 2, 3, 4}))
		mixed.Write(encodeX86ISA1Note(le, elfNoteAlign, gnuPropX86ISA1NeededV3))
		mixedELF := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: mixed.Bytes()},
		})
		mixedPath := writePlatformELF(t, mixedELF)
		err := ValidateELFVariantTier("v1", mixedPath, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "requires x86-64 v3")
		require.NoError(t, ValidateELFVariantTier("v3", mixedPath, microarch.ArchAMD64, TierValidationOptions{}))

		// Valid 8-byte aligned non-ISA note (4-byte desc + 4 bytes 8-byte padding) must report !found, nil.
		eightByteNonISA := encodeELFNoteWithAlign(le, elfNoteAlign8, "GNU", 3, []byte{1, 2, 3, 4})
		ef, err := elf.NewFile(bytes.NewReader(buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: eightByteNonISA},
		})))
		require.NoError(t, err)
		defer func() { _ = ef.Close() }()
		mask, found, err := extractX86ISA1NeededReaderAt(bytes.NewReader(
			buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
				{pAlign: elfNoteAlign8, payload: eightByteNonISA},
			}),
		), 4096, ef)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Zero(t, mask)

		// 4-byte aligned preceding note followed by malformed GNU_PROPERTY_X86_ISA_1_NEEDED fails closed.
		var badMixed bytes.Buffer
		badMixed.Write(encodeELFNoteWithAlign(le, elfNoteAlign, "GNU", 3, []byte{1, 2, 3, 4}))
		badMixed.Write(encodeELFNoteWithAlign(le, elfNoteAlign, gnuNoteOwner, ntGNUPropertyType0, []byte{1, 2, 3}))
		badPath := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: badMixed.Bytes()},
		}))
		err = ValidateELFVariantTier("v1", badPath, microarch.ArchAMD64, TierValidationOptions{})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "truncated GNU property header")
	})

	t.Run("microfat_stub_note_align8_to_4_fallback_and_unpadded_eof", func(t *testing.T) {
		t.Parallel()
		var seg bytes.Buffer
		seg.Write(encodeELFNoteWithAlign(le, elfNoteAlign, "GNU", 3, []byte{1, 2, 3, 4}))
		seg.Write(encodeUnpaddedNote(microfatStubNoteName, microfatStubNoteType,
			[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v3")))

		stubBytes := buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: seg.Bytes()},
		})
		stubPath := writePlatformELF(t, stubBytes)
		err := validateStubMicroarchTier(stubPath, microarch.ArchAMD64, []string{"v1"})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "baseline_tier v3")
		require.NoError(t, validateStubMicroarchTier(stubPath, microarch.ArchAMD64, []string{"v3"}))

		// Malformed MICROFAT note after 4-byte aligned note inside p_align=8 PT_NOTE fails closed.
		var badSeg bytes.Buffer
		badSeg.Write(encodeELFNoteWithAlign(le, elfNoteAlign, "GNU", 3, []byte{1, 2, 3, 4}))
		badSeg.Write(encodeELFNoteWithAlign(le, elfNoteAlign, microfatStubNoteName, microfatStubNoteType, []byte("bad_line")))
		badStubPath := writePlatformELF(t, buildMultiNoteDummyELF(t, elf.EM_X86_64, byte(elf.ELFDATA2LSB), []noteSegmentSpec{
			{pAlign: elfNoteAlign8, payload: badSeg.Bytes()},
		}))
		err = validateStubMicroarchTier(badStubPath, microarch.ArchAMD64, []string{"v1"})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "malformed key=value line")
	})
}
