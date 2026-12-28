package pack

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildX86PropertyELF(t *testing.T, isaMask uint32, pAlign uint64) []byte {
	t.Helper()
	var prop bytes.Buffer
	_ = binary.Write(&prop, binary.LittleEndian, gnuPropertyX86ISA1Needed)
	_ = binary.Write(&prop, binary.LittleEndian, uint32(gnuPropX86ISA1DataSize))
	_ = binary.Write(&prop, binary.LittleEndian, isaMask)
	for prop.Len()%8 != 0 {
		prop.WriteByte(0)
	}

	var note bytes.Buffer
	appendNoteRecord(&note, gnuNoteOwner, ntGNUPropertyType0, prop.Bytes())
	data := appendPTNoteToDummyELF(t, elf.EM_X86_64, note.Bytes(), false)
	// Ensure PT_NOTE alignment matches caller request.
	const phoff, phSize = 64, 56
	binary.LittleEndian.PutUint64(data[phoff+phSize+48:phoff+phSize+56], pAlign)
	return data
}

func buildGoTierELF(t *testing.T, machine elf.Machine, goMod string) []byte {
	t.Helper()
	return inlineArchPlatformELF(t, machine, goMod)
}

func TestDiscoverVariants_GoAndNonGoLayouts(t *testing.T) {
	t.Parallel()

	t.Run("amd64_nested_goreleaser_and_filters", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()

		// Flat + nested Go amd64 binaries (v1 and v3).
		v1Dir := filepath.Join(root, "app_linux_amd64_v1")
		v3Dir := filepath.Join(root, "app_linux_amd64_v3")
		require.NoError(t, os.MkdirAll(v1Dir, 0o750))
		require.NoError(t, os.MkdirAll(v3Dir, 0o750))
		v1Path := filepath.Join(v1Dir, "app")
		v3Path := filepath.Join(v3Dir, "app")
		v1Mod := "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v1\n"
		v3Mod := "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v3\n"
		require.NoError(t, os.WriteFile(v1Path, buildGoTierELF(t, elf.EM_X86_64, v1Mod), 0o755))
		require.NoError(t, os.WriteFile(v3Path, buildGoTierELF(t, elf.EM_X86_64, v3Mod), 0o755))

		// Foreign-arch ELF, foreign-OSABI ELF, foreign GOOS Go ELF, non-ELF, stub, excluded file, fat binary, legacy Go stub, FIFO.
		armELF := buildGoTierELF(t, elf.EM_AARCH64, "build\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tGOARM64=v8.0\n")
		require.NoError(t, os.WriteFile(filepath.Join(root, "app_arm64"), armELF, 0o755))

		bsdELF := buildGoTierELF(t, elf.EM_X86_64, "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v2\n")
		bsdELF[elf.EI_OSABI] = byte(elf.ELFOSABI_FREEBSD)
		require.NoError(t, os.WriteFile(filepath.Join(root, "app_bsd"), bsdELF, 0o755))

		winELF := buildGoTierELF(t, elf.EM_X86_64, "build\tGOOS=windows\nbuild\tGOARCH=amd64\n")
		require.NoError(t, os.WriteFile(filepath.Join(root, "app_win"), winELF, 0o755))

		legacyMod := "path\tgithub.com/nodewright/microfat/cmd/microfat-stub-minimal\n" +
			"build\tGOOS=linux\nbuild\tGOARCH=amd64\n"
		legacyStub := buildGoTierELF(t, elf.EM_X86_64, legacyMod)
		require.NoError(t, os.WriteFile(filepath.Join(root, "microfat-stub-minimal"), legacyStub, 0o755))

		rustStubPath := filepath.Join(root, "rust-stub")
		var stubNote bytes.Buffer
		appendNoteRecord(&stubNote, microfatStubNoteName, microfatStubNoteType, []byte(
			"stub_impl=rust\nprofile=minimal\ntarget_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n",
		))
		execStub := appendPTNoteToDummyELF(t, elf.EM_X86_64, stubNote.Bytes(), false)
		require.NoError(t, os.WriteFile(rustStubPath, execStub, 0o755))

		excludedPath := filepath.Join(root, "excluded_v2")
		excludedMod := "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v2\n"
		require.NoError(t, os.WriteFile(excludedPath, buildGoTierELF(t, elf.EM_X86_64, excludedMod), 0o755))

		require.NoError(t, os.WriteFile(filepath.Join(root, "metadata.json"), []byte("{}"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "empty"), nil, 0o644))
		require.NoError(t, syscall.Mkfifo(filepath.Join(root, "named.pipe"), 0o600))

		// Pre-existing fat binary should be skipped.
		fatPath := filepath.Join(root, "already-fat")
		opts := DefaultOptions()
		opts.StubPath = rustStubPath
		opts.OutputPath = fatPath
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.Variants = map[string]string{"v1": v1Path}
		opts.Compression = codec.AlgorithmNone
		opts.SkipELFValidation = true
		_, err := Pack(opts)
		require.NoError(t, err)

		res, err := DiscoverVariants(DiscoverOptions{
			Dir:          root,
			TargetOS:     "",
			TargetArch:   "",
			ExcludePaths: []string{"", excludedPath, filepath.Join(root, "nonexistent")},
		})
		require.NoError(t, err)
		assert.Equal(t, testOSLinux, res.TargetOS)
		assert.Equal(t, testArchAMD64, res.TargetArch)
		assert.Equal(t, map[string]string{"v1": v1Path, "v3": v3Path}, res.Variants)
		require.Len(t, res.Entries, 2)
		assert.Equal(t, "v1", res.Entries[0].Level)
		assert.Equal(t, VariantSourceGoBuildInfo, res.Entries[0].Source)
		assert.Equal(t, "v3", res.Entries[1].Level)
		assert.NotEmpty(t, res.Skipped)
	})

	t.Run("amd64_non_go_gnu_property", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		p1 := filepath.Join(root, "bin-v1")
		p2 := filepath.Join(root, "bin-v2")
		p3 := filepath.Join(root, "bin-v3")
		p4 := filepath.Join(root, "bin-v4")
		require.NoError(t, os.WriteFile(p1, buildX86PropertyELF(t, gnuPropX86ISA1NeededBase, 8), 0o755))
		require.NoError(t, os.WriteFile(p2, buildX86PropertyELF(t, gnuPropX86ISA1NeededV2, 4), 0o755))
		require.NoError(t, os.WriteFile(p3, buildX86PropertyELF(t, gnuPropX86ISA1NeededV3, 4), 0o755))
		require.NoError(t, os.WriteFile(p4, buildX86PropertyELF(t, gnuPropX86ISA1NeededV4, 8), 0o755))

		res, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
		require.NoError(t, err)
		require.Len(t, res.Entries, 4)
		assert.Equal(t, VariantSourceELFGNUProperty, res.Entries[0].Source)
		assert.Equal(t, map[string]string{"v1": p1, "v2": p2, "v3": p3, "v4": p4}, res.Variants)
	})

	t.Run("arm64_go_binaries_and_max_depth", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		p80 := filepath.Join(root, "app_v80")
		mid := filepath.Join(root, "a")
		deep := filepath.Join(mid, "b")
		require.NoError(t, os.MkdirAll(deep, 0o750))
		v80Mod := "build\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tGOARM64=v8.0\n"
		v81Mod := "build\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tGOARM64=v8.1\n"
		v82Mod := "build\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tGOARM64=v8.2\n"
		require.NoError(t, os.WriteFile(p80, buildGoTierELF(t, elf.EM_AARCH64, v80Mod), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(mid, "app_v81"), buildGoTierELF(t, elf.EM_AARCH64, v81Mod), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(deep, "app_v82"), buildGoTierELF(t, elf.EM_AARCH64, v82Mod), 0o755))

		res, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: microarch.ArchARM64, MaxDepth: 1})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{defaultARM64BuildTier: p80}, res.Variants)

		res2, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: microarch.ArchARM64, MaxDepth: 2})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			defaultARM64BuildTier: p80,
			"v8.1":                filepath.Join(mid, "app_v81"),
		}, res2.Variants)
	})

	t.Run("symlinked_root_and_oversized_files", func(t *testing.T) {
		t.Parallel()
		realRoot := t.TempDir()
		linkRoot := filepath.Join(t.TempDir(), "variants-link")
		require.NoError(t, os.Symlink(realRoot, linkRoot))

		v1Path := filepath.Join(realRoot, "app_v1")
		v1Mod := "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v1\n"
		require.NoError(t, os.WriteFile(v1Path, buildGoTierELF(t, elf.EM_X86_64, v1Mod), 0o755))

		bigNonELF := filepath.Join(realRoot, "archive.tar")
		require.NoError(t, os.WriteFile(bigNonELF, []byte("not-elf"), 0o644))
		require.NoError(t, os.Truncate(bigNonELF, format.MaxPayloadSize+1))

		bigExcluded := filepath.Join(realRoot, "excluded.elf")
		require.NoError(t, os.WriteFile(bigExcluded, []byte(elf.ELFMAG), 0o755))
		require.NoError(t, os.Truncate(bigExcluded, format.MaxPayloadSize+1))

		res, err := DiscoverVariants(DiscoverOptions{
			Dir:          linkRoot,
			TargetArch:   testArchAMD64,
			ExcludePaths: []string{bigExcluded},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"v1": v1Path}, res.Variants)
		assert.Contains(t, res.Skipped, bigNonELF)
		assert.Contains(t, res.Skipped, bigExcluded)

		// Oversized unexcluded ELF still fails closed with ErrPayloadTooLarge.
		_, err = DiscoverVariants(DiscoverOptions{Dir: linkRoot, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, format.ErrPayloadTooLarge)

		// Confirm non-ELF peek helper returns false for <4 byte files and rejects missing paths.
		tinyNonELF := filepath.Join(realRoot, "tiny")
		require.NoError(t, os.WriteFile(tinyNonELF, []byte("x"), 0o644))
		ok, peekErr := peekHasELFMagic(tinyNonELF)
		require.NoError(t, peekErr)
		assert.False(t, ok)
		ok, peekErr = peekHasELFMagic(filepath.Join(realRoot, "absent"))
		require.NoError(t, peekErr)
		assert.False(t, ok)
		ok, peekErr = hasELFMagicReader(iotest.ErrReader(errors.New("read failed")))
		require.ErrorContains(t, peekErr, "read failed")
		assert.False(t, ok)
	})
}

func TestDiscoverVariants_FailClosedErrors(t *testing.T) {
	t.Parallel()

	t.Run("option_validation", func(t *testing.T) {
		t.Parallel()
		tmpFile := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(tmpFile, []byte("x"), 0o644))

		_, err := DiscoverVariants(DiscoverOptions{Dir: t.TempDir(), TargetOS: "darwin"})
		require.ErrorIs(t, err, ErrUnsupportedOS)
		_, err = DiscoverVariants(DiscoverOptions{Dir: t.TempDir(), TargetArch: "mips64"})
		require.ErrorIs(t, err, ErrUnsupportedArch)
		_, err = DiscoverVariants(DiscoverOptions{Dir: "  "})
		require.ErrorIs(t, err, ErrVariantNotFound)
		_, err = DiscoverVariants(DiscoverOptions{Dir: t.TempDir(), MaxDepth: -1})
		require.ErrorIs(t, err, ErrInvalidVariant)
		_, err = DiscoverVariants(DiscoverOptions{Dir: t.TempDir(), MaxFiles: -1})
		require.ErrorIs(t, err, ErrInvalidVariant)
		_, err = DiscoverVariants(DiscoverOptions{Dir: filepath.Join(t.TempDir(), "missing")})
		require.ErrorIs(t, err, ErrVariantNotFound)
		_, err = DiscoverVariants(DiscoverOptions{Dir: tmpFile})
		require.ErrorIs(t, err, ErrVariantNotFound)
		_, err = DiscoverVariants(DiscoverOptions{Dir: t.TempDir()})
		require.ErrorIs(t, err, ErrNoVariantsSpecified)
	})

	t.Run("max_files_limit", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "a"), []byte("1"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "b"), []byte("2"), 0o644))
		_, err := DiscoverVariants(DiscoverOptions{Dir: root, MaxFiles: 1})
		require.ErrorIs(t, err, ErrInvalidVariant)
		assert.ErrorContains(t, err, "max file limit")
	})

	t.Run("duplicate_tier", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		v3 := buildGoTierELF(t, elf.EM_X86_64, "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v3\n")
		require.NoError(t, os.WriteFile(filepath.Join(root, "app_a"), v3, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "app_b"), v3, 0o755))
		_, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, ErrDuplicateVariant)
	})

	t.Run("missing_note_and_unknown_mask_and_non_go_arm64", func(t *testing.T) {
		t.Parallel()

		dirNoNote := t.TempDir()
		noNote := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{})
		require.NoError(t, os.WriteFile(filepath.Join(dirNoNote, "rust_no_note"), noNote, 0o755))
		_, err := DiscoverVariants(DiscoverOptions{Dir: dirNoNote, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.ErrorContains(t, err, "NT_GNU_PROPERTY_TYPE_0")

		dirBadMask := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dirBadMask, "bad_mask"), buildX86PropertyELF(t, 0x100, 4), 0o755))
		_, err = DiscoverVariants(DiscoverOptions{Dir: dirBadMask, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.ErrorContains(t, err, "unknown NT_GNU_PROPERTY_TYPE_0")

		dirARM := t.TempDir()
		armNonGo := appendPTNoteToDummyELF(t, elf.EM_AARCH64, nil, false)
		require.NoError(t, os.WriteFile(filepath.Join(dirARM, "arm_non_go"), armNonGo, 0o755))
		_, err = DiscoverVariants(DiscoverOptions{Dir: dirARM, TargetArch: microarch.ArchARM64})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.ErrorContains(t, err, "non-Go arm64")

		dirARMExtra := t.TempDir()
		armExtra := buildGoTierELF(t, elf.EM_AARCH64, "build\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tGOARM64=v8.0,lse\n")
		require.NoError(t, os.WriteFile(filepath.Join(dirARMExtra, "arm_lse"), armExtra, 0o755))
		_, err = DiscoverVariants(DiscoverOptions{Dir: dirARMExtra, TargetArch: microarch.ArchARM64})
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.ErrorContains(t, err, "ARM64 feature suffixes")

		dirBadTier := t.TempDir()
		badTier := buildGoTierELF(t, elf.EM_X86_64, "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v9\n")
		require.NoError(t, os.WriteFile(filepath.Join(dirBadTier, "bad_tier"), badTier, 0o755))
		_, err = DiscoverVariants(DiscoverOptions{Dir: dirBadTier, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, ErrInvalidELF)

		dirBrokenNote := t.TempDir()
		brokenNote := appendPTNoteToDummyELF(t, elf.EM_X86_64, []byte{0x01, 0x02}, false)
		require.NoError(t, os.WriteFile(filepath.Join(dirBrokenNote, "broken_note"), brokenNote, 0o755))
		_, err = DiscoverVariants(DiscoverOptions{Dir: dirBrokenNote, TargetArch: testArchAMD64})
		require.ErrorIs(t, err, ErrInvalidELF)
	})
}

func TestDiscoverVariants_SkipsCorruptNonELFAndBrokenSymlink(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	require.NoError(t, os.Symlink(filepath.Join(root, "does-not-exist"), filepath.Join(root, "broken-link")))
	v1 := buildGoTierELF(t, elf.EM_X86_64, "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v1\n")
	require.NoError(t, os.WriteFile(filepath.Join(root, "good"), v1, 0o755))

	// Corrupt buildinfo should fail closed (not be skipped silently).
	res, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
	require.NoError(t, err)
	assert.Len(t, res.Entries, 1)
	assert.Len(t, res.Skipped, 1)

	corruptDir := t.TempDir()
	overBudgetGo := buildGoTierELF(t, elf.EM_X86_64, "path\t"+strings.Repeat("a", MaxABIStringBytesPerInput)+"\n")
	require.NoError(t, os.WriteFile(filepath.Join(corruptDir, "corrupt_go"), overBudgetGo, 0o755))
	_, err = DiscoverVariants(DiscoverOptions{Dir: corruptDir, TargetArch: testArchAMD64})
	require.ErrorIs(t, err, ErrInvalidELF)
	require.ErrorIs(t, err, ErrABIResourceLimit)
	assert.ErrorContains(t, err, "inspecting")

	// Confirm symlink loop fails closed on stat candidate rather than hanging or skipping silently.
	loopDir := t.TempDir()
	loopPath := filepath.Join(loopDir, "self-loop")
	require.NoError(t, os.Symlink(loopPath, loopPath))
	_, err = DiscoverVariants(DiscoverOptions{Dir: loopDir, TargetArch: testArchAMD64})
	require.ErrorContains(t, err, "stat candidate")

	// Confirm format.Index helper sanity against unused import guard.
	var _ *format.Index
}

func TestDiscoverVariants_PermissionErrorsWhenNonRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("permission errors are bypassed when running as root")
	}

	t.Run("unreadable_subdir", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		sub := filepath.Join(root, "locked")
		require.NoError(t, os.Mkdir(sub, 0o750))
		require.NoError(t, os.Chmod(sub, 0o000))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })

		_, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
		require.Error(t, err)
	})

	t.Run("unreadable_file", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		locked := filepath.Join(root, "secret")
		require.NoError(t, os.WriteFile(locked, []byte("x"), 0o600))
		require.NoError(t, os.Chmod(locked, 0o000))
		t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })

		_, err := DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
		require.ErrorContains(t, err, "opening candidate")

		bigLocked := filepath.Join(root, "big-secret")
		require.NoError(t, os.WriteFile(bigLocked, []byte("x"), 0o600))
		require.NoError(t, os.Truncate(bigLocked, format.MaxPayloadSize+1))
		require.NoError(t, os.Chmod(bigLocked, 0o000))
		t.Cleanup(func() { _ = os.Chmod(bigLocked, 0o600) })
		require.NoError(t, os.Chmod(locked, 0o600))
		require.NoError(t, os.Remove(locked))

		_, err = DiscoverVariants(DiscoverOptions{Dir: root, TargetArch: testArchAMD64})
		require.ErrorContains(t, err, "opening candidate")
	})
}

func TestDiscoverVariants_SymlinkedExcludeAndOversizedFatBinary(t *testing.T) {
	t.Parallel()
	const amd64V1Mod = "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v1\n"

	t.Run("symlinked_exclude_does_not_exclude_target_variant", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		v1Path := filepath.Join(root, "app_v1")
		require.NoError(t, os.WriteFile(v1Path, buildGoTierELF(t, elf.EM_X86_64, amd64V1Mod), 0o755))

		outLink := filepath.Join(t.TempDir(), "app-link")
		require.NoError(t, os.Symlink(v1Path, outLink))

		res, err := DiscoverVariants(DiscoverOptions{
			Dir:          root,
			TargetArch:   testArchAMD64,
			ExcludePaths: []string{outLink},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"v1": v1Path}, res.Variants)
	})

	t.Run("symlinked_exclude_inside_variant_dir_skips_symlink_only", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		v1Path := filepath.Join(root, "app_v1")
		require.NoError(t, os.WriteFile(v1Path, buildGoTierELF(t, elf.EM_X86_64, amd64V1Mod), 0o755))

		// (a) Excluded symlink inside variant dir pointing to another variant in variant dir.
		internalOut := filepath.Join(root, "app_out_internal")
		require.NoError(t, os.Symlink(v1Path, internalOut))

		// (b) Excluded symlink inside variant dir pointing to an external ELF variant outside variant dir.
		extDir := t.TempDir()
		extV3Path := filepath.Join(extDir, "ext_v3")
		v3Mod := "build\tGOOS=linux\nbuild\tGOARCH=amd64\nbuild\tGOAMD64=v3\n"
		require.NoError(t, os.WriteFile(extV3Path, buildGoTierELF(t, elf.EM_X86_64, v3Mod), 0o755))
		externalOut := filepath.Join(root, "app_out_external")
		require.NoError(t, os.Symlink(extV3Path, externalOut))

		res, err := DiscoverVariants(DiscoverOptions{
			Dir:          root,
			TargetArch:   testArchAMD64,
			ExcludePaths: []string{internalOut, externalOut},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"v1": v1Path}, res.Variants)
		assert.Contains(t, res.Skipped, internalOut)
		assert.Contains(t, res.Skipped, externalOut)
	})

	t.Run("oversized_fat_binary_is_skipped_cleanly", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		v1Path := filepath.Join(root, "app_v1")
		require.NoError(t, os.WriteFile(v1Path, buildGoTierELF(t, elf.EM_X86_64, amd64V1Mod), 0o755))

		// Create a sparse >MaxPayloadSize file with ELF magic at offset 0 and microfat trailer magic at EOF.
		oversizedFat := filepath.Join(root, "oversized-fat")
		f, err := os.OpenFile(oversizedFat, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o755)
		require.NoError(t, err)
		_, err = f.Write([]byte(elf.ELFMAG))
		require.NoError(t, err)
		totalSize := int64(format.MaxPayloadSize) + int64(format.TrailerSize)
		require.NoError(t, f.Truncate(totalSize))
		_, err = f.WriteAt([]byte(format.MagicString), totalSize-format.MagicLen)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		res, err := DiscoverVariants(DiscoverOptions{
			Dir:        root,
			TargetArch: testArchAMD64,
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"v1": v1Path}, res.Variants)
		assert.Contains(t, res.Skipped, oversizedFat)
	})
}
