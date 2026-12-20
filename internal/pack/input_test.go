package pack

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingInput struct{}

func (failingInput) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestBoundedInputCopy(t *testing.T) {
	t.Parallel()
	const limit = 16
	for _, size := range []int{0, limit, limit + 1} {
		var output bytes.Buffer
		err := copyBoundedInput(&output, bytes.NewReader(bytes.Repeat([]byte{'x'}, size)), limit, int64(size))
		switch size {
		case 0:
			require.ErrorIs(t, err, ErrInvalidELF)
		case limit:
			require.NoError(t, err)
			require.Len(t, output.Bytes(), limit)
		default:
			require.ErrorIs(t, err, format.ErrPayloadTooLarge)
		}
	}
	require.ErrorIs(t, copyBoundedInput(io.Discard, failingInput{}, limit, 0), io.ErrUnexpectedEOF)
	require.ErrorIs(t, copyBoundedInput(io.Discard, bytes.NewReader(nil), 0, 0), format.ErrPayloadTooLarge)
	require.EqualValues(t, 1024*1024*1024, format.MaxPayloadSize)
}

func TestInputSnapshotsAndBounds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	target := filepath.Join(dir, "snapshot")
	const limit = 16
	content := bytes.Repeat([]byte{'x'}, limit)
	require.NoError(t, os.WriteFile(source, content, 0o600))
	require.NoError(t, snapshotInput(source, target, limit))
	require.NoError(t, os.WriteFile(source, []byte("replacement"), 0o600))
	got, err := readBoundedInput(target, limit)
	require.NoError(t, err)
	require.Equal(t, content, got)
	_, err = readBoundedInput(target, limit-1)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	require.ErrorIs(t, snapshotInput(target, filepath.Join(dir, "too-large"), limit-1), format.ErrPayloadTooLarge)
	require.Error(t, snapshotInput(target, target, limit))
	require.NoError(t, os.WriteFile(source, nil, 0o600))
	require.ErrorIs(t, snapshotInput(source, filepath.Join(dir, "empty"), limit), ErrInvalidELF)
	_, err = readBoundedInput(source, limit)
	require.ErrorIs(t, err, ErrInvalidELF)
	_, err = sampleInput(source, limit)
	require.ErrorIs(t, err, ErrInvalidELF)
	_, err = sampleInput(target, limit-1)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	_, err = sampleInput(target, limit)
	require.NoError(t, err)
	require.True(t, errors.Is(snapshotInput("/missing", target, limit), os.ErrNotExist))
}

func TestChangingInputAndAggregateSamples(t *testing.T) {
	t.Parallel()
	const limit = 16
	require.ErrorIs(t, copyBoundedInput(io.Discard, bytes.NewReader([]byte("grown")), limit, 1), ErrSizeMismatch)
	require.ErrorIs(t, copyBoundedInput(io.Discard, bytes.NewReader([]byte("short")), limit, limit), ErrSizeMismatch)
	dir := t.TempDir()
	sparse := filepath.Join(dir, "oversized")
	f, err := os.Create(sparse)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(format.MaxPayloadSize+1))
	require.NoError(t, f.Close())
	require.ErrorIs(t, ValidateELFBinary(sparse, "linux", "amd64"), format.ErrPayloadTooLarge)
	source := filepath.Join(dir, "samples")
	require.NoError(t, os.WriteFile(source, make([]byte, sampleChunkSize*maxSamplesPerFile), 0o600))
	const sampleFiles = 33
	paths := map[string]string{"v1": source}
	levels := make([]string, sampleFiles)
	for i := range levels {
		levels[i] = "v1"
	}
	_, err = sampleVariantPayloads(paths, levels)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	output := filepath.Join(dir, "existing-output")
	require.NoError(t, os.WriteFile(output, []byte("keep"), 0o600))
	opts := DefaultOptions()
	opts.StubPath = source
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": sparse}
	opts.OutputPath = output
	_, err = Pack(opts)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "keep", string(data))
}

type stubFileInfo struct {
	name string
	mode os.FileMode
	size int64
}

func (s stubFileInfo) Name() string       { return s.name }
func (s stubFileInfo) Size() int64        { return s.size }
func (s stubFileInfo) Mode() os.FileMode  { return s.mode }
func (s stubFileInfo) ModTime() time.Time { return time.Time{} }
func (s stubFileInfo) IsDir() bool        { return s.mode.IsDir() }
func (s stubFileInfo) Sys() any           { return nil }

func TestSnapshotInputReflinkSuccessFallbackAndTOCTOU(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	const payloadLimit = 1024
	source := filepath.Join(dir, "source.bin")
	payload := []byte("reflink-snapshot-payload-bytes-0123456789")
	require.NoError(t, os.WriteFile(source, payload, 0o600))

	// 1. Cloner success path isolates destination from later source overwrite.
	clonedDst := filepath.Join(dir, "cloned.bin")
	err := snapshotInputWithCloner(source, clonedDst, payloadLimit, func(output, input *os.File) (bool, error) {
		_, copyErr := io.Copy(output, input)
		return true, copyErr
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(source, []byte("mutated-after-clone"), 0o600))
	gotCloned, err := os.ReadFile(clonedDst)
	require.NoError(t, err)
	assert.Equal(t, payload, gotCloned)

	// Restore original payload for remaining subtests.
	require.NoError(t, os.WriteFile(source, payload, 0o600))

	// 2. Fallback path resets output (Truncate(0)+Seek(0)) and input (Seek(0)) before copying.
	fallbackDst := filepath.Join(dir, "fallback.bin")
	err = snapshotInputWithCloner(source, fallbackDst, payloadLimit, func(output, input *os.File) (bool, error) {
		if _, wErr := output.Write([]byte("stale-partial-clone-bytes")); wErr != nil {
			return false, wErr
		}
		const partialSeek = 7
		if _, sErr := input.Seek(partialSeek, io.SeekStart); sErr != nil {
			return false, sErr
		}
		return false, nil
	})
	require.NoError(t, err)
	gotFallback, err := os.ReadFile(fallbackDst)
	require.NoError(t, err)
	assert.Equal(t, payload, gotFallback)

	// 3. TOCTOU size mismatch when cloned output size differs from input stat.
	mismatchDst := filepath.Join(dir, "mismatch-out.bin")
	err = snapshotInputWithCloner(source, mismatchDst, payloadLimit, func(output, _ *os.File) (bool, error) {
		_, wErr := output.Write([]byte("short"))
		return true, wErr
	})
	require.ErrorIs(t, err, ErrSizeMismatch)

	// 4. TOCTOU size mismatch when input changes concurrently before post-clone stat.
	changedInSrc := filepath.Join(dir, "changed-src.bin")
	require.NoError(t, os.WriteFile(changedInSrc, payload, 0o600))
	err = snapshotInputWithCloner(changedInSrc, filepath.Join(dir, "mismatch-in.bin"), payloadLimit, func(output, _ *os.File) (bool, error) {
		if _, wErr := output.Write(payload); wErr != nil {
			return false, wErr
		}
		if wErr := os.WriteFile(changedInSrc, []byte("shorter"), 0o600); wErr != nil {
			return false, wErr
		}
		return true, nil
	})
	require.ErrorIs(t, err, ErrSizeMismatch)

	// 5. TOCTOU exceeds limit on output after clone.
	overLimitSrc := filepath.Join(dir, "over-limit.bin")
	require.NoError(t, os.WriteFile(overLimitSrc, payload, 0o600))
	overLimitDst := filepath.Join(dir, "over-limit-dst.bin")
	err = snapshotInputWithCloner(overLimitSrc, overLimitDst, payloadLimit, func(output, _ *os.File) (bool, error) {
		return true, output.Truncate(payloadLimit + 1)
	})
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// 6. Fatal cloner error aborts without fallback.
	sentinelErr := errors.New("synthetic io failure")
	err = snapshotInputWithCloner(source, filepath.Join(dir, "fatal.bin"), payloadLimit, func(_, _ *os.File) (bool, error) {
		return false, sentinelErr
	})
	require.ErrorIs(t, err, sentinelErr)

	// 7. Real tryReflinkInput invocation cleanly succeeds or falls back on host filesystem.
	realIn, err := os.Open(source)
	require.NoError(t, err)
	defer func() { _ = realIn.Close() }()
	realOut, err := os.CreateTemp(dir, "real-clone-*")
	require.NoError(t, err)
	defer func() { _ = realOut.Close() }()
	_, cloneErr := tryReflinkInput(realOut, realIn)
	require.NoError(t, cloneErr)

	// 8. Fallback Truncate/Seek and post-clone Stat error paths fail closed.
	err = snapshotInputWithCloner(source, filepath.Join(dir, "closed-out-fallback.bin"), payloadLimit,
		func(output, _ *os.File) (bool, error) {
			return false, output.Close()
		})
	require.Error(t, err)

	err = snapshotInputWithCloner(source, filepath.Join(dir, "closed-in-fallback.bin"), payloadLimit,
		func(_, input *os.File) (bool, error) {
			return false, input.Close()
		})
	require.Error(t, err)

	err = snapshotInputWithCloner(source, filepath.Join(dir, "closed-out-stat.bin"), payloadLimit,
		func(output, _ *os.File) (bool, error) {
			_ = output.Close()
			return true, nil
		})
	require.Error(t, err)

	err = snapshotInputWithCloner(source, filepath.Join(dir, "closed-in-stat.bin"), payloadLimit,
		func(_, input *os.File) (bool, error) {
			_ = input.Close()
			return true, nil
		})
	require.Error(t, err)
}

func TestOwnedVariantDirHandoffAndFailClosed(t *testing.T) {
	t.Parallel()

	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	ownedDir := filepath.Join(work, "owned")
	require.NoError(t, os.Mkdir(ownedDir, ownedVariantDirMode))
	require.NoError(t, os.Chmod(ownedDir, ownedVariantDirMode))

	exePath, _ := testutil.WriteTinyGoBinary(t, work, "tiny-elf")
	exeBytes, err := os.ReadFile(exePath)
	require.NoError(t, err)

	v1Path := filepath.Join(ownedDir, "bin_v1")
	require.NoError(t, os.WriteFile(v1Path, exeBytes, 0o700))

	stubPath := filepath.Join(work, "external-stub")
	require.NoError(t, os.WriteFile(stubPath, exeBytes, 0o755))

	outPath := filepath.Join(work, "fat-owned")
	var seenValidatorPath string
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.OwnedVariantDir = ownedDir
	opts.Variants = map[string]string{"v1": v1Path}
	opts.VariantValidator = func(level, path string) error {
		seenValidatorPath = path
		return nil
	}
	idx, err := Pack(opts)
	require.NoError(t, err)
	require.Len(t, idx.Variants, 1)
	assert.Equal(t, v1Path, seenValidatorPath, "owned variant must be validated in place without /tmp copy")

	// Negative fail-closed tests.
	baseFailOpts := func() Options {
		o := DefaultOptions()
		o.StubPath = stubPath
		o.OutputPath = filepath.Join(work, "fat-fail")
		o.TargetOS = testOSLinux
		o.TargetArch = testArchAMD64
		o.Compression = codec.AlgorithmNone
		o.OwnedVariantDir = ownedDir
		o.Variants = map[string]string{"v1": v1Path}
		return o
	}

	t.Run("relative_owned_dir", func(t *testing.T) {
		o := baseFailOpts()
		o.OwnedVariantDir = "relative/owned"
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "clean absolute path")
	})

	t.Run("uncleaned_owned_dir", func(t *testing.T) {
		o := baseFailOpts()
		o.OwnedVariantDir = ownedDir + string(filepath.Separator)
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "clean absolute path")
	})

	t.Run("missing_owned_dir", func(t *testing.T) {
		o := baseFailOpts()
		o.OwnedVariantDir = filepath.Join(work, "missing-dir")
		_, packErr := Pack(o)
		require.Error(t, packErr)
	})

	t.Run("owned_dir_is_file", func(t *testing.T) {
		fileDir := filepath.Join(work, "file-not-dir")
		require.NoError(t, os.WriteFile(fileDir, []byte("x"), ownedVariantDirMode))
		o := baseFailOpts()
		o.OwnedVariantDir = fileDir
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "non-symlink directory")
	})

	t.Run("owned_dir_is_symlink", func(t *testing.T) {
		symDir := filepath.Join(work, "symlink-dir")
		require.NoError(t, os.Symlink(ownedDir, symDir))
		o := baseFailOpts()
		o.OwnedVariantDir = symDir
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "non-symlink directory")
	})

	t.Run("owned_dir_wrong_mode", func(t *testing.T) {
		badModeDir := filepath.Join(work, "bad-mode-dir")
		require.NoError(t, os.Mkdir(badModeDir, 0o755))
		require.NoError(t, os.Chmod(badModeDir, 0o755))
		vPath := filepath.Join(badModeDir, "bin_v1")
		require.NoError(t, os.WriteFile(vPath, exeBytes, 0o700))
		o := baseFailOpts()
		o.OwnedVariantDir = badModeDir
		o.Variants = map[string]string{"v1": vPath}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "must be 0700")
	})

	t.Run("owned_dir_uid_mismatch", func(t *testing.T) {
		o := baseFailOpts()
		_, ownedRoot, valErr := validateOwnedVariantsWithUIDCheck(&o, func(os.FileInfo) error {
			return errors.New("uid mismatch")
		})
		require.Nil(t, ownedRoot)
		require.ErrorContains(t, valErr, "uid mismatch")
		require.Error(t, verifyOwnedDirUID(stubFileInfo{name: "d", mode: os.ModeDir | ownedVariantDirMode}))
	})

	t.Run("owned_dir_symlink_ancestor", func(t *testing.T) {
		realParent := filepath.Join(work, "real-parent")
		realOwned := filepath.Join(realParent, "owned")
		require.NoError(t, os.MkdirAll(realOwned, ownedVariantDirMode))
		require.NoError(t, os.Chmod(realOwned, ownedVariantDirMode))
		vPath := filepath.Join(realOwned, "bin_v1")
		require.NoError(t, os.WriteFile(vPath, exeBytes, 0o700))

		symParent := filepath.Join(work, "sym-parent")
		require.NoError(t, os.Symlink(realParent, symParent))
		symOwned := filepath.Join(symParent, "owned")
		symVar := filepath.Join(symOwned, "bin_v1")

		o := baseFailOpts()
		o.OwnedVariantDir = symOwned
		o.Variants = map[string]string{"v1": symVar}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "symlink ancestors")
	})

	t.Run("variant_outside_owned_dir", func(t *testing.T) {
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": exePath}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "direct child")
	})

	t.Run("variant_in_nested_subdir", func(t *testing.T) {
		subDir := filepath.Join(ownedDir, "nested")
		require.NoError(t, os.Mkdir(subDir, ownedVariantDirMode))
		nestedBin := filepath.Join(subDir, "bin_v1")
		require.NoError(t, os.WriteFile(nestedBin, exeBytes, 0o700))
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": nestedBin}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "direct child")
	})

	t.Run("variant_symlink_inside_owned_dir", func(t *testing.T) {
		symVar := filepath.Join(ownedDir, "sym_v1")
		require.NoError(t, os.Symlink(v1Path, symVar))
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": symVar}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "regular non-symlink file")
	})

	t.Run("variant_directory_inside_owned_dir", func(t *testing.T) {
		dirVar := filepath.Join(ownedDir, "dir_v1")
		require.NoError(t, os.Mkdir(dirVar, ownedVariantDirMode))
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": dirVar}
		_, packErr := Pack(o)
		require.ErrorContains(t, packErr, "regular non-symlink file")
	})

	t.Run("variant_empty_inside_owned_dir", func(t *testing.T) {
		emptyVar := filepath.Join(ownedDir, "empty_v1")
		require.NoError(t, os.WriteFile(emptyVar, nil, 0o700))
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": emptyVar}
		_, packErr := Pack(o)
		require.ErrorIs(t, packErr, ErrInvalidELF)
	})

	t.Run("variant_oversized_inside_owned_dir", func(t *testing.T) {
		bigVar := filepath.Join(ownedDir, "big_v1")
		f, cErr := os.Create(bigVar)
		require.NoError(t, cErr)
		require.NoError(t, f.Truncate(format.MaxPayloadSize+1))
		require.NoError(t, f.Close())
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": bigVar}
		_, packErr := Pack(o)
		require.ErrorIs(t, packErr, format.ErrPayloadTooLarge)
	})

	t.Run("variant_invalid_elf_fails", func(t *testing.T) {
		badELF := filepath.Join(ownedDir, "bad_elf")
		require.NoError(t, os.WriteFile(badELF, []byte("not-an-elf"), 0o700))
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": badELF}
		_, packErr := Pack(o)
		require.ErrorIs(t, packErr, ErrInvalidELF)
	})

	t.Run("variant_validator_rejection", func(t *testing.T) {
		o := baseFailOpts()
		valSentinel := errors.New("custom validator failed")
		o.VariantValidator = func(_, _ string) error {
			return valSentinel
		}
		_, packErr := Pack(o)
		require.ErrorIs(t, packErr, valSentinel)
	})

	t.Run("owned_dir_missing_child", func(t *testing.T) {
		o := baseFailOpts()
		o.Variants = map[string]string{"v1": filepath.Join(ownedDir, "does-not-exist")}
		_, packErr := Pack(o)
		require.ErrorIs(t, packErr, ErrVariantNotFound)
	})
}

func TestOwnedVariantDirPinnedRootTOCTOU(t *testing.T) {
	t.Parallel()

	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	_, tinyBytes := testutil.WriteTinyGoBinary(t, work, "tiny-elf")
	stubPath := filepath.Join(work, "external-stub")
	require.NoError(t, os.WriteFile(stubPath, tinyBytes, 0o755))

	// 1. Multi-variant Pack with OwnedVariantDir exercises Format v2 (dict+parallel) and Format v3 via pinned root.
	pkgDir := filepath.Join(work, "v2pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module v2pin\ngo "+microfat.GoVersion()+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))

	ownedDir := filepath.Join(work, "owned-multi")
	require.NoError(t, os.Mkdir(ownedDir, ownedVariantDirMode))
	require.NoError(t, os.Chmod(ownedDir, ownedVariantDirMode))
	v1Path := filepath.Join(ownedDir, "bin_v1")
	v2Path := filepath.Join(ownedDir, "bin_v2")
	require.NoError(t, os.WriteFile(v1Path, tinyBytes, 0o700))

	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", v2Path, ".")
	buildCmd.Dir = pkgDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOAMD64=v2")
	buildOut, buildErr := buildCmd.CombinedOutput()
	require.NoError(t, buildErr, "build v2 binary: %s", string(buildOut))
	require.NoError(t, os.Chmod(v2Path, 0o700))

	for _, formatVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(work, "fat-pinned-v"+string(rune('0'+formatVer)))
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = formatVer
		opts.Compression = codec.AlgorithmZstd
		opts.EnableDict = true
		opts.DictSize = 16384
		opts.OwnedVariantDir = ownedDir
		opts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		idx, packErr := Pack(opts)
		require.NoError(t, packErr)
		require.Len(t, idx.Variants, 2)
		require.Nil(t, opts.ownedRoot, "Pack value copy must not retain or close caller ownedRoot")
	}

	// 2. Swapping a variant file inside VariantValidator (same bytes, different inode) fails closed.
	swapOpts := DefaultOptions()
	swapOpts.StubPath = stubPath
	swapOpts.OutputPath = filepath.Join(work, "fat-swap-fail")
	swapOpts.TargetOS = testOSLinux
	swapOpts.TargetArch = testArchAMD64
	swapOpts.Compression = codec.AlgorithmNone
	swapOpts.OwnedVariantDir = ownedDir
	swapOpts.Variants = map[string]string{"v1": v1Path}
	swapOpts.VariantValidator = func(_, path string) error {
		replacement := path + ".new"
		if wErr := os.WriteFile(replacement, tinyBytes, 0o700); wErr != nil {
			return wErr
		}
		return os.Rename(replacement, path)
	}
	_, err = Pack(swapOpts)
	require.ErrorIs(t, err, ErrSizeMismatch)

	// 3. Direct pinned-root TOCTOU tests: symlink replacement, inode swap, truncate, unlink, and ancestor rename.
	parentA := filepath.Join(work, "parent-a")
	pinDir := filepath.Join(parentA, "owned")
	require.NoError(t, os.MkdirAll(pinDir, ownedVariantDirMode))
	require.NoError(t, os.Chmod(pinDir, ownedVariantDirMode))

	pinV1 := filepath.Join(pinDir, "v1.elf")
	pinV2 := filepath.Join(pinDir, "v2.elf")
	require.NoError(t, os.WriteFile(pinV1, tinyBytes, 0o700))
	require.NoError(t, os.WriteFile(pinV2, tinyBytes, 0o700))

	pinOpts := DefaultOptions()
	pinOpts.OwnedVariantDir = pinDir
	pinOpts.TargetOS = testOSLinux
	pinOpts.TargetArch = testArchAMD64
	pinOpts.Variants = map[string]string{"v1": pinV1, "v2": pinV2}
	_, ownedRoot, err := validateOwnedVariants(&pinOpts)
	require.NoError(t, err)
	defer func() { _ = ownedRoot.Close() }()

	// Renaming parentA after pinning does not redirect reads through the open *os.Root dirfd.
	parentB := filepath.Join(work, "parent-b")
	require.NoError(t, os.Rename(parentA, parentB))
	decoyDir := filepath.Join(parentA, "owned")
	require.NoError(t, os.MkdirAll(decoyDir, ownedVariantDirMode))
	require.NoError(t, os.WriteFile(filepath.Join(decoyDir, "v1.elf"), []byte("attacker"), 0o700))

	f, size, err := ownedRoot.openBoundedReaderAt(pinV1, format.MaxPayloadSize)
	require.NoError(t, err)
	got := make([]byte, size)
	_, err = io.ReadFull(f, got)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.Equal(t, tinyBytes, got)

	// Mutations via the actual pinned directory (now at parentB/owned) are detected fail-closed.
	realPinV1 := filepath.Join(parentB, "owned", "v1.elf")
	realPinV2 := filepath.Join(parentB, "owned", "v2.elf")

	// Truncate in-place fails ErrSizeMismatch.
	require.NoError(t, os.Truncate(realPinV1, 8))
	_, err = ownedRoot.openInput(pinV1)
	require.ErrorIs(t, err, ErrSizeMismatch)

	// Inode swap fails ErrSizeMismatch.
	tmpSwap := realPinV2 + ".swap"
	require.NoError(t, os.WriteFile(tmpSwap, tinyBytes, 0o700))
	require.NoError(t, os.Rename(tmpSwap, realPinV2))
	_, err = ownedRoot.openInput(pinV2)
	require.ErrorIs(t, err, ErrSizeMismatch)

	// Symlink replacement inside root fails ErrInvalidELF.
	require.NoError(t, os.Remove(realPinV2))
	require.NoError(t, os.Symlink("v1.elf", realPinV2))
	_, err = ownedRoot.openInput(pinV2)
	require.ErrorIs(t, err, ErrInvalidELF)

	// Unlinked file fails ErrVariantNotFound.
	require.NoError(t, os.Remove(realPinV1))
	_, err = ownedRoot.openInput(pinV1)
	require.ErrorIs(t, err, ErrVariantNotFound)

	// 4. Nil/double Close, unpinned lookups, openBoundedReaderAt bounds, and EACCES (0o000) fail closed.
	var nilRoot *ownedVariantRoot
	require.NoError(t, nilRoot.Close())
	require.NoError(t, ownedRoot.Close())
	require.NoError(t, ownedRoot.Close())

	accDir := filepath.Join(work, "owned-access")
	require.NoError(t, os.MkdirAll(accDir, ownedVariantDirMode))
	require.NoError(t, os.Chmod(accDir, ownedVariantDirMode))
	accV1 := filepath.Join(accDir, "v1.elf")
	require.NoError(t, os.WriteFile(accV1, tinyBytes, 0o700))

	accOpts := DefaultOptions()
	accOpts.OwnedVariantDir = accDir
	accOpts.TargetOS = testOSLinux
	accOpts.TargetArch = testArchAMD64
	accOpts.Variants = map[string]string{"v1": accV1}
	_, accRoot, err := validateOwnedVariants(&accOpts)
	require.NoError(t, err)
	defer func() { _ = accRoot.Close() }()
	accOpts.ownedRoot = accRoot

	unpinned := filepath.Join(accDir, "unpinned.elf")
	_, err = accRoot.openInput(unpinned)
	require.ErrorIs(t, err, ErrVariantNotFound)
	_, _, err = accRoot.openBoundedReaderAt(unpinned, format.MaxPayloadSize)
	require.ErrorIs(t, err, ErrVariantNotFound)
	_, err = accOpts.statVariantSize(unpinned)
	require.ErrorIs(t, err, ErrVariantNotFound)
	gotSize, err := accOpts.statVariantSize(accV1)
	require.NoError(t, err)
	assert.Equal(t, int64(len(tinyBytes)), gotSize)

	_, _, err = accRoot.openBoundedReaderAt(accV1, 0)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	_, _, err = accRoot.openBoundedReaderAt(accV1, format.MaxPayloadSize+1)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)
	_, _, err = accRoot.openBoundedReaderAt(accV1, int64(len(tinyBytes)-1))
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	if os.Geteuid() != 0 {
		require.NoError(t, os.Chmod(accV1, 0o000))
		t.Cleanup(func() { _ = os.Chmod(accV1, 0o700) })
		_, err = accRoot.openInput(accV1)
		require.ErrorIs(t, err, os.ErrPermission)
	}
}

func TestOpenOwnedVariantRootTOCTOU(t *testing.T) {
	t.Parallel()

	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	t.Run("removed_before_open_root", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(work, "removed-dir")
		require.NoError(t, os.Mkdir(dir, ownedVariantDirMode))
		require.NoError(t, os.Chmod(dir, ownedVariantDirMode))
		v1 := filepath.Join(dir, "bin_v1")
		require.NoError(t, os.WriteFile(v1, []byte("elf"), 0o700))

		opts := DefaultOptions()
		opts.OwnedVariantDir = dir
		opts.Variants = map[string]string{"v1": v1}

		_, root, validateErr := validateOwnedVariantsWithUIDCheck(&opts, func(os.FileInfo) error {
			return os.RemoveAll(dir)
		})
		require.Nil(t, root)
		require.ErrorIs(t, validateErr, ErrVariantNotFound)
		require.ErrorContains(t, validateErr, "open owned variant root")
	})

	t.Run("replaced_before_open_root", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(work, "replaced-dir")
		require.NoError(t, os.Mkdir(dir, ownedVariantDirMode))
		require.NoError(t, os.Chmod(dir, ownedVariantDirMode))
		v1 := filepath.Join(dir, "bin_v1")
		require.NoError(t, os.WriteFile(v1, []byte("elf"), 0o700))

		opts := DefaultOptions()
		opts.OwnedVariantDir = dir
		opts.Variants = map[string]string{"v1": v1}

		oldDir := filepath.Join(work, "replaced-dir-old")
		_, root, validateErr := validateOwnedVariantsWithUIDCheck(&opts, func(os.FileInfo) error {
			// Rename rather than RemoveAll so the original inode remains allocated until t.TempDir cleanup.
			if rnErr := os.Rename(dir, oldDir); rnErr != nil {
				return rnErr
			}
			if mkErr := os.Mkdir(dir, ownedVariantDirMode); mkErr != nil {
				return mkErr
			}
			return os.Chmod(dir, ownedVariantDirMode)
		})
		require.Nil(t, root)
		require.ErrorIs(t, validateErr, ErrVariantNotFound)
		require.ErrorContains(t, validateErr, "changed while opening")
	})

	t.Run("mode_changed_before_open_root", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(work, "chmod-dir")
		require.NoError(t, os.Mkdir(dir, ownedVariantDirMode))
		require.NoError(t, os.Chmod(dir, ownedVariantDirMode))
		v1 := filepath.Join(dir, "bin_v1")
		require.NoError(t, os.WriteFile(v1, []byte("elf"), 0o700))

		opts := DefaultOptions()
		opts.OwnedVariantDir = dir
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1}

		_, root, validateErr := validateOwnedVariantsWithUIDCheck(&opts, func(os.FileInfo) error {
			return os.Chmod(dir, 0o755)
		})
		if root != nil {
			_ = root.Close()
		}
		require.Nil(t, root)
		require.ErrorIs(t, validateErr, ErrVariantNotFound)
		require.ErrorContains(t, validateErr, "must be 0700")
	})

	t.Run("uid_changed_before_open_root", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(work, "chown-dir")
		require.NoError(t, os.Mkdir(dir, ownedVariantDirMode))
		require.NoError(t, os.Chmod(dir, ownedVariantDirMode))
		v1 := filepath.Join(dir, "bin_v1")
		require.NoError(t, os.WriteFile(v1, []byte("elf"), 0o700))

		opts := DefaultOptions()
		opts.OwnedVariantDir = dir
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1}

		var calls int
		_, root, validateErr := validateOwnedVariantsWithUIDCheck(&opts, func(os.FileInfo) error {
			calls++
			if calls > 1 {
				return errors.New("uid changed before open")
			}
			return nil
		})
		if root != nil {
			_ = root.Close()
		}
		require.Nil(t, root)
		require.ErrorIs(t, validateErr, ErrVariantNotFound)
		require.ErrorContains(t, validateErr, "uid changed before open")
	})
}
