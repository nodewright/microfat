package pack

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
)

const (
	inputSnapshotMode   = 0o600
	ownedVariantDirMode = 0o700
)

type ownedVariantRoot struct {
	dir     string
	root    *os.Root
	entries map[string]os.FileInfo
}

func (r *ownedVariantRoot) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	err := r.root.Close()
	r.root = nil
	return err
}

func (r *ownedVariantRoot) statEntry(path string) (string, os.FileInfo, error) {
	cleanPath := filepath.Clean(path)
	expected, ok := r.entries[cleanPath]
	if !ok {
		return "", nil, fmt.Errorf("%w: variant path %q is not pinned in owned dir %q", ErrVariantNotFound, path, r.dir)
	}
	base := filepath.Base(cleanPath)
	lstatInfo, err := r.root.Lstat(base)
	if err != nil {
		return "", nil, fmt.Errorf("%w: lstat pinned variant %q: %w", ErrVariantNotFound, cleanPath, err)
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%w: pinned variant %q is no longer a regular non-symlink file", ErrInvalidELF, cleanPath)
	}
	if !os.SameFile(expected, lstatInfo) || lstatInfo.Size() != expected.Size() {
		return "", nil, fmt.Errorf("%w: pinned variant %q changed after validation", ErrSizeMismatch, cleanPath)
	}
	return base, expected, nil
}

func (r *ownedVariantRoot) openInput(path string) (*os.File, error) {
	f, _, err := r.openInputWithSize(path)
	return f, err
}

func (r *ownedVariantRoot) openInputWithSize(path string) (*os.File, int64, error) {
	base, expected, err := r.statEntry(path)
	if err != nil {
		return nil, 0, err
	}
	f, err := r.root.Open(base)
	if err != nil {
		return nil, 0, err
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !stat.Mode().IsRegular() || !os.SameFile(expected, stat) || stat.Size() != expected.Size() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: pinned variant %q changed while opening", ErrSizeMismatch, path)
	}
	return f, stat.Size(), nil
}

func (r *ownedVariantRoot) openBoundedReaderAt(path string, limit int64) (*os.File, int64, error) {
	if limit <= 0 || limit > format.MaxPayloadSize {
		return nil, 0, format.ErrPayloadTooLarge
	}
	f, size, err := r.openInputWithSize(path)
	if err != nil {
		return nil, 0, err
	}
	if size > limit {
		_ = f.Close()
		return nil, 0, format.ErrPayloadTooLarge
	}
	return f, size, nil
}

func (o *Options) openVariantInput(path string) (*os.File, error) {
	if o != nil && o.ownedRoot != nil {
		return o.ownedRoot.openInput(path)
	}
	return openInput(path)
}

func (o *Options) openVariantBoundedReaderAt(path string, limit int64) (*os.File, int64, error) {
	if o != nil && o.ownedRoot != nil {
		return o.ownedRoot.openBoundedReaderAt(path, limit)
	}
	return openBoundedReaderAt(path, limit)
}

func (o *Options) readVariantBoundedInput(path string, limit int64) ([]byte, error) {
	f, size, err := o.openVariantBoundedReaderAt(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBoundedFromFile(f, size, limit)
}

func (o *Options) statVariantSize(path string) (int64, error) {
	if o != nil && o.ownedRoot != nil {
		_, expected, err := o.ownedRoot.statEntry(path)
		if err != nil {
			return 0, err
		}
		return expected.Size(), nil
	}
	stat, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return 0, err
	}
	return stat.Size(), nil
}

// snapshotInputs consumes each input descriptor once into a private staging directory.
// Validation, dictionary sampling and compression then use these bounded snapshots,
// so replacing or growing the original pathname cannot change the consumed bytes.
// When opts.OwnedVariantDir is set, variants are pinned via an open *os.Root and
// verified fail-closed in place without copying into the staging directory while
// opts.StubPath is still snapshotted.
func snapshotInputs(opts *Options) (func(), error) {
	opts.ownedRoot = nil
	dir, err := os.MkdirTemp("", "microfat-inputs-*")
	if err != nil {
		return nil, err
	}
	var ownedRoot *ownedVariantRoot
	cleanup := func() {
		if ownedRoot != nil {
			_ = ownedRoot.Close()
		}
		_ = os.RemoveAll(dir)
	}
	paths := make(map[string]string, len(opts.Variants)+1)
	snapshot := func(path string) (string, error) {
		clean := filepath.Clean(path)
		if existing, ok := paths[clean]; ok {
			return existing, nil
		}
		target := filepath.Join(dir, fmt.Sprintf("input-%d", len(paths)))
		if err := snapshotInput(clean, target, format.MaxPayloadSize); err != nil {
			return "", err
		}
		if !opts.SkipELFValidation {
			if err := ValidateELFBinary(target, opts.TargetOS, opts.TargetArch); err != nil {
				return "", err
			}
		}
		paths[clean] = target
		return target, nil
	}
	stub, err := snapshot(opts.StubPath)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("%w: snapshot stub: %w", ErrStubMissing, err)
	}
	var variants map[string]string
	if opts.OwnedVariantDir != "" {
		variants, ownedRoot, err = validateOwnedVariants(opts)
		if err != nil {
			cleanup()
			return nil, err
		}
		opts.ownedRoot = ownedRoot
	} else {
		variants = make(map[string]string, len(opts.Variants))
		for level, path := range opts.Variants {
			variants[level], err = snapshot(path)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("%w: snapshot variant %s: %w", ErrVariantNotFound, level, err)
			}
			if opts.VariantValidator != nil {
				if err := opts.VariantValidator(level, variants[level]); err != nil {
					cleanup()
					return nil, err
				}
			}
		}
	}
	opts.StubPath = stub
	opts.Variants = variants
	return cleanup, nil
}

func validateOwnedVariants(opts *Options) (map[string]string, *ownedVariantRoot, error) {
	return validateOwnedVariantsWithUIDCheck(opts, verifyOwnedDirUID)
}

func openOwnedVariantRoot(cleanDir string, uidCheck func(os.FileInfo) error) (*ownedVariantRoot, error) {
	if !filepath.IsAbs(cleanDir) || filepath.Clean(cleanDir) != cleanDir {
		return nil, fmt.Errorf("%w: owned variant dir %q must be a clean absolute path", ErrVariantNotFound, cleanDir)
	}
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: stat owned variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: owned variant dir %s must be a non-symlink directory", ErrVariantNotFound, cleanDir)
	}
	resolvedDir, err := filepath.EvalSymlinks(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolving owned variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	if resolvedDir != cleanDir {
		return nil, fmt.Errorf("%w: owned variant dir %q must not contain symlink ancestors (resolved to %q)",
			ErrVariantNotFound, cleanDir, resolvedDir)
	}
	if dirInfo.Mode()&os.ModePerm != ownedVariantDirMode {
		return nil, fmt.Errorf("%w: owned variant dir %s mode %04o must be %04o",
			ErrVariantNotFound, cleanDir, dirInfo.Mode()&os.ModePerm, ownedVariantDirMode)
	}
	if err := uidCheck(dirInfo); err != nil {
		return nil, fmt.Errorf("%w: owned variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: open owned variant root %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("%w: stat owned variant root %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	if !os.SameFile(dirInfo, rootInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("%w: owned variant dir %s changed while opening", ErrVariantNotFound, cleanDir)
	}
	if rootInfo.Mode()&os.ModePerm != ownedVariantDirMode {
		_ = root.Close()
		return nil, fmt.Errorf("%w: owned variant dir %s mode %04o must be %04o",
			ErrVariantNotFound, cleanDir, rootInfo.Mode()&os.ModePerm, ownedVariantDirMode)
	}
	if err := uidCheck(rootInfo); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("%w: owned variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}

	return &ownedVariantRoot{
		dir:  cleanDir,
		root: root,
	}, nil
}

func validateOwnedVariantsWithUIDCheck(
	opts *Options,
	uidCheck func(os.FileInfo) error,
) (map[string]string, *ownedVariantRoot, error) {
	owned, err := openOwnedVariantRoot(opts.OwnedVariantDir, uidCheck)
	if err != nil {
		return nil, nil, err
	}
	owned.entries = make(map[string]os.FileInfo, len(opts.Variants))

	variants := make(map[string]string, len(opts.Variants))
	for _, level := range slices.Sorted(maps.Keys(opts.Variants)) {
		cleanPath, err := validateOwnedVariantEntry(opts, owned, level, opts.Variants[level])
		if err != nil {
			_ = owned.Close()
			return nil, nil, err
		}
		variants[level] = cleanPath
	}
	return variants, owned, nil
}

func validateOwnedVariantEntry(opts *Options, owned *ownedVariantRoot, level, rawPath string) (string, error) {
	cleanPath := filepath.Clean(rawPath)
	if filepath.Dir(cleanPath) != owned.dir {
		return "", fmt.Errorf("%w: variant %s path %q must be a direct child of owned dir %q",
			ErrVariantNotFound, level, rawPath, owned.dir)
	}
	base := filepath.Base(cleanPath)
	fi, lstatErr := owned.root.Lstat(base)
	if lstatErr != nil {
		return "", fmt.Errorf("%w: lstat variant %s in owned dir: %w", ErrVariantNotFound, level, lstatErr)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: variant %s (%s) must be a regular non-symlink file",
			ErrVariantNotFound, level, cleanPath)
	}
	if fi.Size() <= 0 {
		return "", fmt.Errorf("%w: variant %s (%s): %w",
			ErrVariantNotFound, level, cleanPath, fmt.Errorf("%w: input must be a nonempty regular file", ErrInvalidELF))
	}
	if fi.Size() > format.MaxPayloadSize {
		return "", fmt.Errorf("%w: variant %s (%s): %w", ErrVariantNotFound, level, cleanPath, format.ErrPayloadTooLarge)
	}
	owned.entries[cleanPath] = fi
	if !opts.SkipELFValidation {
		if err := validateELFBinaryWithOpener(cleanPath, opts.TargetOS, opts.TargetArch, owned.openBoundedReaderAt); err != nil {
			return "", fmt.Errorf("%w: snapshot variant %s: %w", ErrVariantNotFound, level, err)
		}
	}
	if opts.VariantValidator != nil {
		if err := opts.VariantValidator(level, cleanPath); err != nil {
			return "", err
		}
		if _, _, err := owned.statEntry(cleanPath); err != nil {
			return "", err
		}
	}
	return cleanPath, nil
}

func snapshotInput(source, destination string, limit int64) error {
	return snapshotInputWithCloner(source, destination, limit, tryReflinkInput)
}

func snapshotInputWithCloner(
	source, destination string,
	limit int64,
	cloner func(output, input *os.File) (bool, error),
) error {
	input, err := openInput(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	stat, err := input.Stat()
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() || stat.Size() <= 0 {
		return fmt.Errorf("%w: input must be a nonempty regular file", ErrInvalidELF)
	}
	if stat.Size() > limit {
		return format.ErrPayloadTooLarge
	}
	output, err := os.OpenFile(filepath.Clean(destination), os.O_WRONLY|os.O_CREATE|os.O_EXCL, inputSnapshotMode)
	if err != nil {
		return err
	}
	defer func() { _ = output.Close() }()
	if cloner != nil {
		cloned, cloneErr := cloner(output, input)
		if cloneErr != nil {
			return cloneErr
		}
		if cloned {
			if err := verifyReflinkedSizes(output, input, stat.Size(), limit); err != nil {
				return err
			}
			return output.Close()
		}
	}
	if err := errors.Join(output.Truncate(0), seekFileStart(output), seekFileStart(input)); err != nil {
		return err
	}
	if err := copyBoundedInput(output, input, limit, stat.Size()); err != nil {
		return err
	}
	return output.Close()
}

func seekFileStart(f *os.File) error {
	_, err := f.Seek(0, io.SeekStart)
	return err
}

func verifyReflinkedSizes(output, input *os.File, expectedSize, limit int64) error {
	outStat, err := output.Stat()
	if err != nil {
		return err
	}
	inStat, err := input.Stat()
	if err != nil {
		return err
	}
	if outStat.Size() > limit || inStat.Size() > limit {
		return format.ErrPayloadTooLarge
	}
	if outStat.Size() != expectedSize || inStat.Size() != expectedSize {
		return fmt.Errorf("%w: input changed while snapshotting", ErrSizeMismatch)
	}
	return nil
}

func copyBoundedInput(output io.Writer, input io.Reader, limit, expectedSize int64) error {
	if limit <= 0 || limit > format.MaxPayloadSize {
		return format.ErrPayloadTooLarge
	}
	n, err := io.Copy(output, io.LimitReader(input, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return format.ErrPayloadTooLarge
	}
	if n == 0 {
		return fmt.Errorf("%w: empty input", ErrInvalidELF)
	}
	if n != expectedSize {
		return fmt.Errorf("%w: input changed while snapshotting", ErrSizeMismatch)
	}
	return nil
}

func openBoundedReaderAt(path string, limit int64) (*os.File, int64, error) {
	if limit <= 0 || limit > format.MaxPayloadSize {
		return nil, 0, format.ErrPayloadTooLarge
	}
	f, err := openInput(path)
	if err != nil {
		return nil, 0, err
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !stat.Mode().IsRegular() || stat.Size() <= 0 {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: empty or non-regular input", ErrInvalidELF)
	}
	if stat.Size() > limit {
		_ = f.Close()
		return nil, 0, format.ErrPayloadTooLarge
	}
	return f, stat.Size(), nil
}

func verifyBoundedReaderAtUnchanged(f *os.File, expectedSize, limit int64) error {
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if stat.Size() > limit {
		return format.ErrPayloadTooLarge
	}
	if stat.Size() != expectedSize {
		return fmt.Errorf("%w: input size changed", ErrSizeMismatch)
	}
	return nil
}

func readBoundedInput(path string, limit int64) ([]byte, error) {
	f, size, err := openBoundedReaderAt(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBoundedFromFile(f, size, limit)
}

func readBoundedFromFile(f *os.File, size, limit int64) ([]byte, error) {
	data := make([]byte, size)
	n, err := io.ReadFull(f, data)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("%w: input size changed", ErrSizeMismatch)
	}
	if err != nil {
		return nil, err
	}

	var extra [1]byte
	extraN, extraErr := f.Read(extra[:])
	if extraErr != nil && !errors.Is(extraErr, io.EOF) {
		return nil, extraErr
	}
	if extraN > 0 {
		if int64(n)+int64(extraN) > limit {
			return nil, format.ErrPayloadTooLarge
		}
		if stat, statErr := f.Stat(); statErr == nil && stat.Size() > limit {
			return nil, format.ErrPayloadTooLarge
		}
		return nil, fmt.Errorf("%w: input size changed", ErrSizeMismatch)
	}
	return data, nil
}

// Keep packaging error identities while sharing nonblocking descriptor validation.
func openInput(path string) (*os.File, error) {
	f, err := inputfile.Open(path)
	if errors.Is(err, inputfile.ErrNotRegular) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidELF, err)
	}
	return f, err
}
