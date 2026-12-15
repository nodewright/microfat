package install

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

func NewID() string {
	const bytes = 16
	var id [bytes]byte
	_, _ = rand.Read(id[:]) // crypto/rand.Read always fills the buffer or terminates the process.
	return hex.EncodeToString(id[:])
}

func validateAncestors(name string, allowMissing bool) error {
	for {
		info, err := os.Lstat(name)
		if err != nil && (!allowMissing || !errors.Is(err, os.ErrNotExist)) {
			return err
		}
		if err == nil {
			if err := validateInfo(info, true, false); err != nil {
				return fmt.Errorf("unsafe directory %q: %w", name, err)
			}
		}
		parent := filepath.Dir(name)
		if parent == name {
			return nil
		}
		name = parent
	}
}

// ValidateStagingParent applies the same ancestor ownership policy to executable
// download staging. A private child alone is insufficient if another UID can
// rename it from a writable non-sticky parent before verifier/helper execution.
func ValidateStagingParent(name string) error {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return errors.New("staging parent must be a clean absolute directory")
	}
	// Unlike installation roots, every staging ancestor must already exist.
	// Never skip an ancestor that disappears before its ownership check.
	return validateAncestors(name, false)
}

const maxLookupSymlinkHops = 40

// ResolveTrustedExecutablePath walks an absolute executable path from "/" component by
// component, validating every traversed directory with the same ownership/permission policy
// as ValidateStagingParent and every symlink hop (including usrmerge directory symlinks such
// as /bin -> usr/bin and leaf executable symlinks) with trusted-owner verification. It returns
// the canonical symlink-free path to the executable.
func ResolveTrustedExecutablePath(name string) (string, error) {
	return resolveTrustedLookupPath(name, false)
}

// ValidateExecutableLookupDir walks an absolute directory path from "/" component by component,
// permitting trusted-owner directory symlinks (such as usrmerge /bin -> usr/bin) while
// validating every intermediate directory, symlink hop, and the final resolved directory.
func ValidateExecutableLookupDir(name string) error {
	_, err := resolveTrustedLookupPath(name, true)
	return err
}

func resolveTrustedLookupPath(name string, expectDir bool) (string, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return "", errors.New("lookup path must be a clean absolute path")
	}
	sep := string(filepath.Separator)
	rootStat, err := os.Lstat(sep)
	if err != nil {
		return "", err
	}
	if err := validateInfo(rootStat, true, false); err != nil {
		return "", fmt.Errorf("unsafe directory %q: %w", sep, err)
	}

	parts := splitLookupComponents(name)
	cur := sep
	hops := 0
	var leafInfo os.FileInfo

	for len(parts) > 0 {
		comp := parts[0]
		parts = parts[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			cur = filepath.Dir(cur)
			leafInfo = nil
			continue
		}

		next := filepath.Join(cur, comp)
		info, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if err := validateLookupSymlink(info); err != nil {
				return "", fmt.Errorf("unsafe symlink %q: %w", next, err)
			}
			hops++
			if hops > maxLookupSymlinkHops {
				return "", fmt.Errorf("too many symlink hops resolving %q", name)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			targetParts := splitLookupComponents(target)
			if strings.HasSuffix(target, sep) && target != sep {
				targetParts = append(targetParts, ".")
			}
			if filepath.IsAbs(target) {
				cur = sep
			}
			leafInfo = nil
			parts = append(targetParts, parts...)
			continue
		}
		if len(parts) > 0 || expectDir {
			if err := validateInfo(info, true, false); err != nil {
				return "", fmt.Errorf("unsafe directory %q: %w", next, err)
			}
			leafInfo = nil
		} else {
			if err := validateInfo(info, false, false); err != nil {
				return "", fmt.Errorf("unsafe executable %q: %w", next, err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				return "", fmt.Errorf("unsafe executable %q: not executable", next)
			}
			leafInfo = info
		}
		cur = next
	}
	if !expectDir && leafInfo == nil {
		return "", fmt.Errorf("unsafe executable %q: path resolves to directory", name)
	}
	return filepath.Clean(cur), nil
}

func splitLookupComponents(p string) []string {
	raw := strings.Split(p, string(filepath.Separator))
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// ValidateVerifierExecutable prevents a different UID from replacing a pinned
// executable between its digest check and execution. It does not authenticate bytes.
func ValidateVerifierExecutable(name string) error {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return errors.New("verifier must have a clean absolute executable path")
	}
	if err := validateAncestors(filepath.Dir(name), false); err != nil {
		return err
	}
	info, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if err := validateInfo(info, false, false); err != nil {
		return err
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("pinned verifier is not executable")
	}
	return nil
}

func rootInfo(name string) (os.FileInfo, error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := validateInfo(info, true, true); err != nil {
		return nil, fmt.Errorf("unsafe installation root %q: %w", name, err)
	}
	return info, nil
}

func readJSON(root *os.Root, name string, dest any) error {
	return readJSONForUID(root, name, dest, os.Geteuid())
}

func readJSONForUID(root *os.Root, name string, dest any, uid int) error {
	file, err := root.OpenFile(name, readFlags(), 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := validateReadInfo(info, false, uid); err != nil {
		return err
	}
	if info.Size() > metadataLimit {
		return errors.New("installation metadata exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, metadataLimit+1))
	if err != nil {
		return err
	}
	if len(data) > metadataLimit {
		return errors.New("installation metadata exceeds size limit")
	}
	return json.Unmarshal(data, dest, json.RejectUnknownMembers(true))
}

func writeJSON(root *os.Root, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := root.OpenFile(name, writeFlags(), publicMetadataMode)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, file.Chmod(publicMetadataMode), file.Sync(), file.Close())
}

func publishableDirectory(root *os.Root, name string) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(file.Chmod(directoryMode), file.Sync(), file.Close())
}

func syncDir(root *os.Root, name string) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func readOwner(root *os.Root, paths Paths) (*Owner, error) {
	var owner Owner
	if err := readJSON(root, ownerFile, &owner); err != nil {
		return nil, err
	}
	if owner.Schema != SchemaVersion || owner.Kind != OwnerKind || !idPattern.MatchString(owner.ID) ||
		owner.UID != os.Geteuid() || owner.Bin != paths.Bin || owner.Store != paths.Store {
		return nil, ErrOwnership
	}
	return &owner, nil
}

func readGeneration(root *os.Root, id string) (Generation, error) {
	return readGenerationForUID(root, id, os.Geteuid())
}

func readGenerationForUID(root *os.Root, id string, uid int) (Generation, error) {
	var generation Generation
	if !idPattern.MatchString(id) {
		return generation, ErrOwnership
	}
	name := filepath.Join(generationDir, id)
	info, err := root.Lstat(name)
	if err != nil {
		return generation, err
	}
	if err := validateReadInfo(info, true, uid); err != nil {
		return generation, err
	}
	if err := readJSONForUID(root, filepath.Join(name, generationFile), &generation, uid); err != nil {
		return generation, err
	}
	if err := generation.Validate(); err != nil {
		return generation, err
	}
	if generation.ID != id {
		return generation, ErrOwnership
	}
	return generation, nil
}

func activeGeneration(root *os.Root) (Generation, error) {
	if _, err := root.Lstat(currentLink); err != nil {
		return Generation{}, err
	}
	target, err := root.Readlink(currentLink)
	if err != nil {
		return Generation{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	id := strings.TrimPrefix(target, generationDir+string(filepath.Separator))
	if target != filepath.Join(generationDir, id) {
		return Generation{}, ErrOwnership
	}
	generation, err := readGeneration(root, id)
	if err != nil {
		return Generation{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return generation, nil
}

var verifyFileObserver atomic.Pointer[func(string)]

// ObserveVerifyFile registers an optional callback invoked whenever verifyFileForUID
// hashes an installed generation product file, returning a restore function.
func ObserveVerifyFile(fn func(string)) func() {
	var next *func(string)
	if fn != nil {
		next = &fn
	}
	prev := verifyFileObserver.Swap(next)
	return func() {
		verifyFileObserver.Store(prev)
	}
}

func verifyFile(root *os.Root, name string, expected File) error {
	return verifyFileForUID(root, name, expected, os.Geteuid())
}

func verifyFileForUID(root *os.Root, name string, expected File, uid int) error {
	file, err := root.OpenFile(name, readFlags(), 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := validateReadInfo(info, false, uid); err != nil {
		return err
	}
	if info.Size() != expected.Size || info.Mode().Perm() != directoryMode {
		return ErrCorrupt
	}
	if observer := verifyFileObserver.Load(); observer != nil {
		(*observer)(name)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, expected.Size+1))
	if err != nil {
		return err
	}
	if n != expected.Size || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
		return ErrCorrupt
	}
	return nil
}

func verifyGeneration(root *os.Root, generation Generation) error {
	for _, name := range Products() {
		if err := verifyFile(root, filepath.Join(generationDir, generation.ID, name), generation.Files[name]); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrCorrupt, name, err)
		}
	}
	return nil
}
