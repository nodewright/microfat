//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package cache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"golang.org/x/sys/unix"
)

var (
	gcGeteuidFunc      = os.Geteuid
	gcUserHomeDirFunc  = os.UserHomeDir
	gcNowFunc          = time.Now
	gcProbeMountExecFn = probeMountExec
	gcAbsPathFunc      = filepath.Abs
	gcFstatatFunc      = unix.Fstatat
)

// SupportsGC reports whether cache status inspection and garbage collection are supported on this platform.
func SupportsGC() bool {
	return true
}

func checkGCCacheDirNotRoot(cleanDir string) error {
	absDir, err := gcAbsPathFunc(cleanDir)
	if err != nil {
		return fmt.Errorf("%w: unable to resolve cache directory %s: %w", format.ErrInsecureCacheDir, cleanDir, err)
	}
	if absDir == string(filepath.Separator) {
		return fmt.Errorf("%w: cache directory cannot be filesystem root: %s", format.ErrInsecureCacheDir, cleanDir)
	}
	return nil
}

type managedRawEntry struct {
	name string
	kind string
	stat unix.Stat_t
}

func resolveExplicitCacheDirReadOnly(cleanDir string, rejectNoExec bool) (int, string, string, bool, error) {
	fd, mountExec, err := probeCacheDirReadOnly(cleanDir)
	if err != nil {
		if isNotExistErr(err) {
			return -1, cleanDir, format.MountExecUnknown, false, nil
		}
		return -1, "", "", false, err
	}
	if rejectNoExec && mountExec == format.MountExecNoExec {
		_ = CloseFD(fd)
		return -1, "", "", false, fmt.Errorf("%w: %s", format.ErrCacheDirNoExec, cleanDir)
	}
	return fd, cleanDir, mountExec, true, nil
}

func autoDiscoveryCacheCandidates() []string {
	var raw []string
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		cand := filepath.Join(xdg, "microfat")
		if !filepath.IsAbs(cand) {
			if absCand, err := gcAbsPathFunc(cand); err == nil && filepath.Clean(absCand) != string(filepath.Separator) {
				cand = absCand
			} else {
				cand = ""
			}
		}
		if cand != "" {
			raw = append(raw, cand)
		}
	} else if gcUserHomeDirFunc != nil {
		if home, err := gcUserHomeDirFunc(); err == nil {
			if trimmed := strings.TrimSpace(home); trimmed != "" && filepath.IsAbs(trimmed) {
				raw = append(raw, filepath.Join(trimmed, ".cache", "microfat"))
			}
		}
	}
	tmpRoot := strings.TrimSpace(os.TempDir())
	if tmpRoot == "" || !filepath.IsAbs(tmpRoot) {
		tmpRoot = "/tmp"
	}
	raw = append(raw, filepath.Join(tmpRoot, fmt.Sprintf(".microfat-%d", gcGeteuidFunc())))

	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, cand := range raw {
		clean := filepath.Clean(cand)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func resolveCacheDirReadOnly(customDir string, rejectNoExec bool) (int, string, string, bool, error) {
	if customDir != "" {
		cleanDir := filepath.Clean(customDir)
		if err := checkGCCacheDirNotRoot(cleanDir); err != nil {
			return -1, "", "", false, err
		}
		return resolveExplicitCacheDirReadOnly(cleanDir, rejectNoExec)
	}
	if envDir := strings.TrimSpace(os.Getenv(format.EnvCacheDir)); envDir != "" {
		cleanDir := filepath.Clean(envDir)
		if err := checkGCCacheDirNotRoot(cleanDir); err != nil {
			return -1, "", "", false, err
		}
		return resolveExplicitCacheDirReadOnly(cleanDir, rejectNoExec)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		cand := filepath.Join(xdg, "microfat")
		if !filepath.IsAbs(cand) {
			if err := checkGCCacheDirNotRoot(cand); err != nil {
				return -1, "", "", false, err
			}
		}
	}

	candidates := autoDiscoveryCacheCandidates()
	primaryDir := candidates[0]
	firstNoExecFD := -1
	firstNoExecDir := ""
	var firstSecurityErr error

	for _, cand := range candidates {
		fd, mountExec, err := probeCacheDirReadOnly(cand)
		if err != nil {
			if isNotExistErr(err) {
				continue
			}
			if firstSecurityErr == nil {
				firstSecurityErr = err
			}
			continue
		}
		if mountExec != format.MountExecNoExec {
			if firstNoExecFD >= 0 {
				_ = CloseFD(firstNoExecFD)
			}
			return fd, cand, mountExec, true, nil
		}
		if firstNoExecFD < 0 {
			firstNoExecFD = fd
			firstNoExecDir = cand
		} else {
			_ = CloseFD(fd)
		}
	}

	if firstNoExecFD >= 0 {
		if !rejectNoExec {
			return firstNoExecFD, firstNoExecDir, format.MountExecNoExec, true, nil
		}
		_ = CloseFD(firstNoExecFD)
		if firstSecurityErr != nil {
			return -1, "", "", false, firstSecurityErr
		}
		return -1, "", "", false, fmt.Errorf("%w: %s", format.ErrCacheDirNoExec, firstNoExecDir)
	}
	if firstSecurityErr != nil {
		return -1, "", "", false, firstSecurityErr
	}
	return -1, primaryDir, format.MountExecUnknown, false, nil
}

func probeCacheDirReadOnly(cleanDir string) (int, string, error) {
	if err := checkGCCacheDirNotRoot(cleanDir); err != nil {
		return -1, "", err
	}
	fd, err := unix.Open(cleanDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if isNotExistErr(err) {
			return -1, "", err
		}
		return -1, "", classifyCacheDirOpenError(cleanDir, err)
	}

	var st unix.Stat_t
	if fstatErr := unix.Fstat(fd, &st); fstatErr != nil {
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: stat cache directory %s: %w", format.ErrInsecureCacheDir, cleanDir, fstatErr)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: cache path %s is not a directory", format.ErrInsecureCacheDir, cleanDir)
	}

	var parentSt unix.Stat_t
	if parentErr := gcFstatatFunc(fd, "..", &parentSt, 0); parentErr != nil {
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: unable to stat parent of cache directory %s: %w",
			format.ErrInsecureCacheDir, cleanDir, parentErr)
	}
	if st.Dev == parentSt.Dev && st.Ino == parentSt.Ino {
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: cache directory cannot be filesystem root: %s", format.ErrInsecureCacheDir, cleanDir)
	}

	euid := gcGeteuidFunc()
	if euid < 0 || st.Uid != uint32(euid) { // #nosec G115 -- euid >= 0 checked
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: cache directory %s owned by UID %d, expected %d",
			format.ErrInsecureCacheDir, cleanDir, st.Uid, euid)
	}
	if st.Mode&format.InsecureCacheModeBits != 0 {
		_ = CloseFD(fd)
		return -1, "", fmt.Errorf("%w: cache directory %s has insecure mode %04o",
			format.ErrInsecureCacheDir, cleanDir, st.Mode&format.FullPermissionMask)
	}

	return fd, gcProbeMountExecFn(fd), nil
}

func classifyCacheDirOpenError(cleanDir string, err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("%w: cache directory root cannot be a symlink: %s", format.ErrInsecureCacheDir, cleanDir)
	}
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, syscall.ENOTDIR) {
		// #nosec G703 -- diagnostic only after failed no-follow open; both branches fail closed.
		if fi, lerr := os.Lstat(cleanDir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: cache directory root cannot be a symlink: %s", format.ErrInsecureCacheDir, cleanDir)
		}
		return fmt.Errorf("%w: cache path is not a directory: %s", format.ErrInsecureCacheDir, cleanDir)
	}
	return fmt.Errorf("%w: opening cache directory %s: %w", format.ErrInsecureCacheDir, cleanDir, err)
}

func readManagedDirEntries(dirFD int, cleanDir string) ([]managedRawEntry, int, error) {
	streamFD, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("opening independent cache directory stream for %s: %w", cleanDir, err)
	}
	dirFile := os.NewFile(uintptr(streamFD), cleanDir)
	defer func() { _ = dirFile.Close() }()

	dirEntries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, 0, fmt.Errorf("reading cache directory %s: %w", cleanDir, err)
	}

	entries := make([]managedRawEntry, 0, len(dirEntries))
	untrackedCount := 0
	for _, de := range dirEntries {
		name := de.Name()
		var kind string
		switch {
		case IsDigestName(name):
			kind = format.CacheEntryKindDigest
		case IsStagingName(name):
			kind = format.CacheEntryKindStaging
		default:
			untrackedCount++
			continue
		}

		var st unix.Stat_t
		if statErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
			if isNotExistErr(statErr) {
				continue
			}
			return nil, 0, fmt.Errorf("inspecting cache entry %s: %w", name, statErr)
		}
		entries = append(entries, managedRawEntry{
			name: name,
			kind: kind,
			stat: st,
		})
	}
	return entries, untrackedCount, nil
}

func isSafeCacheEntryStat(st *unix.Stat_t, euid int) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	if euid < 0 || st.Uid != uint32(euid) { // #nosec G115 -- euid >= 0 checked
		return false
	}
	return st.Mode&cacheUnsafeModeBits == 0
}

func formatUnsafeStatReason(st *unix.Stat_t, euid int, modeStr string) string {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Sprintf("not a regular file (mode %s)", modeStr)
	}
	if euid < 0 || st.Uid != uint32(euid) { // #nosec G115 -- euid >= 0 checked
		return fmt.Sprintf("owned by UID %d, expected %d", st.Uid, euid)
	}
	return fmt.Sprintf("unsafe permissions %s", modeStr)
}

func buildStatusEntryFromStat(name, kind string, st *unix.Stat_t) format.CacheStatusEntry {
	isReg := st.Mode&unix.S_IFMT == unix.S_IFREG
	var sizeBytes int64
	if isReg {
		sizeBytes = max(st.Size, 0)
	}
	mtimeNano := statMtimeUnixNano(st)
	return format.CacheStatusEntry{
		Name:          name,
		Kind:          kind,
		SizeBytes:     sizeBytes,
		MtimeUnixNano: mtimeNano,
		Mtime:         time.Unix(0, mtimeNano).UTC().Format(time.RFC3339),
		Mode:          fmt.Sprintf("%04o", st.Mode&format.FullPermissionMask),
	}
}

func inspectStatusEntry(dirFD int, raw managedRawEntry, euid int) (format.CacheStatusEntry, bool) {
	entry := buildStatusEntryFromStat(raw.name, raw.kind, &raw.stat)
	if !isSafeCacheEntryStat(&raw.stat, euid) {
		entry.Validity = format.CacheValidityUnsafe
		entry.Error = formatUnsafeStatReason(&raw.stat, euid, entry.Mode)
		return entry, true
	}
	if raw.kind == format.CacheEntryKindStaging {
		entry.Validity = format.CacheValidityStaging
		entry.Error = "incomplete staging temp file"
		return entry, true
	}
	if raw.stat.Mode&unix.S_IXUSR == 0 {
		entry.Validity = format.CacheValidityNonExecutable
		entry.Error = "missing owner execute permission"
		return entry, true
	}

	fd, openErr := OpenFileAtFunc(dirFD, raw.name)
	if openErr != nil {
		return classifyStatusOpenError(dirFD, raw.name, entry, openErr, euid)
	}
	defer func() { _ = CloseFD(fd) }()

	var fdStat unix.Stat_t
	if fstatErr := unix.Fstat(fd, &fdStat); fstatErr != nil {
		entry.Validity = format.CacheValidityCorrupt
		entry.Error = fmt.Sprintf("fstat cache entry: %v", fstatErr)
		return entry, true
	}
	entry = buildStatusEntryFromStat(raw.name, raw.kind, &fdStat)
	if !isSafeCacheEntryStat(&fdStat, euid) {
		entry.Validity = format.CacheValidityUnsafe
		entry.Error = formatUnsafeStatReason(&fdStat, euid, entry.Mode)
		return entry, true
	}
	if fdStat.Mode&unix.S_IXUSR == 0 {
		entry.Validity = format.CacheValidityNonExecutable
		entry.Error = "missing owner execute permission"
		return entry, true
	}
	if !verifyCachedFD(fd, raw.name) {
		entry.Validity = format.CacheValidityCorrupt
		entry.Error = "SHA-256 checksum mismatch"
		return entry, true
	}
	entry.Validity = format.CacheValidityValid
	entry.Valid = true
	return entry, true
}

func classifyStatusOpenError(
	dirFD int, name string, entry format.CacheStatusEntry, openErr error, euid int,
) (format.CacheStatusEntry, bool) {
	if isNotExistErr(openErr) {
		return format.CacheStatusEntry{}, false
	}
	var st unix.Stat_t
	statErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if statErr == nil {
		entry = buildStatusEntryFromStat(name, entry.Kind, &st)
		if !isSafeCacheEntryStat(&st, euid) {
			entry.Validity = format.CacheValidityUnsafe
			entry.Error = formatUnsafeStatReason(&st, euid, entry.Mode)
			return entry, true
		}
		entry.Validity = format.CacheValidityCorrupt
		entry.Error = fmt.Sprintf("opening cache entry: %v", openErr)
		return entry, true
	}
	if isNotExistErr(statErr) {
		return format.CacheStatusEntry{}, false
	}
	entry.SizeBytes = 0
	entry.Validity = format.CacheValidityUnsafe
	entry.Error = fmt.Sprintf("opening cache entry: %v", openErr)
	return entry, true
}

func statusImpl(cacheDir string) (*format.CacheStatusReport, error) {
	dirFD, resolvedDir, mountExec, exists, err := resolveCacheDirReadOnly(cacheDir, false)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &format.CacheStatusReport{
			Event:             format.EventCacheStatus,
			TimestampUnixNano: gcNowFunc().UnixNano(),
			CacheDir:          resolvedDir,
			Exists:            false,
			MountExec:         mountExec,
			Entries:           []format.CacheStatusEntry{},
		}, nil
	}
	defer func() { _ = CloseFD(dirFD) }()
	return statusAtFDWithMount(dirFD, resolvedDir, mountExec)
}

func statusAtFDImpl(dirFD int, cleanDir string) (*format.CacheStatusReport, error) {
	if dirFD < 0 || strings.TrimSpace(cleanDir) == "" {
		return nil, errors.New("invalid cache directory descriptor")
	}
	clean := filepath.Clean(cleanDir)
	return statusAtFDWithMount(dirFD, clean, gcProbeMountExecFn(dirFD))
}

func statusAtFDWithMount(dirFD int, cleanDir, mountExec string) (*format.CacheStatusReport, error) {
	rawEntries, untrackedCount, err := readManagedDirEntries(dirFD, cleanDir)
	if err != nil {
		return nil, err
	}

	euid := gcGeteuidFunc()
	entries := make([]format.CacheStatusEntry, 0, len(rawEntries))
	var totalBytes int64
	stagingCount := 0
	unsafeCount := 0

	for _, raw := range rawEntries {
		entry, include := inspectStatusEntry(dirFD, raw, euid)
		if !include {
			continue
		}
		entries = append(entries, entry)
		totalBytes = addInt64Saturating(totalBytes, entry.SizeBytes)
		switch entry.Validity {
		case format.CacheValidityStaging:
			stagingCount++
		case format.CacheValidityUnsafe:
			unsafeCount++
		}
	}

	slices.SortFunc(entries, func(a, b format.CacheStatusEntry) int {
		return strings.Compare(a.Name, b.Name)
	})

	return &format.CacheStatusReport{
		Event:             format.EventCacheStatus,
		TimestampUnixNano: gcNowFunc().UnixNano(),
		CacheDir:          cleanDir,
		Exists:            true,
		MountExec:         mountExec,
		EntryCount:        len(entries),
		TotalBytes:        totalBytes,
		StagingCount:      stagingCount,
		UnsafeCount:       unsafeCount,
		UntrackedCount:    untrackedCount,
		Entries:           entries,
	}, nil
}

func gcImpl(opts GCOptions) (*format.CacheGCReport, error) {
	validated, err := validateGCOptions(opts)
	if err != nil {
		return nil, err
	}

	dirFD, resolvedDir, _, exists, err := resolveCacheDirReadOnly(opts.CacheDir, true)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &format.CacheGCReport{
			Event:             format.EventCacheGC,
			TimestampUnixNano: validated.now.UnixNano(),
			CacheDir:          resolvedDir,
			Exists:            false,
			DryRun:            opts.DryRun,
			KeptDigests:       validated.keptDigests,
			Removed:           []format.CacheGCEntry{},
		}, nil
	}
	defer func() { _ = CloseFD(dirFD) }()
	return gcAtFDValidated(dirFD, resolvedDir, opts, validated)
}

func gcAtFDImpl(dirFD int, cleanDir string, opts GCOptions) (*format.CacheGCReport, error) {
	validated, err := validateGCOptions(opts)
	if err != nil {
		return nil, err
	}
	if dirFD < 0 || strings.TrimSpace(cleanDir) == "" {
		return nil, errors.New("invalid cache directory descriptor")
	}
	clean := filepath.Clean(cleanDir)
	if gcProbeMountExecFn(dirFD) == format.MountExecNoExec {
		return nil, fmt.Errorf("%w: %s", format.ErrCacheDirNoExec, clean)
	}
	return gcAtFDValidated(dirFD, clean, opts, validated)
}

func gcAtFDValidated(
	dirFD int,
	cleanDir string,
	opts GCOptions,
	validated validatedGCOptions,
) (*format.CacheGCReport, error) {
	rawEntries, untrackedCount, err := readManagedDirEntries(dirFD, cleanDir)
	if err != nil {
		return nil, err
	}

	euid := gcGeteuidFunc()
	safeEntries := make([]gcDiskEntry, 0, len(rawEntries))
	unsafeCount := 0
	for _, raw := range rawEntries {
		if !isSafeCacheEntryStat(&raw.stat, euid) {
			unsafeCount++
			continue
		}
		safeEntries = append(safeEntries, gcDiskEntry{
			name:          raw.name,
			kind:          raw.kind,
			sizeBytes:     max(raw.stat.Size, 0),
			mtimeUnixNano: statMtimeUnixNano(&raw.stat),
		})
	}

	plan := planGC(safeEntries, untrackedCount, unsafeCount, validated, opts)
	removed := make([]format.CacheGCEntry, 0, len(plan.planned))
	var reclaimedBytes int64
	enoentCount := 0
	var enoentBytes int64

	if opts.DryRun {
		removed = append(removed, plan.planned...)
		for _, item := range removed {
			reclaimedBytes = addInt64Saturating(reclaimedBytes, item.SizeBytes)
		}
	} else {
		for _, item := range plan.planned {
			if unlinkErr := unlinkAtFunc(dirFD, item.Name, 0); unlinkErr != nil {
				if isNotExistErr(unlinkErr) {
					enoentCount++
					enoentBytes = addInt64Saturating(enoentBytes, item.SizeBytes)
					continue
				}
				partial := buildGCReport(cleanDir, opts, validated, plan, removed, reclaimedBytes, enoentCount, enoentBytes)
				return partial, fmt.Errorf("unlinking cache entry %s: %w", item.Name, unlinkErr)
			}
			removed = append(removed, item)
			reclaimedBytes = addInt64Saturating(reclaimedBytes, item.SizeBytes)
		}
	}

	return buildGCReport(cleanDir, opts, validated, plan, removed, reclaimedBytes, enoentCount, enoentBytes), nil
}

func buildGCReport(
	cleanDir string,
	opts GCOptions,
	validated validatedGCOptions,
	plan gcPlan,
	removed []format.CacheGCEntry,
	reclaimedBytes int64,
	enoentCount int,
	enoentBytes int64,
) *format.CacheGCReport {
	remainingBytes := max(plan.totalSafeBytes-reclaimedBytes, 0)
	remainingBytes = max(remainingBytes-enoentBytes, 0)
	return &format.CacheGCReport{
		Event:              format.EventCacheGC,
		TimestampUnixNano:  validated.now.UnixNano(),
		CacheDir:           cleanDir,
		Exists:             true,
		DryRun:             opts.DryRun,
		KeptDigests:        validated.keptDigests,
		KeptCount:          plan.keptCount,
		KeptBytes:          plan.keptBytes,
		RemovedCount:       len(removed),
		ReclaimedBytes:     reclaimedBytes,
		RemainingCount:     plan.totalSafeCount - len(removed) - enoentCount,
		RemainingBytes:     remainingBytes,
		SkippedUnsafeCount: plan.skippedUnsafeCount,
		SkippedOtherCount:  plan.skippedOtherCount,
		Removed:            removed,
	}
}
