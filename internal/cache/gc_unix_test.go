//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func advanceDirFDOffset(t *testing.T, dirFD int, dir string) {
	t.Helper()
	dupFD, err := unix.Dup(dirFD)
	require.NoError(t, err)
	f := os.NewFile(uintptr(dupFD), dir)
	_, _ = f.ReadDir(1)
	_ = f.Close()
}

func makePrivateCacheDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cache")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o700))
	return dir
}

func writeDigestFile(t *testing.T, dir string, content []byte, mode os.FileMode, mtime time.Time) string {
	t.Helper()
	sum := sha256.Sum256(content)
	name := hex.EncodeToString(sum[:])
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, content, mode))
	require.NoError(t, os.Chmod(p, mode))
	require.NoError(t, os.Chtimes(p, mtime, mtime))
	return name
}

func writeNamedFile(t *testing.T, dir, name string, content []byte, mode os.FileMode, mtime time.Time) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, content, mode))
	require.NoError(t, os.Chmod(p, mode))
	require.NoError(t, os.Chtimes(p, mtime, mtime))
	return p
}

func withStubbedHomeAndEnv(t *testing.T, xdgHome, homeDir, cacheEnv, tmpDir string) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", xdgHome)
	t.Setenv(format.EnvCacheDir, cacheEnv)
	t.Setenv("TMPDIR", tmpDir)
	origHome := gcUserHomeDirFunc
	gcUserHomeDirFunc = func() (string, error) {
		if homeDir == "" {
			return "", errors.New("no home")
		}
		return homeDir, nil
	}
	t.Cleanup(func() { gcUserHomeDirFunc = origHome })
}

func TestStatusExplicitDirSecurityAndMissing(t *testing.T) {
	base := t.TempDir()

	t.Run("missing_explicit_dir_returns_exists_false", func(t *testing.T) {
		missing := filepath.Join(base, "does-not-exist")
		rep, err := Status(missing)
		require.NoError(t, err)
		assert.Equal(t, format.EventCacheStatus, rep.Event)
		assert.Equal(t, missing, rep.CacheDir)
		assert.False(t, rep.Exists)
		assert.Equal(t, format.MountExecUnknown, rep.MountExec)
		assert.Equal(t, 0, rep.EntryCount)
		assert.NotNil(t, rep.Entries)
		assert.Empty(t, rep.Entries)
	})

	t.Run("env_cache_dir_missing_returns_exists_false", func(t *testing.T) {
		envMissing := filepath.Join(base, "env-missing")
		t.Setenv(format.EnvCacheDir, envMissing)
		rep, err := Status("")
		require.NoError(t, err)
		assert.False(t, rep.Exists)
		assert.Equal(t, envMissing, rep.CacheDir)
	})

	t.Run("rejects_root_dir", func(t *testing.T) {
		_, err := Status("/")
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("rejects_symlink_dir", func(t *testing.T) {
		target := filepath.Join(base, "real-dir")
		require.NoError(t, os.MkdirAll(target, 0o700))
		link := filepath.Join(base, "link-dir")
		require.NoError(t, os.Symlink(target, link))

		_, err := Status(link)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
		_, err = Status(link + "/")
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("rejects_regular_file_as_dir", func(t *testing.T) {
		regFile := filepath.Join(base, "not-a-dir")
		require.NoError(t, os.WriteFile(regFile, []byte("x"), 0o700))
		_, err := Status(regFile)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("rejects_insecure_mode_without_remediation", func(t *testing.T) {
		badDir := filepath.Join(base, "world-writable")
		require.NoError(t, os.MkdirAll(badDir, 0o700))
		require.NoError(t, os.Chmod(badDir, 0o777))

		_, err := Status(badDir)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)

		info, statErr := os.Stat(badDir)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o777), info.Mode().Perm(), "Status must never fchmod")
	})

	t.Run("rejects_foreign_uid", func(t *testing.T) {
		goodDir := filepath.Join(base, "foreign-uid")
		require.NoError(t, os.MkdirAll(goodDir, 0o700))
		orig := gcGeteuidFunc
		gcGeteuidFunc = func() int { return os.Geteuid() + 12345 }
		t.Cleanup(func() { gcGeteuidFunc = orig })

		_, err := Status(goodDir)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("rejects_unreadable_parent_eacces", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses 0000 directory permissions")
		}
		parent := filepath.Join(base, "locked-parent")
		child := filepath.Join(parent, "cache")
		require.NoError(t, os.MkdirAll(child, 0o700))
		require.NoError(t, os.Chmod(parent, 0o000))
		t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

		_, err := Status(child)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("rejects_non_dir_via_file_parent", func(t *testing.T) {
		reg := filepath.Join(base, "file-parent")
		require.NoError(t, os.WriteFile(reg, []byte("x"), 0o700))
		_, err := Status(filepath.Join(reg, "child"))
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})
}

func TestStatusAndGCAutoDiscoveryAndNoExec(t *testing.T) {
	base := t.TempDir()
	uid := os.Geteuid()

	t.Run("all_missing_returns_primary_candidate_exists_false", func(t *testing.T) {
		xdg := filepath.Join(base, "xdg1")
		tmp := filepath.Join(base, "tmp1")
		withStubbedHomeAndEnv(t, xdg, "", "", tmp)

		rep, err := Status("")
		require.NoError(t, err)
		assert.False(t, rep.Exists)
		assert.Equal(t, filepath.Join(xdg, "microfat"), rep.CacheDir)

		gcRep, err := GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.NoError(t, err)
		assert.False(t, gcRep.Exists)
		assert.Equal(t, filepath.Join(xdg, "microfat"), gcRep.CacheDir)
	})

	t.Run("home_fallback_and_tmp_fallback_and_dedup", func(t *testing.T) {
		home := filepath.Join(base, "home2")
		tmp := filepath.Join(base, "tmp2")
		tmpCand := filepath.Join(tmp, fmt.Sprintf(".microfat-%d", uid))
		require.NoError(t, os.MkdirAll(tmpCand, 0o700))
		require.NoError(t, os.Chmod(tmpCand, 0o700))
		withStubbedHomeAndEnv(t, "", home, "", tmp)

		rep, err := Status("")
		require.NoError(t, err)
		assert.True(t, rep.Exists)
		assert.Equal(t, tmpCand, rep.CacheDir)

		// Deduplicate when XDG_CACHE_HOME/microfat equals TMPDIR/.microfat-<uid>.
		t.Setenv("XDG_CACHE_HOME", tmp)
		t.Setenv("TMPDIR", filepath.Join(tmp, "microfat"))
		cands, cErr := autoDiscoveryCacheCandidates()
		require.NoError(t, cErr)
		assert.NotEmpty(t, cands)

		// Empty TMPDIR falls back to /tmp.
		t.Setenv("TMPDIR", "")
		cands, cErr = autoDiscoveryCacheCandidates()
		require.NoError(t, cErr)
		assert.Contains(t, cands, filepath.Join("/tmp", fmt.Sprintf(".microfat-%d", uid)))
	})

	t.Run("security_error_on_primary_with_missing_fallback_fails_closed", func(t *testing.T) {
		xdg := filepath.Join(base, "xdg3")
		tmp := filepath.Join(base, "tmp3")
		badPrimary := filepath.Join(xdg, "microfat")
		require.NoError(t, os.MkdirAll(badPrimary, 0o700))
		require.NoError(t, os.Chmod(badPrimary, 0o720))
		withStubbedHomeAndEnv(t, xdg, "", "", tmp)

		_, err := Status("")
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)

		_, err = GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("security_error_on_primary_falls_through_to_safe_fallback", func(t *testing.T) {
		xdg := filepath.Join(base, "xdg4")
		tmp := filepath.Join(base, "tmp4")
		badPrimary := filepath.Join(xdg, "microfat")
		require.NoError(t, os.MkdirAll(badPrimary, 0o700))
		require.NoError(t, os.Chmod(badPrimary, 0o777))
		goodFallback := filepath.Join(tmp, fmt.Sprintf(".microfat-%d", uid))
		require.NoError(t, os.MkdirAll(goodFallback, 0o700))
		require.NoError(t, os.Chmod(goodFallback, 0o700))
		withStubbedHomeAndEnv(t, xdg, "", "", tmp)

		origProbe := gcProbeMountExecFn
		gcProbeMountExecFn = func(int) string { return format.MountExecExec }
		t.Cleanup(func() { gcProbeMountExecFn = origProbe })

		rep, err := Status("")
		require.NoError(t, err)
		assert.True(t, rep.Exists)
		assert.Equal(t, goodFallback, rep.CacheDir)
	})

	t.Run("noexec_preference_and_status_fallback_vs_gc_rejection", func(t *testing.T) {
		xdg := filepath.Join(base, "xdg5")
		tmp := filepath.Join(base, "tmp5")
		noexecPrimary := filepath.Join(xdg, "microfat")
		require.NoError(t, os.MkdirAll(noexecPrimary, 0o700))
		require.NoError(t, os.Chmod(noexecPrimary, 0o700))
		withStubbedHomeAndEnv(t, xdg, "", "", tmp)

		origProbe := gcProbeMountExecFn
		gcProbeMountExecFn = func(int) string { return format.MountExecNoExec }
		t.Cleanup(func() { gcProbeMountExecFn = origProbe })

		// Explicit noexec: Status succeeds with mount_exec=noexec; GC rejects with ErrCacheDirNoExec.
		rep, err := Status(noexecPrimary)
		require.NoError(t, err)
		assert.True(t, rep.Exists)
		assert.Equal(t, format.MountExecNoExec, rep.MountExec)

		_, err = GC(GCOptions{CacheDir: noexecPrimary, MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrCacheDirNoExec)

		// Auto-discovery with only noexec candidate: Status succeeds; GC fails closed.
		rep, err = Status("")
		require.NoError(t, err)
		assert.True(t, rep.Exists)
		assert.Equal(t, format.MountExecNoExec, rep.MountExec)
		assert.Equal(t, noexecPrimary, rep.CacheDir)

		_, err = GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrCacheDirNoExec)

		// Now add an exec fallback candidate: both Status and GC prefer the exec fallback!
		execFallback := filepath.Join(tmp, fmt.Sprintf(".microfat-%d", uid))
		require.NoError(t, os.MkdirAll(execFallback, 0o700))
		require.NoError(t, os.Chmod(execFallback, 0o700))

		var primaryStat unix.Stat_t
		require.NoError(t, unix.Stat(noexecPrimary, &primaryStat))
		gcProbeMountExecFn = func(fd int) string {
			var st unix.Stat_t
			if unix.Fstat(fd, &st) == nil && st.Dev == primaryStat.Dev && st.Ino == primaryStat.Ino {
				return format.MountExecNoExec
			}
			return format.MountExecExec
		}

		rep, err = Status("")
		require.NoError(t, err)
		assert.Equal(t, execFallback, rep.CacheDir)
		assert.Equal(t, format.MountExecExec, rep.MountExec)

		gcRep, err := GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.NoError(t, err)
		assert.Equal(t, execFallback, gcRep.CacheDir)
		assert.True(t, gcRep.Exists)
	})

	t.Run("security_error_plus_noexec_fallback_fails_gc_with_security_err", func(t *testing.T) {
		xdg := filepath.Join(base, "xdg6")
		tmp := filepath.Join(base, "tmp6")
		badPrimary := filepath.Join(xdg, "microfat")
		require.NoError(t, os.MkdirAll(badPrimary, 0o700))
		require.NoError(t, os.Chmod(badPrimary, 0o777))
		noexecFallback := filepath.Join(tmp, fmt.Sprintf(".microfat-%d", uid))
		require.NoError(t, os.MkdirAll(noexecFallback, 0o700))
		require.NoError(t, os.Chmod(noexecFallback, 0o700))
		withStubbedHomeAndEnv(t, xdg, "", "", tmp)

		origProbe := gcProbeMountExecFn
		gcProbeMountExecFn = func(int) string { return format.MountExecNoExec }
		t.Cleanup(func() { gcProbeMountExecFn = origProbe })

		rep, err := Status("")
		require.NoError(t, err)
		assert.Equal(t, noexecFallback, rep.CacheDir)
		assert.Equal(t, format.MountExecNoExec, rep.MountExec)

		_, err = GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})
}

func TestStatusEntryValidityAndIndependentStream(t *testing.T) {
	dir := makePrivateCacheDir(t)
	mtime := time.Unix(1_700_000_000, 0).UTC()

	validPayload := []byte("valid executable payload")
	validName := writeDigestFile(t, dir, validPayload, 0o700, mtime)

	corruptName := testDigestHex("expected-corrupt")
	writeNamedFile(t, dir, corruptName, []byte("wrong bytes"), 0o700, mtime)

	nonExecPayload := []byte("non executable payload")
	nonExecName := writeDigestFile(t, dir, nonExecPayload, 0o600, mtime)

	execOnlyName := testDigestHex("exec-only-0100")
	writeNamedFile(t, dir, execOnlyName, []byte("unreadable"), 0o100, mtime)

	stagingName := ".exec-abc12345.tmp"
	writeNamedFile(t, dir, stagingName, []byte("staging"), 0o700, mtime)

	symlinkName := testDigestHex("unsafe-symlink")
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, symlinkName)))

	subdirName := testDigestHex("unsafe-subdir")
	require.NoError(t, os.Mkdir(filepath.Join(dir, subdirName), 0o700))

	fifoName := testDigestHex("unsafe-fifo")
	require.NoError(t, unix.Mkfifo(filepath.Join(dir, fifoName), 0o600))

	unsafeModeName := testDigestHex("unsafe-mode")
	writeNamedFile(t, dir, unsafeModeName, []byte("unsafe-mode"), 0o720, mtime)

	// Untracked entries must only increment UntrackedCount.
	writeNamedFile(t, dir, "README.txt", []byte("notes"), 0o600, mtime)
	writeNamedFile(t, dir, strings.ToUpper(validName), []byte("upper"), 0o700, mtime)
	writeNamedFile(t, dir, ".exec-.tmp", []byte("short"), 0o700, mtime)

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { _ = CloseFD(dirFD) }()

	// Advance dirFD's offset before calling StatusAtFD to verify an independent stream is used.
	advanceDirFDOffset(t, dirFD, dir)

	rep, err := StatusAtFD(dirFD, dir)
	require.NoError(t, err)
	assert.True(t, rep.Exists)
	assert.Equal(t, 9, rep.EntryCount)
	assert.Equal(t, 1, rep.StagingCount)
	assert.Equal(t, 4, rep.UnsafeCount)
	assert.Equal(t, 3, rep.UntrackedCount)

	// Verify caller's dirFD is still open!
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(dirFD, &st))

	byName := make(map[string]format.CacheStatusEntry, len(rep.Entries))
	for i, e := range rep.Entries {
		byName[e.Name] = e
		if i > 0 {
			assert.Less(t, rep.Entries[i-1].Name, e.Name, "entries must be sorted by Name ASC")
		}
	}

	assert.Equal(t, format.CacheValidityValid, byName[validName].Validity)
	assert.True(t, byName[validName].Valid)
	assert.Empty(t, byName[validName].Error)
	assert.Equal(t, "0700", byName[validName].Mode)

	assert.Equal(t, format.CacheValidityCorrupt, byName[corruptName].Validity)
	assert.False(t, byName[corruptName].Valid)

	assert.Equal(t, format.CacheValidityNonExecutable, byName[nonExecName].Validity)
	assert.False(t, byName[nonExecName].Valid)

	// Note: root ignores 0o100 EACCES; non-root hits EACCES -> corrupt.
	if os.Geteuid() != 0 {
		assert.Equal(t, format.CacheValidityCorrupt, byName[execOnlyName].Validity)
		assert.False(t, byName[execOnlyName].Valid)
	}

	assert.Equal(t, format.CacheValidityStaging, byName[stagingName].Validity)
	assert.False(t, byName[stagingName].Valid)

	for _, unsafeEntryName := range []string{symlinkName, subdirName, fifoName, unsafeModeName} {
		entry := byName[unsafeEntryName]
		assert.Equal(t, format.CacheValidityUnsafe, entry.Validity)
		assert.False(t, entry.Valid)
		if unsafeEntryName != unsafeModeName {
			assert.Equal(t, int64(0), entry.SizeBytes, "non-regular entries must report size_bytes 0")
		}
	}

	_, err = StatusAtFD(-1, dir)
	require.Error(t, err)
	_, err = StatusAtFD(dirFD, "")
	require.Error(t, err)
}

func TestStatusConcurrentENOENTAndReplaceRace(t *testing.T) {
	dir := makePrivateCacheDir(t)
	mtime := time.Unix(1_700_000_000, 0).UTC()
	goneName := writeDigestFile(t, dir, []byte("vanishes"), 0o700, mtime)
	racedName := writeDigestFile(t, dir, []byte("becomes-symlink"), 0o700, mtime)

	origOpen := OpenFileAtFunc
	OpenFileAtFunc = func(dirFD int, name string) (int, error) {
		switch name {
		case goneName:
			return -1, unix.ENOENT
		case racedName:
			_ = os.Remove(filepath.Join(dir, racedName))
			_ = os.Symlink("/etc/passwd", filepath.Join(dir, racedName))
			return origOpen(dirFD, name)
		default:
			return origOpen(dirFD, name)
		}
	}
	t.Cleanup(func() { OpenFileAtFunc = origOpen })

	rep, err := Status(dir)
	require.NoError(t, err)
	assert.Equal(t, 1, rep.EntryCount, "ENOENT entry must be skipped cleanly")
	require.Len(t, rep.Entries, 1)
	assert.Equal(t, racedName, rep.Entries[0].Name)
	assert.Equal(t, format.CacheValidityUnsafe, rep.Entries[0].Validity)
	assert.Equal(t, int64(0), rep.Entries[0].SizeBytes)

	t.Run("fd_recheck_races_and_foreign_uid_entry", func(t *testing.T) {
		sub := makePrivateCacheDir(t)
		n1 := writeDigestFile(t, sub, []byte("becomes-nonexec"), 0o700, mtime)
		n2 := writeDigestFile(t, sub, []byte("becomes-unsafe"), 0o700, mtime)
		n3 := writeDigestFile(t, sub, []byte("open-fail-vanish"), 0o700, mtime)
		n4 := writeDigestFile(t, sub, []byte("open-fail-fstat-err"), 0o700, mtime)
		n5 := writeDigestFile(t, sub, []byte("bad-fd"), 0o700, mtime)

		origOpen2 := OpenFileAtFunc
		OpenFileAtFunc = func(dirFD int, name string) (int, error) {
			switch name {
			case n1:
				fd, oerr := origOpen2(dirFD, name)
				if oerr == nil {
					_ = unix.Fchmod(fd, 0o600)
				}
				return fd, oerr
			case n2:
				fd, oerr := origOpen2(dirFD, name)
				if oerr == nil {
					_ = unix.Fchmod(fd, 0o720)
				}
				return fd, oerr
			case n3:
				_ = os.Remove(filepath.Join(sub, n3))
				return -1, unix.EACCES
			case n4:
				return -1, unix.EIO
			case n5:
				return 999999, nil
			default:
				return origOpen2(dirFD, name)
			}
		}
		t.Cleanup(func() { OpenFileAtFunc = origOpen2 })

		subFD, err := unix.Open(sub, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = CloseFD(subFD) }()

		sRep, err := StatusAtFD(subFD, sub)
		require.NoError(t, err)
		byN := make(map[string]format.CacheStatusEntry, len(sRep.Entries))
		for _, e := range sRep.Entries {
			byN[e.Name] = e
		}
		assert.Equal(t, format.CacheValidityNonExecutable, byN[n1].Validity)
		assert.Equal(t, format.CacheValidityUnsafe, byN[n2].Validity)
		assert.NotContains(t, byN, n3)
		assert.Equal(t, format.CacheValidityCorrupt, byN[n4].Validity)
		assert.Equal(t, format.CacheValidityCorrupt, byN[n5].Validity)

		// Verify foreign UID formatting on entry stat.
		foreign := formatUnsafeStatReason(&unix.Stat_t{Mode: unix.S_IFREG | 0o700, Uid: 99999}, 1000, "0700")
		assert.Contains(t, foreign, "owned by UID 99999")
		assert.False(t, isSafeCacheEntryStat(&unix.Stat_t{Mode: unix.S_IFREG | 0o700, Uid: 99999}, 1000))

		// Verify non-directory fd fails cleanly on StatusAtFD and GCAtFD.
		regPath := filepath.Join(sub, "regular.txt")
		require.NoError(t, os.WriteFile(regPath, []byte("x"), 0o600))
		regFD, rErr := unix.Open(regPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, rErr)
		defer func() { _ = CloseFD(regFD) }()
		_, err = StatusAtFD(regFD, sub)
		require.Error(t, err)
		_, err = GCAtFD(regFD, sub, GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.Error(t, err)
	})
}

func TestGCRealFilesystemSecurityAndErrors(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	t.Run("dry_run_and_full_execution_preserve_unsafe_and_unrelated", func(t *testing.T) {
		dir := makePrivateCacheDir(t)
		keptName := writeDigestFile(t, dir, []byte("kept-binary"), 0o700, now.Add(-48*time.Hour))
		oldName := writeDigestFile(t, dir, []byte("old-binary"), 0o700, now.Add(-24*time.Hour))
		staleStaging := ".exec-stale123.tmp"
		writeNamedFile(t, dir, staleStaging, []byte("stale"), 0o700, now.Add(-10*time.Minute))
		freshStaging := ".exec-fresh123.tmp"
		writeNamedFile(t, dir, freshStaging, []byte("fresh"), 0o700, now.Add(-1*time.Minute))

		// Unsafe & unrelated files that must NEVER be removed.
		symInside := testDigestHex("sym-inside")
		require.NoError(t, os.Symlink(filepath.Join(dir, keptName), filepath.Join(dir, symInside)))
		symOutside := testDigestHex("sym-outside")
		require.NoError(t, os.Symlink("/bin/sh", filepath.Join(dir, symOutside)))
		subDir := testDigestHex("subdir")
		require.NoError(t, os.Mkdir(filepath.Join(dir, subDir), 0o700))
		fifo := testDigestHex("fifo")
		require.NoError(t, unix.Mkfifo(filepath.Join(dir, fifo), 0o600))
		unsafeMode := testDigestHex("unsafe-perm")
		writeNamedFile(t, dir, unsafeMode, []byte("badperm"), 0o620, now.Add(-48*time.Hour))
		stickyMode := testDigestHex("unsafe-sticky")
		writeNamedFile(t, dir, stickyMode, []byte("sticky"), os.ModeSticky|0o700, now.Add(-48*time.Hour))
		unrelated := "custom-note.txt"
		writeNamedFile(t, dir, unrelated, []byte("keep-me"), 0o600, now.Add(-48*time.Hour))

		// Dry-run first.
		dryRep, err := GC(GCOptions{
			CacheDir:    dir,
			KeepDigests: []string{keptName},
			DryRun:      true,
			Now:         now,
		})
		require.NoError(t, err)
		assert.True(t, dryRep.Exists)
		assert.True(t, dryRep.DryRun)
		assert.Equal(t, 1, dryRep.KeptCount)
		assert.Equal(t, int64(len("kept-binary")), dryRep.KeptBytes)
		assert.Equal(t, 2, dryRep.RemovedCount)
		assert.Equal(t, int64(len("old-binary")+len("stale")), dryRep.ReclaimedBytes)
		assert.Equal(t, 2, dryRep.RemainingCount) // keptName + freshStaging
		assert.Equal(t, int64(len("kept-binary")+len("fresh")), dryRep.RemainingBytes)
		assert.Equal(t, 6, dryRep.SkippedUnsafeCount)
		assert.Equal(t, 2, dryRep.SkippedOtherCount) // unrelated + freshStaging

		// Dry-run must leave oldName and staleStaging on disk.
		_, err = os.Lstat(filepath.Join(dir, oldName))
		require.NoError(t, err)
		_, err = os.Lstat(filepath.Join(dir, staleStaging))
		require.NoError(t, err)

		// Live GC run.
		liveRep, err := GC(GCOptions{
			CacheDir:    dir,
			KeepDigests: []string{keptName},
			Now:         now,
		})
		require.NoError(t, err)
		assert.False(t, liveRep.DryRun)
		assert.Equal(t, dryRep.RemovedCount, liveRep.RemovedCount)
		assert.Equal(t, dryRep.ReclaimedBytes, liveRep.ReclaimedBytes)
		assert.Equal(t, dryRep.RemainingCount, liveRep.RemainingCount)
		assert.Equal(t, dryRep.RemainingBytes, liveRep.RemainingBytes)

		_, err = os.Lstat(filepath.Join(dir, oldName))
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Lstat(filepath.Join(dir, staleStaging))
		require.ErrorIs(t, err, os.ErrNotExist)

		// Protected & unsafe & unrelated files must all still exist.
		mustExist := []string{keptName, freshStaging, symInside, symOutside, subDir, fifo, unsafeMode, stickyMode, unrelated}
		for _, name := range mustExist {
			_, lerr := os.Lstat(filepath.Join(dir, name))
			require.NoError(t, lerr, "protected/unsafe/unrelated entry %s must remain", name)
		}
	})

	t.Run("unlinkat_enoent_omitted_and_non_enoent_returns_partial_report", func(t *testing.T) {
		dir := makePrivateCacheDir(t)
		d1 := writeDigestFile(t, dir, []byte("aaaa"), 0o700, now.Add(-2*time.Hour))
		d2 := writeDigestFile(t, dir, []byte("bbbbb"), 0o700, now.Add(-2*time.Hour))
		d3 := writeDigestFile(t, dir, []byte("cccccc"), 0o700, now.Add(-2*time.Hour))
		names := []string{d1, d2, d3}
		// Sort names to match deterministic eviction order (Name ASC).
		if names[0] > names[1] {
			names[0], names[1] = names[1], names[0]
		}
		if names[1] > names[2] {
			names[1], names[2] = names[2], names[1]
		}
		if names[0] > names[1] {
			names[0], names[1] = names[1], names[0]
		}

		// Case 1: ENOENT on first entry omits it without error.
		origUnlink := unlinkAtFunc
		unlinkAtFunc = func(dirFD int, path string, flags int) error {
			if path == names[0] {
				_ = origUnlink(dirFD, path, flags)
				return unix.ENOENT
			}
			return origUnlink(dirFD, path, flags)
		}
		t.Cleanup(func() { unlinkAtFunc = origUnlink })

		rep, err := GC(GCOptions{CacheDir: dir, MaxAge: time.Hour, MaxAgeSet: true, Now: now})
		require.NoError(t, err)
		assert.Equal(t, 2, rep.RemovedCount)
		assert.Equal(t, 0, rep.RemainingCount)
		assert.Equal(t, int64(0), rep.RemainingBytes)
		for _, r := range rep.Removed {
			assert.NotEqual(t, names[0], r.Name)
		}

		// Case 2: EACCES on second entry returns partial report with only completed removal.
		dA := writeDigestFile(t, dir, []byte("1111"), 0o700, now.Add(-2*time.Hour))
		dB := writeDigestFile(t, dir, []byte("22222"), 0o700, now.Add(-2*time.Hour))
		dC := writeDigestFile(t, dir, []byte("333333"), 0o700, now.Add(-2*time.Hour))
		pair := []string{dA, dB, dC}
		for i := range pair {
			for j := i + 1; j < len(pair); j++ {
				if pair[i] > pair[j] {
					pair[i], pair[j] = pair[j], pair[i]
				}
			}
		}

		unlinkAtFunc = func(dirFD int, path string, flags int) error {
			if path == pair[1] {
				return unix.EACCES
			}
			return origUnlink(dirFD, path, flags)
		}

		partial, gcErr := GC(GCOptions{CacheDir: dir, MaxAge: time.Hour, MaxAgeSet: true, Now: now})
		require.Error(t, gcErr)
		require.NotNil(t, partial)
		assert.Equal(t, 1, partial.RemovedCount)
		require.Len(t, partial.Removed, 1)
		assert.Equal(t, pair[0], partial.Removed[0].Name)
		assert.Equal(t, 2, partial.RemainingCount)
	})

	t.Run("gc_at_fd_validation_and_independent_stream", func(t *testing.T) {
		dir := makePrivateCacheDir(t)
		stale := writeDigestFile(t, dir, []byte("old-at-fd"), 0o700, now.Add(-2*time.Hour))

		dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = CloseFD(dirFD) }()

		advanceDirFDOffset(t, dirFD, dir)

		rep, err := GCAtFD(dirFD, dir, GCOptions{MaxAge: time.Hour, MaxAgeSet: true, Now: now})
		require.NoError(t, err)
		assert.Equal(t, 1, rep.RemovedCount)
		assert.Equal(t, stale, rep.Removed[0].Name)

		var st unix.Stat_t
		require.NoError(t, unix.Fstat(dirFD, &st), "GCAtFD must not close caller dirFD")

		_, err = GCAtFD(-1, dir, GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.Error(t, err)
		_, err = GCAtFD(dirFD, "", GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.Error(t, err)

		origProbe := gcProbeMountExecFn
		gcProbeMountExecFn = func(int) string { return format.MountExecNoExec }
		t.Cleanup(func() { gcProbeMountExecFn = origProbe })
		_, err = GCAtFD(dirFD, dir, GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrCacheDirNoExec)
		_, err = GCAtFD(dirFD, dir, GCOptions{})
		require.Error(t, err)
	})

	t.Run("gc_error_paths_and_mount_probe_classification", func(t *testing.T) {
		_, err := GC(GCOptions{})
		require.Error(t, err)

		// classifyCacheDirOpenError handles ELOOP symlink rejection directly.
		err = classifyCacheDirOpenError("/tmp/sym-cache", unix.ELOOP)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
		assert.Contains(t, err.Error(), "symlink")

		// Relative TMPDIR falls back to /tmp and duplicate candidate paths are deduplicated.
		sameParent := t.TempDir()
		origGeteuid := gcGeteuidFunc
		origHome := gcUserHomeDirFunc
		t.Cleanup(func() {
			gcGeteuidFunc = origGeteuid
			gcUserHomeDirFunc = origHome
		})
		t.Setenv("TMPDIR", "relative-tmp")
		t.Setenv("XDG_CACHE_HOME", "/tmp")
		cands, cErr := autoDiscoveryCacheCandidates()
		require.NoError(t, cErr)
		assert.NotEmpty(t, cands)
		assert.Contains(t, cands, filepath.Join("/tmp", fmt.Sprintf(".microfat-%d", gcGeteuidFunc())))

		// Deduplicate identical explicit candidate paths when XDG matches HOME/.cache.
		t.Setenv("XDG_CACHE_HOME", filepath.Join(sameParent, ".cache"))
		gcUserHomeDirFunc = func() (string, error) { return sameParent, nil }
		dupCands, dupErr := autoDiscoveryCacheCandidates()
		require.NoError(t, dupErr)
		seen := make(map[string]int, len(dupCands))
		for _, c := range dupCands {
			seen[c]++
			assert.Equal(t, 1, seen[c], "duplicate candidate %s", c)
		}

		// Two default candidates both reporting ST_NOEXEC close the second descriptor cleanly.
		d1 := filepath.Join(sameParent, "c1", "microfat")
		d2 := filepath.Join(sameParent, "c2", ".microfat-"+fmt.Sprintf("%d", gcGeteuidFunc()))
		require.NoError(t, os.MkdirAll(d1, 0o700))
		require.NoError(t, os.MkdirAll(d2, 0o700))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(sameParent, "c1"))
		t.Setenv("TMPDIR", filepath.Join(sameParent, "c2"))
		origProbe := gcProbeMountExecFn
		t.Cleanup(func() { gcProbeMountExecFn = origProbe })
		gcProbeMountExecFn = func(int) string { return format.MountExecNoExec }
		_, err = GC(GCOptions{MaxAge: time.Hour, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrCacheDirNoExec)

		// Linux mount probe error and ST_NOEXEC branches.
		origFstatfs := fstatfsGCFunc
		t.Cleanup(func() { fstatfsGCFunc = origFstatfs })
		fstatfsGCFunc = func(_ int, _ *unix.Statfs_t) error { return unix.EIO }
		assert.Equal(t, format.MountExecUnknown, probeMountExec(-1))
		fstatfsGCFunc = func(_ int, buf *unix.Statfs_t) error {
			buf.Flags = unix.ST_NOEXEC
			return nil
		}
		assert.Equal(t, format.MountExecNoExec, probeMountExec(-1))
	})
}

func topLevelDirUnderRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	trimmed := strings.TrimPrefix(filepath.Clean(wd), string(filepath.Separator))
	if trimmed == "" {
		return "/tmp"
	}
	first, _, _ := strings.Cut(trimmed, string(filepath.Separator))
	return string(filepath.Separator) + first
}

func TestStatusAndGC_RootDotAndDotDotGuards(t *testing.T) {
	assert.True(t, SupportsGC())

	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	t.Run("dot_from_root_rejected", func(t *testing.T) {
		require.NoError(t, os.Chdir(string(filepath.Separator)))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		_, statusErr := Status(".")
		require.ErrorIs(t, statusErr, format.ErrInsecureCacheDir)

		_, gcErr := GC(GCOptions{CacheDir: ".", MaxAgeSet: true})
		require.ErrorIs(t, gcErr, format.ErrInsecureCacheDir)

		t.Setenv(format.EnvCacheDir, ".")
		_, envErr := Status("")
		require.ErrorIs(t, envErr, format.ErrInsecureCacheDir)

		_, _, probeErr := probeCacheDirReadOnly(".")
		require.ErrorIs(t, probeErr, format.ErrInsecureCacheDir)
	})

	t.Run("dotdot_from_top_level_dir_rejected", func(t *testing.T) {
		topDir := topLevelDirUnderRoot(t)
		require.NoError(t, os.Chdir(topDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		_, statusErr := Status("..")
		require.ErrorIs(t, statusErr, format.ErrInsecureCacheDir)

		_, gcErr := GC(GCOptions{CacheDir: "..", MaxAgeSet: true})
		require.ErrorIs(t, gcErr, format.ErrInsecureCacheDir)

		t.Setenv(format.EnvCacheDir, "..")
		_, envErr := Status("")
		require.ErrorIs(t, envErr, format.ErrInsecureCacheDir)

		_, _, probeErr := probeCacheDirReadOnly("..")
		require.ErrorIs(t, probeErr, format.ErrInsecureCacheDir)
	})

	t.Run("abs_failure_fails_closed_and_relative_xdg_resolved", func(t *testing.T) {
		work := t.TempDir()
		require.NoError(t, os.Chdir(work))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		t.Setenv(format.EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "rel-xdg")
		cands, cErr := autoDiscoveryCacheCandidates()
		require.NoError(t, cErr)
		require.NotEmpty(t, cands)
		assert.Equal(t, filepath.Join(work, "rel-xdg", "microfat"), cands[0])

		origAbs := gcAbsPathFunc
		t.Cleanup(func() { gcAbsPathFunc = origAbs })
		simErr := errors.New("simulated getwd failure")
		gcAbsPathFunc = func(string) (string, error) { return "", simErr }

		_, statusErr := Status("rel-dir")
		require.ErrorIs(t, statusErr, format.ErrInsecureCacheDir)

		t.Setenv(format.EnvCacheDir, "rel-env")
		_, envErr := Status("")
		require.ErrorIs(t, envErr, format.ErrInsecureCacheDir)

		t.Setenv(format.EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "rel-xdg")
		_, xdgErr := Status("")
		require.ErrorIs(t, xdgErr, format.ErrInsecureCacheDir)

		_, _, probeErr := probeCacheDirReadOnly("rel-probe")
		require.ErrorIs(t, probeErr, format.ErrInsecureCacheDir)

		// autoDiscoveryCacheCandidates fails closed on unresolvable relative XDG_CACHE_HOME.
		_, candsErr := autoDiscoveryCacheCandidates()
		require.ErrorIs(t, candsErr, format.ErrInsecureCacheDir)
	})

	t.Run("fstatat_parent_error_and_same_dev_ino_rejected", func(t *testing.T) {
		dir := makePrivateCacheDir(t)

		origFstatat := gcFstatatFunc
		t.Cleanup(func() { gcFstatatFunc = origFstatat })

		gcFstatatFunc = func(int, string, *unix.Stat_t, int) error {
			return unix.EACCES
		}
		_, err := Status(dir)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)

		gcFstatatFunc = func(dirFD int, path string, stat *unix.Stat_t, _ int) error {
			require.Equal(t, "..", path)
			return unix.Fstat(dirFD, stat)
		}
		_, err = GC(GCOptions{CacheDir: dir, MaxAgeSet: true})
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})
}
