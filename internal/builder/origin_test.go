package builder

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsMemfdTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		target   string
		expected bool
	}{
		{
			name:     "ValidKernelMemfdWithSlash",
			target:   "/memfd:microfat_payload (deleted)",
			expected: true,
		},
		{
			name:     "ValidKernelMemfdWithoutSlash",
			target:   "memfd:microfat (deleted)",
			expected: true,
		},
		{
			name:     "Negative_OptMemfdBuild",
			target:   "/opt/memfd:build/microfat",
			expected: false,
		},
		{
			name:     "Negative_OptReleaseDeleted",
			target:   "/opt/release (deleted)/microfat",
			expected: false,
		},
		{
			name:     "Negative_EmptyName",
			target:   "/memfd: (deleted)",
			expected: false,
		},
		{
			name:     "Negative_ContainsSlashInName",
			target:   "/memfd:nested/name (deleted)",
			expected: false,
		},
		{
			name:     "Negative_NoDeletedSuffix",
			target:   "/memfd:microfat",
			expected: false,
		},
		{
			name:     "Negative_ArbitraryPath",
			target:   "/usr/local/bin/microfat",
			expected: false,
		},
	}

	for _, tt := range tests {
		tc := tt
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.expected, isMemfdTarget(tc.target))
		})
	}
}

func TestIsInsideCache_ComponentComparison(t *testing.T) {
	tempDir := t.TempDir()
	cacheDir := filepath.Join(tempDir, "cache", "microfat")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))

	insecureDir := filepath.Join(tempDir, "insecure_cache")
	require.NoError(t, os.MkdirAll(insecureDir, 0o755))
	require.NoError(t, os.Chmod(insecureDir, 0o777))

	validDigest := strings.Repeat("a", canonicalSHA256HexLen)
	upperDigest := strings.Repeat("A", canonicalSHA256HexLen)
	shortDigest := strings.Repeat("a", canonicalSHA256HexLen-1)

	origResolveCache := resolveCacheDirFDFunc
	t.Cleanup(func() {
		resolveCacheDirFDFunc = origResolveCache
	})
	resolveCacheDirFDFunc = func(string) (int, string, error) {
		return -1, cacheDir, nil
	}

	tests := []struct {
		name     string
		target   string
		expected bool
	}{
		{
			name:     "ValidDirectSHA256Child",
			target:   filepath.Join(cacheDir, validDigest),
			expected: true,
		},
		{
			name:     "ValidDirectSHA256ChildDeleted",
			target:   filepath.Join(cacheDir, validDigest+exeDeletedSuffix),
			expected: true,
		},
		{
			name:     "Negative_NonDigestBasename",
			target:   filepath.Join(cacheDir, "microfat"),
			expected: false,
		},
		{
			name:     "Negative_UppercaseDigest",
			target:   filepath.Join(cacheDir, upperDigest),
			expected: false,
		},
		{
			name:     "Negative_ShortDigest",
			target:   filepath.Join(cacheDir, shortDigest),
			expected: false,
		},
		{
			name:     "Negative_NestedSHA256Child",
			target:   filepath.Join(cacheDir, "sub", validDigest),
			expected: false,
		},
		{
			name:     "Negative_ChildStartingWithTwoDots",
			target:   filepath.Join(cacheDir, "..foo"),
			expected: false,
		},
		{
			name:     "Negative_CacheRootItself",
			target:   cacheDir,
			expected: false,
		},
		{
			name:     "Negative_SiblingPrefixDir",
			target:   filepath.Join(tempDir, "cache", "microfat-tools", validDigest),
			expected: false,
		},
		{
			name:     "Negative_ParentDir",
			target:   filepath.Join(tempDir, "cache"),
			expected: false,
		},
		{
			name:     "Negative_UnrelatedPath",
			target:   "/usr/local/bin/microfat",
			expected: false,
		},
	}

	for _, tt := range tests {
		tc := tt
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, isInsideCache(tc.target))
		})
	}

	t.Run("Negative_RootFilesystemOverride", func(t *testing.T) {
		t.Setenv(format.EnvCacheDir, string(filepath.Separator))
		resolveCacheDirFDFunc = func(string) (int, string, error) {
			return -1, string(filepath.Separator), nil
		}
		assert.False(t, isInsideCache(filepath.Join(string(filepath.Separator), validDigest)))
		assert.False(t, isInsideCache("/usr/local/bin/microfat"))
	})

	t.Run("Negative_InsecureWritableCacheDir", func(t *testing.T) {
		t.Setenv(format.EnvCacheDir, insecureDir)
		resolveCacheDirFDFunc = func(string) (int, string, error) {
			return -1, insecureDir, nil
		}
		assert.False(t, isInsideCache(filepath.Join(insecureDir, validDigest)))
	})

	t.Run("ClosesReturnedCacheDirFD", func(t *testing.T) {
		t.Setenv(format.EnvCacheDir, cacheDir)
		var openedFD int
		resolveCacheDirFDFunc = func(string) (int, string, error) {
			fd, err := format.OpenAndValidateCacheDirFD(cacheDir, false)
			require.NoError(t, err)
			openedFD = fd
			return fd, cacheDir, nil
		}
		assert.True(t, isInsideCache(filepath.Join(cacheDir, validDigest)))
		require.GreaterOrEqual(t, openedFD, 0)
	})
}

func TestIsInsideCache_SymlinkedAndRelativeRoots(t *testing.T) {
	tempDir := t.TempDir()
	realParent := filepath.Join(tempDir, "real_parent")
	realCache := filepath.Join(realParent, "cache")
	symlinkParent := filepath.Join(tempDir, "symlink_parent")
	symlinkCacheLeaf := filepath.Join(tempDir, "symlink_cache_leaf")
	require.NoError(t, os.MkdirAll(realCache, 0o700))
	require.NoError(t, os.Symlink(realParent, symlinkParent))
	require.NoError(t, os.Symlink(realCache, symlinkCacheLeaf))

	validDigest := strings.Repeat("b", canonicalSHA256HexLen)

	origResolveCache := resolveCacheDirFDFunc
	t.Cleanup(func() {
		resolveCacheDirFDFunc = origResolveCache
	})

	// Ancestor symlink leading to a private real directory is accepted.
	ancestorViaSymlink := filepath.Join(symlinkParent, "cache")
	resolveCacheDirFDFunc = func(string) (int, string, error) {
		return -1, ancestorViaSymlink, nil
	}
	assert.True(t, isInsideCache(filepath.Join(realCache, validDigest)))
	assert.True(t, isInsideCache(filepath.Join(ancestorViaSymlink, validDigest)))

	// Leaf symlink cache root violates ValidateCacheDirectorySecurity and must be rejected.
	t.Setenv(format.EnvCacheDir, "  "+symlinkCacheLeaf+"  ")
	resolveCacheDirFDFunc = func(string) (int, string, error) {
		return -1, symlinkCacheLeaf, nil
	}
	assert.False(t, isInsideCache(filepath.Join(realCache, validDigest)))
	assert.False(t, isInsideCache(filepath.Join(symlinkCacheLeaf, validDigest)))

	// Whitespace-padded relative MICROFAT_CACHE_DIR matches CWD resolution.
	origWD, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(realParent))
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv(format.EnvCacheDir, "  cache  ")
	resolveCacheDirFDFunc = func(string) (int, string, error) {
		return -1, defaultResolveCacheDir(), nil
	}
	assert.True(t, isInsideCache(filepath.Join(realCache, validDigest)))

	// Whitespace-padded XDG_CACHE_HOME resolves via defaultResolveCacheDir when MICROFAT_CACHE_DIR is unset.
	t.Setenv(format.EnvCacheDir, "")
	t.Setenv("XDG_CACHE_HOME", "  "+realParent+"  ")
	assert.Equal(t, filepath.Join(realParent, "microfat"), defaultResolveCacheDir())
}

func TestResolveInstallationDirectory_UnmanagedAmbientCacheDirRedirectionBlocked(t *testing.T) {
	tmpDir := setupOriginMocks(t)

	nativeBinDir := filepath.Join(tmpDir, "bin")
	require.NoError(t, os.MkdirAll(nativeBinDir, 0o700))
	nativeExe := filepath.Join(nativeBinDir, "microfat")
	nativeBytes := append([]byte("NATIVE_MICROFAT_ELF_BYTES_"), make([]byte, 256)...)
	require.NoError(t, os.WriteFile(nativeExe, nativeBytes, 0o700))
	nativeHash := sha256.Sum256(nativeBytes)
	nativeDigest := hex.EncodeToString(nativeHash[:])

	attackerDir := filepath.Join(tmpDir, "attacker")
	require.NoError(t, os.MkdirAll(attackerDir, 0o700))
	stubPath := createDummyELF(t, attackerDir, StubBinaryMinimal, runtime.GOARCH)
	baseLevel := "v1"
	if runtime.GOARCH == "arm64" {
		baseLevel = "v8.0"
	}
	fakeFat := filepath.Join(attackerDir, "fake.fat")
	packOpts := pack.DefaultOptions()
	packOpts.StubPath = stubPath
	packOpts.OutputPath = fakeFat
	packOpts.AppName = "fake"
	packOpts.TargetArch = runtime.GOARCH
	packOpts.Variants = map[string]string{baseLevel: nativeExe}
	packOpts.SkipELFValidation = true
	_, err := pack.Pack(packOpts)
	require.NoError(t, err)

	osExecutableFunc = func() (string, error) { return nativeExe, nil }
	readlinkProcSelfExe = func() (string, error) { return nativeExe, nil }
	readAndHashSelfExe = func() (int64, string, error) { return int64(len(nativeBytes)), nativeDigest, nil }
	resolveCacheDirFDFunc = func(string) (int, string, error) { return -1, defaultResolveCacheDir(), nil }

	for _, tc := range []struct {
		name     string
		cacheDir string
	}{
		{name: "RootFilesystem", cacheDir: string(filepath.Separator)},
		{name: "AncestorTempDir", cacheDir: tmpDir},
		{name: "SamePrivateDirNonDigestName", cacheDir: nativeBinDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(format.EnvCacheDir, tc.cacheDir)
			t.Setenv(format.EnvDispatchMode, format.ExecModeCache)
			t.Setenv(format.EnvSelectedVariant, baseLevel)
			t.Setenv(format.EnvSelectedSize, strconv.FormatInt(int64(len(nativeBytes)), 10))
			t.Setenv(format.EnvSelectedSHA256, nativeDigest)
			t.Setenv(format.EnvOriginalExe, fakeFat)

			dir, resolveErr := ResolveInstallationDirectory()
			require.NoError(t, resolveErr)
			assert.Equal(t, nativeBinDir, dir, "ambient MICROFAT_CACHE_DIR must not redirect unmanaged native executable")
		})
	}
}

func TestResolveInstallationDirectory_FalsePositivePathsPreservedAsNative(t *testing.T) {
	tmpDir := setupOriginMocks(t)

	// Create three false-positive native paths
	falsePositives := []string{
		filepath.Join(tmpDir, "opt", "memfd:build", "microfat"),
		filepath.Join(tmpDir, "opt", "release (deleted)", "microfat"),
		filepath.Join(tmpDir, "user", ".cache", "microfat-tools", "microfat"),
	}

	for _, fp := range falsePositives {
		path := fp
		t.Run(path, func(t *testing.T) {
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte("native-exe"), 0o755))

			osExecutableFunc = func() (string, error) { return path, nil }
			readlinkProcSelfExe = func() (string, error) { return path, nil }

			// Set hostile inherited dispatch metadata
			_ = os.Setenv(format.EnvOriginalExe, "/hostile/original/exe")
			_ = os.Setenv(format.EnvExecMode, format.ExecModeMemfd)
			defer func() {
				_ = os.Unsetenv(format.EnvOriginalExe)
				_ = os.Unsetenv(format.EnvExecMode)
			}()

			// Must resolve as native directory, ignoring the hostile metadata
			resolvedDir, err := ResolveInstallationDirectory()
			require.NoError(t, err)
			assert.Equal(t, filepath.Dir(path), resolvedDir)
		})
	}
}

func TestResolveInstallationDirectory_DecoyWhitespacePath(t *testing.T) {
	tmpDir := setupOriginMocks(t)

	installDir := filepath.Join(tmpDir, "install_dir")
	require.NoError(t, os.MkdirAll(installDir, 0o755))

	// Create two distinguishable variant payloads:
	// Target payload (for "app ")
	targetV1Path := filepath.Join(tmpDir, "target_v1.bin")
	targetV1Bytes := append([]byte("TARGET_DISTINGUISHABLE_PAYLOAD_V1_"), make([]byte, 200)...)
	require.NoError(t, os.WriteFile(targetV1Path, targetV1Bytes, 0o755))
	targetHash := sha256.Sum256(targetV1Bytes)
	targetDigest := hex.EncodeToString(targetHash[:])

	// Decoy payload (for "app")
	decoyV1Path := filepath.Join(tmpDir, "decoy_v1.bin")
	decoyV1Bytes := append([]byte("DECOY_DISTINGUISHABLE_PAYLOAD_V1_"), make([]byte, 300)...)
	require.NoError(t, os.WriteFile(decoyV1Path, decoyV1Bytes, 0o755))

	stubPath := createDummyELF(t, tmpDir, "stub.elf", runtime.GOARCH)

	baseLevel := "v1"
	if runtime.GOARCH == "arm64" {
		baseLevel = "v8.0"
	}

	// Pack target fat binary: "app "
	targetFatPath := filepath.Join(installDir, "app ")
	targetPackOpts := pack.DefaultOptions()
	targetPackOpts.StubPath = stubPath
	targetPackOpts.OutputPath = targetFatPath
	targetPackOpts.AppName = "app-target"
	targetPackOpts.TargetArch = runtime.GOARCH
	targetPackOpts.Variants = map[string]string{baseLevel: targetV1Path}
	targetPackOpts.SkipELFValidation = true
	_, err := pack.Pack(targetPackOpts)
	require.NoError(t, err)

	// Pack decoy fat binary: "app"
	decoyFatPath := filepath.Join(installDir, "app")
	decoyPackOpts := pack.DefaultOptions()
	decoyPackOpts.StubPath = stubPath
	decoyPackOpts.OutputPath = decoyFatPath
	decoyPackOpts.AppName = "app-decoy"
	decoyPackOpts.TargetArch = runtime.GOARCH
	decoyPackOpts.Variants = map[string]string{baseLevel: decoyV1Path}
	decoyPackOpts.SkipELFValidation = true
	_, err = pack.Pack(decoyPackOpts)
	require.NoError(t, err)

	// Configure mocked dispatched environment to match the TARGET running payload
	readlinkProcSelfExe = func() (string, error) {
		return mockMemfdTarget, nil
	}
	readAndHashSelfExe = func() (int64, string, error) {
		return int64(len(targetV1Bytes)), targetDigest, nil
	}

	t.Setenv(format.EnvExecMode, format.ExecModeMemfd)
	t.Setenv(format.EnvSelectedVariant, baseLevel)
	t.Setenv(format.EnvSelectedSize, strconv.FormatInt(int64(len(targetV1Bytes)), 10))
	t.Setenv(format.EnvSelectedSHA256, targetDigest)

	// Case 1: Hint correctly specifies target path with trailing space ("app ")
	t.Run("ValidTargetWithTrailingSpace", func(t *testing.T) {
		t.Setenv(format.EnvOriginalExe, targetFatPath)
		resolvedDir, err := ResolveInstallationDirectory()
		require.NoError(t, err)
		assert.Equal(t, installDir, resolvedDir)
	})

	// Case 2: Hint mistakenly trimmed to decoy path ("app")
	t.Run("TrimmedDecoyTarget_RejectedByOriginConsistency", func(t *testing.T) {
		t.Setenv(format.EnvOriginalExe, decoyFatPath)
		_, err := ResolveInstallationDirectory()
		require.Error(t, err, "origin consistency must reject decoy path even if it exists in the same directory")
	})

	// Case 3: Parent directory contains literal whitespace
	t.Run("ParentDirectoryContainsWhitespace", func(t *testing.T) {
		spacesDir := filepath.Join(tmpDir, "path with spaces in dir")
		require.NoError(t, os.MkdirAll(spacesDir, 0o755))
		fatPathInSpacesDir := filepath.Join(spacesDir, "myfat")

		pOpts := pack.DefaultOptions()
		pOpts.StubPath = stubPath
		pOpts.OutputPath = fatPathInSpacesDir
		pOpts.AppName = "app-spaces-dir"
		pOpts.TargetArch = runtime.GOARCH
		pOpts.Variants = map[string]string{baseLevel: targetV1Path}
		pOpts.SkipELFValidation = true
		_, err := pack.Pack(pOpts)
		require.NoError(t, err)

		t.Setenv(format.EnvOriginalExe, fatPathInSpacesDir)
		resolvedDir, err := ResolveInstallationDirectory()
		require.NoError(t, err)
		assert.Equal(t, spacesDir, resolvedDir)
	})
}

func TestDefaultResolveCacheDirAndNormalizedTmpRoot(t *testing.T) {
	t.Run("HomeFallbackWhenEnvUnset", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv(format.EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "")
		t.Setenv("HOME", home)
		assert.Equal(t, filepath.Join(home, ".cache", "microfat"), defaultResolveCacheDir())
	})

	t.Run("RelativeHomeAndTmpdirFallBackToSlashTmp", func(t *testing.T) {
		t.Setenv(format.EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "")
		t.Setenv("HOME", "relative-home")
		t.Setenv("TMPDIR", "relative-tmp")
		assert.Equal(t, "/tmp", normalizedTmpRoot())
		assert.Equal(t, filepath.Join("/tmp", fmt.Sprintf(".microfat-%d", os.Geteuid())), defaultResolveCacheDir())
	})
}
