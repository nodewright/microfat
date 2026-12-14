package testutil

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTinyGoBinaryBytesAndWrite(t *testing.T) {
	t.Parallel()

	first := TinyGoBinaryBytes(t)
	require.NotEmpty(t, first)

	ef, err := elf.NewFile(bytes.NewReader(first))
	require.NoError(t, err)
	require.NoError(t, ef.Close())

	bi, err := buildinfo.Read(bytes.NewReader(first))
	require.NoError(t, err)
	assert.Equal(t, "github.com/nodewright/microfat", bi.Main.Path)
	assert.NotEmpty(t, bi.Deps)

	// Mutating returned slice must not poison subsequent cached reads.
	savedByte := first[0]
	first[0] ^= 0xff
	second := TinyGoBinaryBytes(t)
	require.Equal(t, savedByte, second[0])

	dir := t.TempDir()
	writtenPath, writtenBytes := WriteTinyGoBinary(t, dir, "tiny-app")
	assert.Equal(t, filepath.Join(dir, "tiny-app"), writtenPath)
	assert.Equal(t, second, writtenBytes)

	stat, err := os.Stat(writtenPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(execMode), stat.Mode().Perm())

	onDisk, err := os.ReadFile(writtenPath)
	require.NoError(t, err)
	assert.Equal(t, second, onDisk)
}

func TestBuildTinyGoBinaryErrorsAndEnvSanitization(t *testing.T) {
	t.Setenv("GOFLAGS", "-mod=readonly")
	t.Setenv("GOOS", "darwin")
	env := sanitizedGoBuildEnv()
	assert.Contains(t, env, "GOOS=linux")
	assert.Contains(t, env, "CGO_ENABLED=0")
	assert.Contains(t, env, "GOWORK=off")
	assert.NotContains(t, env, "GOFLAGS=-mod=readonly")

	_, err := buildTinyGoBinary(RepoRoot(t), "./internal/testutil/testdata/does-not-exist")
	require.ErrorContains(t, err, "building tinyelf fixture")

	// A zero-exit go toolchain that writes no output binary triggers os.ReadFile error handling.
	fakeGoDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(fakeGoDir, "go"), []byte("#!/bin/sh\nexit 0\n"), execMode))
	t.Run("missing output binary", func(t *testing.T) {
		t.Setenv("PATH", fakeGoDir)
		_, err = buildTinyGoBinary(RepoRoot(t), tinyELFPackagePath)
		require.ErrorContains(t, err, "reading tinyelf fixture")
	})

	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing-tmp"))
	_, err = buildTinyGoBinary(RepoRoot(t), tinyELFPackagePath)
	require.ErrorContains(t, err, "creating tinyelf temp dir")
}
