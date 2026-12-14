package testutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

const tinyELFPackagePath = "./internal/testutil/testdata/tinyelf"

var (
	tinyELFOnce  sync.Once
	tinyELFBytes []byte
	tinyELFErr   error
)

// TinyGoBinaryBytes compiles once per process a small static Linux Go ELF
// with valid debug/buildinfo and returns a copy of its bytes.
func TinyGoBinaryBytes(t testing.TB) []byte {
	t.Helper()
	repoRoot := RepoRoot(t)
	tinyELFOnce.Do(func() {
		tinyELFBytes, tinyELFErr = buildTinyGoBinary(repoRoot, tinyELFPackagePath)
	})
	require.NoError(t, tinyELFErr)
	return append([]byte(nil), tinyELFBytes...)
}

// WriteTinyGoBinary writes the cached tiny Go ELF fixture to filepath.Join(dir, name)
// with executable permissions and returns the written path and binary bytes.
func WriteTinyGoBinary(t testing.TB, dir, name string) (string, []byte) {
	t.Helper()
	data := TinyGoBinaryBytes(t)
	outPath := filepath.Join(dir, name)
	// #nosec G306 -- outPath is an executable Go ELF test fixture.
	require.NoError(t, os.WriteFile(outPath, data, execMode))
	return outPath, data
}

func sanitizedGoBuildEnv() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOTOOLCHAIN", "GOWORK":
			continue
		}
		env = append(env, entry)
	}
	return append(env,
		"GOOS=linux",
		"GOARCH="+runtime.GOARCH,
		"CGO_ENABLED=0",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
	)
}

func buildTinyGoBinary(repoRoot, pkgPath string) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "microfat-tinyelf-*")
	if err != nil {
		return nil, fmt.Errorf("creating tinyelf temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	binPath := filepath.Join(tmpDir, "tinyelf")
	// #nosec G204 -- pinned local go build of static repository test fixture.
	cmd := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", binPath, pkgPath)
	cmd.Dir = repoRoot
	cmd.Env = sanitizedGoBuildEnv()
	if out, buildErr := cmd.CombinedOutput(); buildErr != nil {
		return nil, fmt.Errorf("building tinyelf fixture %s: %w\noutput: %s", pkgPath, buildErr, string(out))
	}

	// #nosec G304 -- binPath was just produced by go build inside tmpDir.
	data, err := os.ReadFile(binPath)
	if err != nil {
		return nil, fmt.Errorf("reading tinyelf fixture: %w", err)
	}
	return data, nil
}
