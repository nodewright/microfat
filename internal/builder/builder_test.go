package builder_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/builder"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testOSLinux        = "linux"
	testArchAMD64      = "amd64"
	testArchARM64      = "arm64"
	dummyELFExtraBytes = 100
	pgoOff             = "off"
	testLevelV8_0      = "v8.0"
	testLevelV8_1      = "v8.1"
	testLevelV8_2      = "v8.2"
	keyGOOS            = "GOOS"
	keyGOARCH          = "GOARCH"
	keyGOAMD64         = "GOAMD64"
	keyGOARM64         = "GOARM64"
	testCodecLZ4       = codec.AlgorithmLZ4
	testLevelFastest   = "fastest"
	testLevelBest      = "best"
)

func createDummyELF(t *testing.T, dir, name string, arch string) string {
	t.Helper()
	p := filepath.Join(dir, name)

	var elfHeader []byte
	switch arch {
	case testArchARM64:
		elfHeader = []byte{
			0x7f, 'E', 'L', 'F', 2, 1, 1, 0,
			0, 0, 0, 0, 0, 0, 0, 0,
			2, 0, 0xb7, 0x00, 1, 0, 0, 0,
		}
	default: // amd64
		elfHeader = []byte{
			0x7f, 'E', 'L', 'F', 2, 1, 1, 0,
			0, 0, 0, 0, 0, 0, 0, 0,
			2, 0, 0x3e, 0x00, 1, 0, 0, 0,
		}
	}

	payload := make([]byte, 0, len(elfHeader)+dummyELFExtraBytes)
	payload = append(payload, elfHeader...)
	payload = append(payload, make([]byte, dummyELFExtraBytes)...)
	const baseAddress = 0x400000
	const entryAddress = baseAddress + 120
	binary.LittleEndian.PutUint64(payload[24:32], entryAddress)
	binary.LittleEndian.PutUint64(payload[32:40], 64)
	binary.LittleEndian.PutUint16(payload[52:54], 64)
	binary.LittleEndian.PutUint16(payload[54:56], 56)
	binary.LittleEndian.PutUint16(payload[56:58], 1)
	binary.LittleEndian.PutUint32(payload[64:68], 1)
	binary.LittleEndian.PutUint32(payload[68:72], 5)
	binary.LittleEndian.PutUint64(payload[80:88], baseAddress)
	binary.LittleEndian.PutUint64(payload[96:104], uint64(len(payload)))
	binary.LittleEndian.PutUint64(payload[104:112], uint64(len(payload)))
	binary.LittleEndian.PutUint64(payload[112:120], 1)

	if err := os.WriteFile(p, payload, 0o755); err != nil {
		t.Fatalf("failed to write dummy ELF %s: %v", p, err)
	}
	return p
}

func TestLoadManifest_YAML(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	manifestFile := filepath.Join(tmpDir, "pgo.yaml")

	content := `
name: testapp
package: ./cmd/testapp
output: bin/testapp
stub: bin/stub
target_os: linux
target_arch: amd64
default_pgo: profiles/default.pgo
build_flags:
  - "-trimpath"
tags:
  - "prod"
env:
  CGO_ENABLED: "0"
variants:
  - level: v1
    pgo: "off"
  - level: v3
    pgo: profiles/v3.pgo
    flags: ["-v"]
`
	require.NoError(t, os.WriteFile(manifestFile, []byte(content), 0o644), "failed to write manifest")

	m, err := builder.LoadManifest(manifestFile)
	require.NoError(t, err, "LoadManifest failed")
	if m.AppName != "testapp" {
		t.Errorf("expected AppName testapp, got %s", m.AppName)
	}
	if m.Package != "./cmd/testapp" {
		t.Errorf("expected Package ./cmd/testapp, got %s", m.Package)
	}
	if m.Output != "bin/testapp" {
		t.Errorf("expected Output bin/testapp, got %s", m.Output)
	}
	if m.TargetOS != testOSLinux {
		t.Errorf("expected TargetOS linux, got %s", m.TargetOS)
	}
	if m.TargetArch != testArchAMD64 {
		t.Errorf("expected TargetArch amd64, got %s", m.TargetArch)
	}
	if m.DefaultPGO != "profiles/default.pgo" {
		t.Errorf("expected DefaultPGO profiles/default.pgo, got %s", m.DefaultPGO)
	}
	if len(m.BuildFlags) != 1 || m.BuildFlags[0] != "-trimpath" {
		t.Errorf("unexpected BuildFlags: %v", m.BuildFlags)
	}
	if len(m.Tags) != 1 || m.Tags[0] != "prod" {
		t.Errorf("unexpected Tags: %v", m.Tags)
	}
	if m.Env["CGO_ENABLED"] != "0" {
		t.Errorf("expected CGO_ENABLED=0, got %s", m.Env["CGO_ENABLED"])
	}
	if m.Dir != tmpDir {
		t.Errorf("expected Dir %s, got %s", tmpDir, m.Dir)
	}

	if len(m.Variants) != 2 {
		t.Fatalf("expected 2 variants, got %d", len(m.Variants))
	}
	if m.Variants[0].Level != "v1" || m.Variants[0].PGO != pgoOff {
		t.Errorf("unexpected variant 0: %+v", m.Variants[0])
	}
	if m.Variants[1].Level != "v3" || m.Variants[1].PGO != "profiles/v3.pgo" || len(m.Variants[1].Flags) != 1 {
		t.Errorf("unexpected variant 1: %+v", m.Variants[1])
	}
}

func TestLoadManifest_JSON(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	manifestFile := filepath.Join(tmpDir, "pgo.json")

	mIn := builder.Manifest{
		AppName:    "jsonapp",
		Package:    ".",
		Output:     "bin/jsonapp",
		TargetOS:   testOSLinux,
		TargetArch: testArchARM64,
		Variants: []builder.VariantConfig{
			{Level: testLevelV8_0},
			{Level: "v8.2"},
		},
	}

	data, err := json.Marshal(mIn)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if err := os.WriteFile(manifestFile, data, 0o644); err != nil {
		t.Fatalf("failed to write json manifest: %v", err)
	}

	m, err := builder.LoadManifest(manifestFile)
	if err != nil {
		t.Fatalf("LoadManifest failed: %v", err)
	}
	if m.AppName != "jsonapp" {
		t.Errorf("expected AppName jsonapp, got %s", m.AppName)
	}
	if m.TargetArch != "arm64" {
		t.Errorf("expected TargetArch arm64, got %s", m.TargetArch)
	}
	if len(m.Variants) != 2 {
		t.Fatalf("expected 2 variants, got %d", len(m.Variants))
	}
	if m.Variants[0].Level != "v8.0" || m.Variants[1].Level != "v8.2" {
		t.Errorf("unexpected variants: %+v", m.Variants)
	}
}

func TestLoadManifest_ValidationErrors(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	t.Run("non-existent file", func(t *testing.T) {
		_, err := builder.LoadManifest(filepath.Join(tmpDir, "missing.yaml"))
		if !errors.Is(err, builder.ErrManifestNotFound) {
			t.Errorf("expected ErrManifestNotFound, got %v", err)
		}
	})

	t.Run("invalid YAML syntax", func(t *testing.T) {
		p := filepath.Join(tmpDir, "bad.yaml")
		_ = os.WriteFile(p, []byte("name: [unclosed"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrInvalidManifest) {
			t.Errorf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("invalid JSON syntax", func(t *testing.T) {
		p := filepath.Join(tmpDir, "bad.json")
		_ = os.WriteFile(p, []byte("{invalid json"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrInvalidManifest) {
			t.Errorf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("unsupported architecture", func(t *testing.T) {
		p := filepath.Join(tmpDir, "unsupported_arch.yaml")
		_ = os.WriteFile(p, []byte("target_arch: mips\nvariants:\n  - level: v1\n"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrUnsupportedArch) {
			t.Errorf("expected ErrUnsupportedArch, got %v", err)
		}
	})

	t.Run("empty variants", func(t *testing.T) {
		p := filepath.Join(tmpDir, "empty_variants.yaml")
		_ = os.WriteFile(p, []byte("name: test\n"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrEmptyManifest) {
			t.Errorf("expected ErrEmptyManifest, got %v", err)
		}
	})

	t.Run("empty variant level", func(t *testing.T) {
		p := filepath.Join(tmpDir, "empty_level.yaml")
		_ = os.WriteFile(p, []byte("variants:\n  - level: \"\"\n"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrInvalidManifest) {
			t.Errorf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("invalid variant level for arch", func(t *testing.T) {
		p := filepath.Join(tmpDir, "invalid_level.yaml")
		_ = os.WriteFile(p, []byte("target_arch: amd64\nvariants:\n  - level: v8.2\n"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrInvalidVariantLevel) {
			t.Errorf("expected ErrInvalidVariantLevel, got %v", err)
		}
	})

	t.Run("duplicate variant level", func(t *testing.T) {
		p := filepath.Join(tmpDir, "dup_level.yaml")
		_ = os.WriteFile(p, []byte("variants:\n  - level: v1\n  - level: amd64_v1\n"), 0o644)
		_, err := builder.LoadManifest(p)
		if !errors.Is(err, builder.ErrDuplicateVariant) {
			t.Errorf("expected ErrDuplicateVariant, got %v", err)
		}
	})
}

func TestResolveStubPath(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "stub.elf", testArchAMD64)

	t.Run("cli stub provided and exists", func(t *testing.T) {
		p, err := builder.ResolveStubPath(stubFile, "", "")
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if p != stubFile {
			t.Errorf("expected %s, got %s", stubFile, p)
		}
	})

	t.Run("cli stub provided but missing", func(t *testing.T) {
		_, err := builder.ResolveStubPath(filepath.Join(tmpDir, "missing-stub"), "", "")
		if !errors.Is(err, builder.ErrStubNotFound) {
			t.Errorf("expected ErrStubNotFound, got %v", err)
		}
	})

	t.Run("manifest stub relative path exists", func(t *testing.T) {
		p, err := builder.ResolveStubPath("", "stub.elf", tmpDir)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if p != stubFile {
			t.Errorf("expected %s, got %s", stubFile, p)
		}
	})

	t.Run("manifest stub missing", func(t *testing.T) {
		_, err := builder.ResolveStubPath("", "nonexistent-stub", tmpDir)
		if !errors.Is(err, builder.ErrStubNotFound) {
			t.Errorf("expected ErrStubNotFound, got %v", err)
		}
	})

	t.Run("not found anywhere", func(t *testing.T) {
		_, err := builder.ResolveStubPath("", "", "")
		if err != nil && !errors.Is(err, builder.ErrStubNotFound) {
			t.Errorf("expected nil or ErrStubNotFound, got %v", err)
		}
	})
}

func TestBuildAndPack_PGOFallbacksAndErrors(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	t.Run("nil manifest", func(t *testing.T) {
		_, err := builder.BuildAndPack(context.Background(), nil, builder.BuildOptions{})
		if !errors.Is(err, builder.ErrInvalidManifest) {
			t.Errorf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("missing output path", func(t *testing.T) {
		m := &builder.Manifest{
			TargetArch: testArchAMD64,
			Variants:   []builder.VariantConfig{{Level: "v1"}},
		}
		_, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{StubPath: stubFile})
		if err == nil || !strings.Contains(err.Error(), "output destination path must be specified") {
			t.Errorf("expected output error, got: %v", err)
		}
	})

	t.Run("missing stub", func(t *testing.T) {
		m := &builder.Manifest{
			Output:     filepath.Join(tmpDir, "app"),
			TargetArch: testArchAMD64,
			Stub:       filepath.Join(tmpDir, "missing-stub"),
			Variants:   []builder.VariantConfig{{Level: "v1"}},
		}
		_, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{})
		if !errors.Is(err, builder.ErrStubNotFound) {
			t.Errorf("expected ErrStubNotFound, got %v", err)
		}
	})

	t.Run("missing explicit variant pgo profile", func(t *testing.T) {
		m := &builder.Manifest{
			Output:     filepath.Join(tmpDir, "app"),
			TargetArch: testArchAMD64,
			Stub:       stubFile,
			Variants: []builder.VariantConfig{
				{Level: "v1", PGO: "nonexistent.pgo"},
			},
			Dir: tmpDir,
		}
		_, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{})
		if !errors.Is(err, builder.ErrProfileNotFound) {
			t.Errorf("expected ErrProfileNotFound, got %v", err)
		}
	})

	t.Run("missing default_pgo profile", func(t *testing.T) {
		m := &builder.Manifest{
			Output:     filepath.Join(tmpDir, "app"),
			TargetArch: testArchAMD64,
			Stub:       stubFile,
			DefaultPGO: "missing_default.pgo",
			Variants: []builder.VariantConfig{
				{Level: "v1"},
			},
			Dir: tmpDir,
		}
		_, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{})
		if !errors.Is(err, builder.ErrProfileNotFound) {
			t.Errorf("expected ErrProfileNotFound, got %v", err)
		}
	})
}

func TestBuildAndPack_RealCompilation(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	// Create a minimal compilable Go package
	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755), "failed to create pkg dir")

	goSource := `package main

import "fmt"

func main() {
	fmt.Println("PGO compiled")
}
`
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(goSource), 0o644), "failed to write main.go")
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module testpkg\ngo "+microfat.GoVersion()+"\n"), 0o644), "failed to write go.mod")

	// Create a dummy pgo file
	profilesDir := filepath.Join(tmpDir, "profiles")
	require.NoError(t, os.MkdirAll(profilesDir, 0o755), "failed to create profiles dir")
	dummyPGO := filepath.Join(profilesDir, "v3.pgo")
	require.NoError(t, os.WriteFile(dummyPGO, []byte(""), 0o644), "failed to write dummy pgo")

	outFile := filepath.Join(tmpDir, "bin", "myfatbin")

	m := &builder.Manifest{
		AppName:    "pgo-demo",
		Package:    pkgDir,
		Output:     outFile,
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []builder.VariantConfig{
			{Level: "v1", PGO: pgoOff},
			{Level: "v3", PGO: dummyPGO},
		},
		Dir: tmpDir,
	}

	var stdoutBuf bytes.Buffer
	var receivedReport *pack.ArtifactABIReport
	var receivedVerifyReport *pack.PostPackVerifyReport
	res, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{
		Concurrency:       2,
		KeepIntermediates: true,
		SkipELFValidation: false,
		VerifyOutput:      true,
		Stdout:            &stdoutBuf,
		ABIReportCallback: func(report *pack.ArtifactABIReport) {
			receivedReport = report
		},
		VerifyReportCallback: func(report *pack.PostPackVerifyReport) {
			receivedVerifyReport = report
		},
	})
	require.NoError(t, err, "BuildAndPack failed")
	if res == nil {
		t.Fatalf("expected non-nil BuildResult")
	}
	require.NotNil(t, receivedReport, "expected ABIReportCallback to be invoked")
	require.Equal(t, res.ABIReport, receivedReport)
	require.NotNil(t, receivedVerifyReport, "expected VerifyReportCallback to be invoked")
	require.Equal(t, res.VerifyReport, receivedVerifyReport)
	if res.OutputPath != outFile {
		t.Errorf("expected OutputPath %s, got %s", outFile, res.OutputPath)
	}
	if len(res.Index.Variants) != 2 {
		t.Fatalf("expected 2 variants in index, got %d", len(res.Index.Variants))
	}

	// Verify the produced fat binary
	f, err := os.Open(outFile)
	require.NoError(t, err, "failed to open output binary")
	defer f.Close()

	stat, err := f.Stat()
	require.NoError(t, err, "stat failed")
	if !format.IsFatBinary(f, stat.Size()) {
		t.Errorf("expected valid fat binary magic trailer")
	}

	idx, results, err := pack.VerifyBinary(f, stat.Size())
	require.NoError(t, err, "VerifyBinary failed")
	if idx.AppName != "pgo-demo" {
		t.Errorf("expected AppName pgo-demo, got %s", idx.AppName)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for _, r := range results {
		if !r.Valid {
			t.Errorf("variant %s failed verification: %v", r.Level, r.Error)
		}
	}

	// Verify intermediates directory exists because KeepIntermediates was true
	if _, err := os.Stat(res.IntermediatesDir); err != nil {
		t.Errorf("expected intermediates dir to exist: %v", err)
	}
}

func TestBuildAndPack_PackageDefaultPGO(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg2")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("failed to create pkg dir: %v", err)
	}

	goSource := `package main
func main() {}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(goSource), 0o644); err != nil {
		t.Fatalf("failed to write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module testpkg2\ngo "+microfat.GoVersion()+"\n"), 0o644); err != nil {
		t.Fatalf("failed to write go.mod: %v", err)
	}
	// Place default.pgo in the package dir
	if err := os.WriteFile(filepath.Join(pkgDir, "default.pgo"), []byte(""), 0o644); err != nil {
		t.Fatalf("failed to write default.pgo: %v", err)
	}

	outFile := filepath.Join(tmpDir, "bin", "myfatbin2")

	m := &builder.Manifest{
		AppName:    "pkg-default-pgo",
		Package:    pkgDir,
		Output:     outFile,
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []builder.VariantConfig{
			{Level: "v1"}, // Unspecified -> should pick up default.pgo in pkgDir
		},
		Dir: tmpDir,
	}

	res, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{
		Concurrency:       1,
		KeepIntermediates: false,
	})
	if err != nil {
		t.Fatalf("BuildAndPack failed: %v", err)
	}
	if res == nil {
		t.Fatalf("expected non-nil BuildResult")
	}
	if !strings.Contains(res.VariantPGOApplied["v1"], "default.pgo") {
		t.Errorf("expected default.pgo in applied PGO, got %s", res.VariantPGOApplied["v1"])
	}
}

func TestBuildAndPack_CompilationFailure(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	// Package with syntax error
	pkgDir := filepath.Join(tmpDir, "badpkg")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("failed to create pkg dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc invalid syntax"), 0o644); err != nil {
		t.Fatalf("failed to write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module badpkg\ngo "+microfat.GoVersion()+"\n"), 0o644); err != nil {
		t.Fatalf("failed to write go.mod: %v", err)
	}

	outFile := filepath.Join(tmpDir, "bin", "badbin")

	m := &builder.Manifest{
		AppName:    "badapp",
		Package:    pkgDir,
		Output:     outFile,
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []builder.VariantConfig{
			{Level: "v1"},
		},
		Dir: tmpDir,
	}

	_, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{})
	if err == nil || !strings.Contains(err.Error(), "compiling variant v1") {
		t.Errorf("expected compilation error, got: %v", err)
	}
}

func TestBuildAndPack_RelativePathsAndDistinctDirs(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	// Create package in a relative subdirectory
	pkgDir := filepath.Join(tmpDir, "src", "pkgapp")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("failed to create pkg dir: %v", err)
	}
	mainCode := "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"ok\") }\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(mainCode), 0o644); err != nil {
		t.Fatalf("failed to write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module pkgapp\ngo "+microfat.GoVersion()+"\n"), 0o644); err != nil {
		t.Fatalf("failed to write go.mod: %v", err)
	}

	m := &builder.Manifest{
		AppName:    "relapp",
		Package:    "./src/pkgapp",
		Output:     "dist/bin/relfat",
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []builder.VariantConfig{
			{Level: "v1", PGO: pgoOff},
			{Level: "v3", PGO: pgoOff},
		},
		Dir: tmpDir,
	}

	res, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{
		Concurrency:       2,
		KeepIntermediates: false,
	})
	if err != nil {
		t.Fatalf("BuildAndPack with relative paths failed: %v", err)
	}
	if res == nil || res.Index == nil {
		t.Fatalf("expected valid BuildResult and Index")
	}
	if len(res.Index.Variants) != 2 {
		t.Errorf("expected 2 variants, got %d", len(res.Index.Variants))
	}
}

func TestLoadManifest_CompressionValidation(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	validContent := `
name: compapp
package: .
output: bin/compapp
stub: bin/stub
target_os: linux
target_arch: amd64
compression:
  profile: latency
  algorithm: lz4
  level: fastest
variants:
  - level: v1
    compression:
      algorithm: none
  - level: v3
    compression:
      algorithm: zstd
      level: best
`
	validFile := filepath.Join(tmpDir, "valid.yaml")
	_ = os.WriteFile(validFile, []byte(validContent), 0o644)

	m, err := builder.LoadManifest(validFile)
	if err != nil {
		t.Fatalf("LoadManifest valid compression failed: %v", err)
	}
	if m.Compression == nil || m.Compression.Profile != "latency" || m.Compression.Algorithm != testCodecLZ4 {
		t.Fatalf("unexpected root compression: %+v", m.Compression)
	}
	if len(m.Variants) != 2 || m.Variants[0].Compression.Algorithm != "none" || m.Variants[1].Compression.Algorithm != "zstd" {
		t.Fatalf("unexpected variant compression: %+v", m.Variants)
	}

	// Invalid root profile
	badProfileContent := `
package: .
variants: [{level: v1}]
compression:
  profile: invalid_profile
`
	badProfileFile := filepath.Join(tmpDir, "bad_prof.yaml")
	_ = os.WriteFile(badProfileFile, []byte(badProfileContent), 0o644)
	if _, err := builder.LoadManifest(badProfileFile); err == nil {
		t.Errorf("expected error on invalid compression profile")
	}

	// Invalid variant algorithm
	badAlgoContent := `
package: .
variants:
  - level: v1
    compression:
      algorithm: invalid_algo
`
	badAlgoFile := filepath.Join(tmpDir, "bad_algo.yaml")
	_ = os.WriteFile(badAlgoFile, []byte(badAlgoContent), 0o644)
	if _, err := builder.LoadManifest(badAlgoFile); err == nil {
		t.Errorf("expected error on invalid variant compression algorithm")
	}
}

func TestLoadManifest_CompressionDocumentedExamples(t *testing.T) {
	t.Parallel()

	// 1. Flow mapping format as documented in docs/cli-reference.md:
	// compression: {algorithm: lz4} and compression: {algorithm: zstd, level: best}
	flowYaml := `
name: doc-flow-mappings
package: .
target_os: linux
target_arch: amd64
variants:
  - level: v1
    compression: {algorithm: lz4}
  - level: v3
    compression: {algorithm: zstd, level: best}
`
	mFlow, err := builder.ParseManifest([]byte(flowYaml), ".yaml")
	require.NoError(t, err)
	require.NoError(t, builder.ValidateManifest(mFlow))
	require.Equal(t, "lz4", mFlow.Variants[0].Compression.Algorithm)
	require.Empty(t, mFlow.Variants[0].Compression.Level)
	require.Equal(t, "zstd", mFlow.Variants[1].Compression.Algorithm)
	require.Equal(t, "best", mFlow.Variants[1].Compression.Level)

	// 2. Profile-only fragment (omitted algorithms at root and variant scopes)
	profileOnlyYaml := `
name: doc-profile-only
package: .
target_os: linux
target_arch: amd64
compression:
  profile: balanced
variants:
  - level: v1
    compression:
      profile: latency
`
	mProfile, err := builder.ParseManifest([]byte(profileOnlyYaml), ".yaml")
	require.NoError(t, err)
	require.NoError(t, builder.ValidateManifest(mProfile))
	require.Equal(t, "balanced", mProfile.Compression.Profile)
	require.Empty(t, mProfile.Compression.Algorithm)
	require.Equal(t, "latency", mProfile.Variants[0].Compression.Profile)
	require.Empty(t, mProfile.Variants[0].Compression.Algorithm)
}

func TestBuildAndPack_CompressionProfiles(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "src", "compapp")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("failed to create pkg dir: %v", err)
	}
	mainCode := "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"comp test\") }\n"
	_ = os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(mainCode), 0o644)
	_ = os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module compapp\ngo "+microfat.GoVersion()+"\n"), 0o644)

	m := &builder.Manifest{
		AppName:    "compfat",
		Package:    "./src/compapp",
		Output:     "dist/bin/compfat",
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Compression: &builder.CompressionConfig{
			Profile:   "latency",
			Algorithm: testCodecLZ4,
		},
		Variants: []builder.VariantConfig{
			{
				Level: "v1",
				PGO:   pgoOff,
				Compression: &builder.CompressionConfig{
					Algorithm: "none",
				},
			},
			{
				Level: "v3",
				PGO:   pgoOff,
			},
		},
		Dir: tmpDir,
	}

	res, err := builder.BuildAndPack(context.Background(), m, builder.BuildOptions{
		Concurrency: 2,
	})
	if err != nil {
		t.Fatalf("BuildAndPack with compression failed: %v", err)
	}

	v1, _ := res.Index.FindVariant("v1")
	if v1.Compression != "none" {
		t.Errorf("expected v1 to be 'none', got %q", v1.Compression)
	}
	v3, _ := res.Index.FindVariant("v3")
	if v3.Compression != testCodecLZ4 {
		t.Errorf("expected v3 to inherit %q, got %q", testCodecLZ4, v3.Compression)
	}
}

func TestAssemblePackOptions_WarnFuncAndStderr(t *testing.T) {
	t.Parallel()

	m := &builder.Manifest{
		AppName:    "warnapp",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
	}

	t.Run("wires custom WarnFunc when provided", func(t *testing.T) {
		t.Parallel()

		var invoked bool
		customWarn := func(format string, args ...any) {
			invoked = true
		}

		packOpts := builder.AssemblePackOptionsForTest(
			m, "stub", "out", "warnapp", nil,
			builder.BuildOptions{WarnFunc: customWarn},
		)

		if packOpts.WarnFunc == nil {
			t.Fatalf("expected WarnFunc to be set on packOpts")
		}
		packOpts.WarnFunc("test message %s", "arg")
		if !invoked {
			t.Errorf("expected custom WarnFunc to be invoked")
		}
	})

	t.Run("falls back to Stderr with [microfat:warn] prefix", func(t *testing.T) {
		t.Parallel()

		var stderrBuf bytes.Buffer
		packOpts := builder.AssemblePackOptionsForTest(
			m, "stub", "out", "warnapp", nil,
			builder.BuildOptions{Stderr: &stderrBuf},
		)

		if packOpts.WarnFunc == nil {
			t.Fatalf("expected WarnFunc to be populated from Stderr fallback")
		}
		packOpts.WarnFunc("dictionary training skipped: %s", "reason")

		expected := "[microfat:warn] dictionary training skipped: reason\n"
		if stderrBuf.String() != expected {
			t.Errorf("expected %q, got %q", expected, stderrBuf.String())
		}

		stderrBuf.Reset()
		packOpts.WarnFunc("dictionary training skipped (reduction 0%): no savings")
		expectedPercent := "[microfat:warn] dictionary training skipped (reduction 0%): no savings\n"
		if stderrBuf.String() != expectedPercent {
			t.Errorf("expected %q, got %q", expectedPercent, stderrBuf.String())
		}
	})

	t.Run("WarnFunc remains nil when neither WarnFunc nor Stderr is set", func(t *testing.T) {
		t.Parallel()

		packOpts := builder.AssemblePackOptionsForTest(
			m, "stub", "out", "warnapp", nil,
			builder.BuildOptions{},
		)

		if packOpts.WarnFunc != nil {
			t.Errorf("expected nil WarnFunc when neither WarnFunc nor Stderr is provided")
		}
	})

	t.Run("Profile size on small variants emits warning to Stderr via pack.Pack", func(t *testing.T) {
		t.Parallel()

		tempDir := t.TempDir()
		stubPath := filepath.Join(tempDir, "stub")
		if err := os.WriteFile(stubPath, []byte("stub_bytes"), 0o755); err != nil {
			t.Fatalf("write stub: %v", err)
		}
		v1Path := filepath.Join(tempDir, "v1")
		v3Path := filepath.Join(tempDir, "v3")
		if err := os.WriteFile(v1Path, []byte("123"), 0o755); err != nil {
			t.Fatalf("write v1: %v", err)
		}
		if err := os.WriteFile(v3Path, []byte("456"), 0o755); err != nil {
			t.Fatalf("write v3: %v", err)
		}

		var stderrBuf bytes.Buffer
		outPath := filepath.Join(tempDir, "fat.bin")

		packOpts := builder.AssemblePackOptionsForTest(
			m, stubPath, outPath, "warnapp",
			map[string]string{"v1": v1Path, "v3": v3Path},
			builder.BuildOptions{
				Profile:           "size",
				Stderr:            &stderrBuf,
				SkipELFValidation: true,
			},
		)
		packOpts.VariantValidator = nil // bypass buildinfo check on synthetic 3-byte test payload

		idx, err := pack.Pack(packOpts)
		if err != nil {
			t.Fatalf("expected pack.Pack to succeed, got %v", err)
		}
		if idx == nil {
			t.Fatalf("expected non-nil index")
		}
		if !strings.Contains(stderrBuf.String(), "[microfat:warn] shared dictionary training failed") {
			t.Errorf("expected [microfat:warn] diagnostic on stderr, got %q", stderrBuf.String())
		}
	})
}

func TestManifestCompressionPrecedenceArtifacts(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	stubFile := createDummyELF(t, tempDir, "microfat-stub", testArchAMD64)

	const (
		subThresholdSize   = 100 * 1024
		superThresholdSize = 600 * 1024
	)

	// Create real binary files to use in packaging tests
	v1Path := filepath.Join(tempDir, "bin-v1")
	v1Bytes := make([]byte, subThresholdSize)
	for i := range v1Bytes {
		v1Bytes[i] = byte(i % 256)
	}
	if err := os.WriteFile(v1Path, v1Bytes, 0o755); err != nil {
		t.Fatalf("failed to write v1 binary: %v", err)
	}

	v3Path := filepath.Join(tempDir, "bin-v3")
	v3Bytes := make([]byte, superThresholdSize)
	for i := range v3Bytes {
		v3Bytes[i] = byte((i % 256) ^ (i / 1024))
	}
	if err := os.WriteFile(v3Path, v3Bytes, 0o755); err != nil {
		t.Fatalf("failed to write v3 binary: %v", err)
	}

	compiledMap := map[string]string{
		"v1": v1Path,
		"v3": v3Path,
	}

	t.Run("YAML_RootBalancedImplicit_ChildLatency", func(t *testing.T) {
		t.Parallel()
		yamlContent := `app_name: yaml-latency-app
target_os: linux
target_arch: amd64
variants:
  - level: v1
    compression:
      profile: latency
  - level: v3
    compression:
      profile: latency
`
		manifestPath := filepath.Join(t.TempDir(), "microfat.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte(yamlContent), 0o644))

		m, err := builder.LoadManifest(manifestPath)
		require.NoError(t, err)

		outFat := filepath.Join(t.TempDir(), "out-yaml-latency.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{SkipELFValidation: true},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmNone, v1Entry.Compression)
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, testCodecLZ4, v3Entry.Compression)

		f, err := os.Open(outFat)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		stat, err := f.Stat()
		require.NoError(t, err)

		storedIdx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)
		diskV1, _ := storedIdx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmNone, diskV1.Compression)
		diskV3, _ := storedIdx.FindVariant("v3")
		require.Equal(t, testCodecLZ4, diskV3.Compression)

		_, results, err := pack.VerifyBinary(f, stat.Size())
		require.NoError(t, err)
		for _, r := range results {
			require.True(t, r.Valid)
		}
	})

	t.Run("JSON_RootExplicitZstd_ChildLatencyRetainsZstd", func(t *testing.T) {
		t.Parallel()
		jsonContent := `{
  "app_name": "json-zstd-app",
  "target_os": "linux",
  "target_arch": "amd64",
  "compression": {
    "algorithm": "zstd"
  },
  "variants": [
    {
      "level": "v1",
      "compression": {
        "profile": "latency"
      }
    },
    {
      "level": "v3"
    }
  ]
}`
		manifestPath := filepath.Join(t.TempDir(), "microfat.json")
		require.NoError(t, os.WriteFile(manifestPath, []byte(jsonContent), 0o644))

		m, err := builder.LoadManifest(manifestPath)
		require.NoError(t, err)

		outFat := filepath.Join(t.TempDir(), "out-json-zstd.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{SkipELFValidation: true},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmZstd, v1Entry.Compression, "explicit root zstd must be retained despite child latency profile")
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, codec.AlgorithmZstd, v3Entry.Compression)

		f, err := os.Open(outFat)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		stat, err := f.Stat()
		require.NoError(t, err)

		storedIdx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)
		diskV1, _ := storedIdx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmZstd, diskV1.Compression)

		_, results, err := pack.VerifyBinary(f, stat.Size())
		require.NoError(t, err)
		for _, r := range results {
			require.True(t, r.Valid)
		}
	})

	t.Run("JSON_RootExplicitZstd_ChildExplicitLZ4", func(t *testing.T) {
		t.Parallel()
		jsonContent := `{
  "app_name": "json-lz4-app",
  "target_os": "linux",
  "target_arch": "amd64",
  "compression": {
    "algorithm": "zstd"
  },
  "variants": [
    {
      "level": "v1",
      "compression": {
        "algorithm": "lz4"
      }
    },
    {
      "level": "v3"
    }
  ]
}`
		manifestPath := filepath.Join(t.TempDir(), "microfat.json")
		require.NoError(t, os.WriteFile(manifestPath, []byte(jsonContent), 0o644))

		m, err := builder.LoadManifest(manifestPath)
		require.NoError(t, err)

		outFat := filepath.Join(t.TempDir(), "out-child-lz4.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{SkipELFValidation: true},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, testCodecLZ4, v1Entry.Compression, "explicit variant lz4 must override root zstd")
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, codec.AlgorithmZstd, v3Entry.Compression, "v3 inherits root zstd")

		f, err := os.Open(outFat)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		stat, err := f.Stat()
		require.NoError(t, err)

		storedIdx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)
		diskV1, _ := storedIdx.FindVariant("v1")
		require.Equal(t, testCodecLZ4, diskV1.Compression)
		diskV3, _ := storedIdx.FindVariant("v3")
		require.Equal(t, codec.AlgorithmZstd, diskV3.Compression)

		_, results, err := pack.VerifyBinary(f, stat.Size())
		require.NoError(t, err)
		for _, r := range results {
			require.True(t, r.Valid)
		}
	})

	t.Run("CLIOverrideBeatsManifestRoot", func(t *testing.T) {
		t.Parallel()
		m := &builder.Manifest{
			AppName:    "cliapp",
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Compression: &builder.CompressionConfig{
				Algorithm: "zstd",
			},
			Variants: []builder.VariantConfig{
				{Level: "v1"},
				{Level: "v3"},
			},
		}

		outFat := filepath.Join(t.TempDir(), "out-cli-override.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{
				Compression:       testCodecLZ4,
				SkipELFValidation: true,
			},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, testCodecLZ4, v1Entry.Compression)
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, testCodecLZ4, v3Entry.Compression)

		f, err := os.Open(outFat)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		stat, err := f.Stat()
		require.NoError(t, err)

		storedIdx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)
		diskV1, _ := storedIdx.FindVariant("v1")
		require.Equal(t, testCodecLZ4, diskV1.Compression)
	})

	t.Run("VariantAlgorithmBeatsCLIOverride", func(t *testing.T) {
		t.Parallel()
		m := &builder.Manifest{
			AppName:    "varbeatscliapp",
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Variants: []builder.VariantConfig{
				{
					Level: "v1",
					Compression: &builder.CompressionConfig{
						Algorithm: "zstd",
					},
				},
				{Level: "v3"},
			},
		}

		outFat := filepath.Join(t.TempDir(), "out-var-cli.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{
				Compression:       testCodecLZ4,
				SkipELFValidation: true,
			},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmZstd, v1Entry.Compression, "explicit variant zstd must beat CLI lz4 override")
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, testCodecLZ4, v3Entry.Compression, "unspecified variant v3 must follow CLI lz4 override")

		f, err := os.Open(outFat)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		stat, err := f.Stat()
		require.NoError(t, err)

		storedIdx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)
		diskV1, _ := storedIdx.FindVariant("v1")
		require.Equal(t, codec.AlgorithmZstd, diskV1.Compression)
		diskV3, _ := storedIdx.FindVariant("v3")
		require.Equal(t, testCodecLZ4, diskV3.Compression)
	})

	t.Run("RootInlineLevelReplacedByChildAlgorithmSpec", func(t *testing.T) {
		t.Parallel()
		m := &builder.Manifest{
			AppName:    "specapp",
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Compression: &builder.CompressionConfig{
				Algorithm: "zstd:fastest",
			},
			Variants: []builder.VariantConfig{
				{
					Level: "v1",
					Compression: &builder.CompressionConfig{
						Algorithm: "lz4:best",
					},
				},
				{Level: "v3"},
			},
		}

		outFat := filepath.Join(t.TempDir(), "out-spec.fat")
		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, outFat, m.AppName, compiledMap,
			builder.BuildOptions{SkipELFValidation: true},
		)
		packOpts.VariantValidator = nil

		idx, err := pack.Pack(packOpts)
		require.NoError(t, err)

		v1Entry, _ := idx.FindVariant("v1")
		require.Equal(t, testCodecLZ4, v1Entry.Compression)
		v3Entry, _ := idx.FindVariant("v3")
		require.Equal(t, codec.AlgorithmZstd, v3Entry.Compression)
	})

	t.Run("RootCompression_DictionaryAndLevelOptions", func(t *testing.T) {
		t.Parallel()
		const dictSizeVal = 65536
		jsonContent := `{
  "app_name": "dict-options-app",
  "target_os": "linux",
  "target_arch": "amd64",
  "compression": {
    "profile": "size",
    "algorithm": "zstd",
    "level": "5",
    "dict": true,
    "dict_size": 65536
  },
  "variants": [
    {"level": "v1"}
  ]
}`
		manifestPath := filepath.Join(t.TempDir(), "microfat.json")
		require.NoError(t, os.WriteFile(manifestPath, []byte(jsonContent), 0o644))

		m, err := builder.LoadManifest(manifestPath)
		require.NoError(t, err)

		packOpts := builder.AssemblePackOptionsForTest(
			m, stubFile, filepath.Join(t.TempDir(), "out.fat"), m.AppName,
			map[string]string{"v1": v1Path},
			builder.BuildOptions{SkipELFValidation: true},
		)
		require.Equal(t, "size", packOpts.Profile)
		require.Equal(t, "zstd", packOpts.Compression)
		require.Equal(t, "5", packOpts.CompressionLevel)
		require.True(t, packOpts.EnableDict)
		require.Equal(t, dictSizeVal, packOpts.DictSize)
	})

	t.Run("WhitespaceOnlyProfileFailsValidation", func(t *testing.T) {
		t.Parallel()
		jsonContent := `{
  "app_name": "whitespace-profile-app",
  "target_os": "linux",
  "target_arch": "amd64",
  "compression": {
    "profile": "   "
  },
  "variants": [
    {"level": "v1"}
  ]
}`
		manifestPath := filepath.Join(t.TempDir(), "microfat.json")
		require.NoError(t, os.WriteFile(manifestPath, []byte(jsonContent), 0o644))

		_, err := builder.LoadManifest(manifestPath)
		require.ErrorIs(t, err, builder.ErrInvalidManifest)
	})
}

func TestBuildAndPack_RejectsUnsupportedFormatVersion(t *testing.T) {
	t.Parallel()
	m := &builder.Manifest{
		AppName:    "ver-app",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants:   []builder.VariantConfig{{Level: "v1"}},
	}

	_, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		FormatVersion: format.FormatVersion1,
	})
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)
	require.ErrorContains(t, err, "Format v1 was removed in v0.4.0; use Format v2")

	_, err = builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		FormatVersion: 99,
	})
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)
}

func TestCompressionOverrideInheritanceHardening(t *testing.T) {
	t.Parallel()

	// 1. Manifest {profile: size, level: standard} + CLI --profile latency clears zstd level.
	p, a, l := codec.MergeCompressionOverrides("size", "", "standard", "latency", "", "")
	require.Equal(t, "latency", p)
	require.Empty(t, a)
	require.Empty(t, l)
	require.NoError(t, codec.ValidateCompression(p, a, l))

	// 2. Manifest {profile: balanced, level: best} + CLI --compression zstd preserves "best".
	p, a, l = codec.MergeCompressionOverrides("balanced", "", "best", "", "zstd", "")
	require.Equal(t, "balanced", p)
	require.Equal(t, "zstd", a)
	require.Equal(t, "best", l)
	require.NoError(t, codec.ValidateCompression(p, a, l))

	// 3. Manifest root zstd/standard + per-variant lz4 clears inherited zstd level in LoadManifest.
	yamlContent := `
app_name: mixed-codec-app
target_os: linux
target_arch: amd64
compression:
  algorithm: zstd
  level: standard
variants:
  - level: v1
    compression:
      algorithm: lz4
  - level: v3
`
	manifestPath := filepath.Join(t.TempDir(), "microfat.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(yamlContent), 0o600))
	m, err := builder.LoadManifest(manifestPath)
	require.NoError(t, err)

	// 4. Explicit invalid per-variant override (--variant-compression v1=lz4:standard) fails upfront
	// in BuildAndPack before Go compilation starts.
	_, err = builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		VariantCompression: map[string]pack.VariantCompressionOptions{
			"v1": {Compression: "lz4:standard"},
		},
	})
	require.Error(t, err)
	require.ErrorContains(t, err, "invalid compression options for variant v1")

	// 5. Three-layer merge: manifest root algorithm=zstd + variant {profile: latency, level: standard}
	// + CLI --variant-compression v1=lz4 clears the incompatible zstd level cleanly.
	mThreeLayer := &builder.Manifest{
		AppName:     "three-layer-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		Compression: &builder.CompressionConfig{Algorithm: "zstd"},
		Variants: []builder.VariantConfig{
			{
				Level: "v1",
				Compression: &builder.CompressionConfig{
					Profile: "latency",
					Level:   "standard",
				},
			},
			{Level: "v3"},
		},
	}
	packOpts := builder.AssemblePackOptionsForTest(
		mThreeLayer, "stub", "out", "three-layer-app", nil,
		builder.BuildOptions{
			VariantCompression: map[string]pack.VariantCompressionOptions{
				"v1": {Compression: testCodecLZ4},
			},
		},
	)
	require.Equal(t, testCodecLZ4, packOpts.VariantCompression["v1"].Compression)
	require.Empty(t, packOpts.VariantCompression["v1"].Level)
	require.True(t, packOpts.VariantCompression["v1"].ClearInheritedLevel)
	require.NoError(t, codec.ValidateCompression(
		packOpts.VariantCompression["v1"].Profile,
		packOpts.VariantCompression["v1"].Compression,
		packOpts.VariantCompression["v1"].Level,
	))

	// 6. Variant profile override when root algorithm keeps effective codec at zstd must NOT
	// silently wipe a valid zstd-only variant level ("speed").
	mKeepZstd := &builder.Manifest{
		AppName:     "keep-zstd-level-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmZstd},
		Variants: []builder.VariantConfig{
			{Level: "v1", Compression: &builder.CompressionConfig{Level: "speed"}},
		},
	}
	keepOpts := builder.AssemblePackOptionsForTest(
		mKeepZstd, "stub", "out", "keep-zstd-level-app", nil,
		builder.BuildOptions{
			VariantCompression: map[string]pack.VariantCompressionOptions{
				"v1": {Profile: "latency"},
			},
		},
	)
	require.Equal(t, "speed", keepOpts.VariantCompression["v1"].Level)
	require.False(t, keepOpts.VariantCompression["v1"].ClearInheritedLevel)

	// 7. Root {algorithm: zstd, level: best} + variant {algorithm: zstd, level: speed}
	// + CLI --variant-compression v1=lz4 must NOT resurrect root's "best" onto lz4.
	mNoResurrect := &builder.Manifest{
		AppName:     "no-resurrect-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmZstd, Level: "best"},
		Variants: []builder.VariantConfig{
			{Level: "v1", Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmZstd, Level: "speed"}},
			{Level: "v2", Compression: &builder.CompressionConfig{Algorithm: "zstd:speed"}},
		},
	}
	noResurrectOpts := builder.AssemblePackOptionsForTest(
		mNoResurrect, "stub", "out", "no-resurrect-app", nil,
		builder.BuildOptions{
			VariantCompression: map[string]pack.VariantCompressionOptions{
				"v1": {Compression: testCodecLZ4},
				"v2": {Compression: testCodecLZ4},
			},
		},
	)
	for _, lvl := range []string{"v1", "v2"} {
		vc := noResurrectOpts.VariantCompression[lvl]
		require.Equal(t, testCodecLZ4, vc.Compression)
		require.Empty(t, vc.Level)
		require.True(t, vc.ClearInheritedLevel)
	}

	// 8. Global CLI codec switch combined with matching --variant-compression must compare against
	// the manifest's original root codec so incompatible manifest variant levels are cleared.
	mGlobalAndVar := &builder.Manifest{
		AppName:     "global-and-var-override-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		Compression: &builder.CompressionConfig{Algorithm: codec.AlgorithmZstd},
		Variants: []builder.VariantConfig{
			{Level: "v1", Compression: &builder.CompressionConfig{Level: "standard"}},
		},
	}
	for _, targetCodec := range []string{codec.AlgorithmNone, testCodecLZ4} {
		bothOpts := builder.AssemblePackOptionsForTest(
			mGlobalAndVar, "stub", "out", "global-and-var-override-app", nil,
			builder.BuildOptions{
				Compression: targetCodec,
				VariantCompression: map[string]pack.VariantCompressionOptions{
					"v1": {Compression: targetCodec},
				},
			},
		)
		vc := bothOpts.VariantCompression["v1"]
		require.Equal(t, targetCodec, vc.Compression)
		require.Empty(t, vc.Level)
		require.True(t, vc.ClearInheritedLevel)
		require.NoError(t, codec.ValidateCompression(vc.Profile, vc.Compression, vc.Level))
	}

	// 9. ClearInheritedLevel also strips an inline :level from root algorithm when variant keeps root codec.
	mInlineRoot := &builder.Manifest{
		AppName:     "inline-root-clear-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		Compression: &builder.CompressionConfig{Profile: "size", Algorithm: codec.AlgorithmZstd + ":fastest"},
		Variants:    []builder.VariantConfig{{Level: "v1"}},
	}
	clearInlineOpts := builder.AssemblePackOptionsForTest(
		mInlineRoot, "stub", "out", "inline-root-clear-app", nil,
		builder.BuildOptions{
			VariantCompression: map[string]pack.VariantCompressionOptions{
				"v1": {ClearInheritedLevel: true},
			},
		},
	)
	require.True(t, clearInlineOpts.VariantCompression["v1"].ClearInheritedLevel)
	_, err = builder.BuildAndPack(t.Context(), mInlineRoot, builder.BuildOptions{
		VariantCompression: map[string]pack.VariantCompressionOptions{
			"v1": {ClearInheritedLevel: true},
		},
	})
	require.ErrorContains(t, err, "output destination path")
}

func TestBuildAndPack_OwnedIntermediatesDirMode0700(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module ownedtest\ngo "+microfat.GoVersion()+"\n"), 0o644))

	m := &builder.Manifest{
		AppName:    "owned-handoff",
		Package:    pkgDir,
		Output:     filepath.Join(tmpDir, "bin", "ownedfat"),
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants:   []builder.VariantConfig{{Level: "v1", PGO: pgoOff}},
		Dir:        tmpDir,
	}

	res, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		Concurrency:       1,
		KeepIntermediates: true,
	})
	require.NoError(t, err)

	info, err := os.Lstat(res.IntermediatesDir)
	require.NoError(t, err)
	const expectedOwnedDirPerm = os.FileMode(0o700)
	require.Equal(t, expectedOwnedDirPerm, info.Mode()&os.ModePerm)
	require.Len(t, res.Index.Variants, 1)
}

func TestBuildAndPack_SymlinkAncestorOutputCanonicalized(t *testing.T) {
	t.Parallel()

	tmpDir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module symancestortest\ngo "+microfat.GoVersion()+"\n"), 0o644))

	realParent := filepath.Join(tmpDir, "real-out-parent")
	require.NoError(t, os.MkdirAll(realParent, 0o755))
	symParent := filepath.Join(tmpDir, "sym-out-parent")
	require.NoError(t, os.Symlink(realParent, symParent))

	m := &builder.Manifest{
		AppName:    "symlink-ancestor-handoff",
		Package:    pkgDir,
		Output:     filepath.Join(symParent, "bin", "ownedfat"),
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants:   []builder.VariantConfig{{Level: "v1", PGO: pgoOff}},
		Dir:        tmpDir,
	}

	res, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
		Concurrency:       1,
		KeepIntermediates: true,
	})
	require.NoError(t, err)

	canonicalIntermediates, err := filepath.EvalSymlinks(res.IntermediatesDir)
	require.NoError(t, err)
	require.Equal(t, canonicalIntermediates, res.IntermediatesDir)
}

func TestBuildAndPack_OwnedTempDirCreationErrors(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module tmpdirerrtest\ngo "+microfat.GoVersion()+"\n"), 0o644))

	// 1. os.MkdirAll fails when Output parent path collides with an existing regular file.
	blockingFile := filepath.Join(tmpDir, "not-a-dir")
	require.NoError(t, os.WriteFile(blockingFile, []byte("file"), 0o644))
	_, err := builder.BuildAndPack(t.Context(), &builder.Manifest{
		AppName:    "mkdirall-fail",
		Package:    pkgDir,
		Output:     filepath.Join(blockingFile, "sub", "fat"),
		Stub:       stubFile,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants:   []builder.VariantConfig{{Level: "v1", PGO: pgoOff}},
		Dir:        tmpDir,
	}, builder.BuildOptions{})
	require.ErrorContains(t, err, "creating output directory")

	// 2. os.MkdirTemp fails when parent output directory is read-only (0o555) for non-root UID.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(tmpDir, "ro-parent")
		const readOnlyDirMode = os.FileMode(0o555)
		require.NoError(t, os.MkdirAll(roDir, 0o755))
		require.NoError(t, os.Chmod(roDir, readOnlyDirMode))
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

		_, err = builder.BuildAndPack(t.Context(), &builder.Manifest{
			AppName:    "mkdirtemp-fail",
			Package:    pkgDir,
			Output:     filepath.Join(roDir, "fat"),
			Stub:       stubFile,
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Variants:   []builder.VariantConfig{{Level: "v1", PGO: pgoOff}},
			Dir:        tmpDir,
		}, builder.BuildOptions{})
		require.ErrorContains(t, err, "creating temporary build directory")
	}
}

func TestBuildAndPack_RankBasedWarmupOrdering(t *testing.T) {
	t.Parallel()

	realGo, err := exec.LookPath("go")
	require.NoError(t, err)

	cases := []struct {
		name          string
		arch          string
		tierEnv       string
		manifestOrder []string
		expectedFirst string
	}{
		{
			name:          "amd64_v4_first_in_manifest_warms_v1_first",
			arch:          testArchAMD64,
			tierEnv:       keyGOAMD64,
			manifestOrder: []string{"v4", "v2", "v3", "v1"},
			expectedFirst: "v1",
		},
		{
			name:          "arm64_v85_first_in_manifest_warms_v80_first",
			arch:          testArchARM64,
			tierEnv:       keyGOARM64,
			manifestOrder: []string{"v8.5", testLevelV8_1, testLevelV8_0},
			expectedFirst: testLevelV8_0,
		},
	}

	for _, tc := range cases {
		for _, fmtVer := range []int{format.FormatVersion2, format.FormatVersion3} {
			t.Run(fmt.Sprintf("%s/v%d", tc.name, fmtVer), func(t *testing.T) {
				t.Parallel()

				tmpDir := t.TempDir()
				stubFile := createDummyELF(t, tmpDir, "microfat-stub", tc.arch)

				pkgDir := filepath.Join(tmpDir, "pkg")
				require.NoError(t, os.MkdirAll(pkgDir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"),
					[]byte("package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"warmup\") }\n"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
					[]byte("module warmuptest\ngo "+microfat.GoVersion()+"\n"), 0o644))

				logPath := filepath.Join(tmpDir, "go_invocations.log")
				wrapperScript := filepath.Join(tmpDir, "go_wrapper.sh")
				script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
tier="${%s:-unset}"
printf 'start %%s\n' "$tier" >> %q
%q "$@"
rc=$?
printf 'done %%s\n' "$tier" >> %q
exit "$rc"
`, tc.tierEnv, logPath, realGo, logPath)
				require.NoError(t, os.WriteFile(wrapperScript, []byte(script), 0o755))

				variants := make([]builder.VariantConfig, 0, len(tc.manifestOrder))
				for _, lvl := range tc.manifestOrder {
					variants = append(variants, builder.VariantConfig{Level: lvl, PGO: pgoOff})
				}
				outFile := filepath.Join(tmpDir, "bin", "warmup.fat")
				m := &builder.Manifest{
					AppName:    "warmup-order-app",
					Package:    pkgDir,
					Output:     outFile,
					Stub:       stubFile,
					TargetOS:   testOSLinux,
					TargetArch: tc.arch,
					Variants:   variants,
					Dir:        tmpDir,
				}

				res, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{
					GoBinary:          wrapperScript,
					Concurrency:       4,
					FormatVersion:     fmtVer,
					SkipELFValidation: fmtVer == format.FormatVersion3, // dummy stub bytes
				})
				require.NoError(t, err)
				require.Len(t, res.CompiledVariants, len(tc.manifestOrder))

				logData, err := os.ReadFile(logPath)
				require.NoError(t, err)
				lines := strings.Split(strings.TrimSpace(string(logData)), "\n")
				require.Len(t, lines, len(tc.manifestOrder)*2, "expected exact N start+done pairs with zero wasted builds")
				assert.Equal(t, "start "+tc.expectedFirst, lines[0], "lowest-ranked tier must start first")
				assert.Equal(t, "done "+tc.expectedFirst, lines[1], "lowest-ranked warmup build must complete before remaining fan-out")

				f, err := os.Open(outFile)
				require.NoError(t, err)
				defer func() { _ = f.Close() }()
				st, err := f.Stat()
				require.NoError(t, err)
				_, results, err := pack.VerifyBinary(f, st.Size())
				require.NoError(t, err)
				require.Len(t, results, len(tc.manifestOrder))
				for _, r := range results {
					assert.True(t, r.Valid)
				}
			})
		}
	}
}

func TestBuildAndPack_FormatV3StreamingDeterminismAndEnvelopes(t *testing.T) {
	t.Setenv(pack.SourceDateEpochEnv, "1787884200")
	epochPtr, err := pack.ParseSourceDateEpoch()
	require.NoError(t, err)
	require.NotNil(t, epochPtr)
	require.Equal(t, int64(1787884200), *epochPtr)

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"),
		[]byte("package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"v3 streaming\") }\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module v3streamtest\ngo "+microfat.GoVersion()+"\n"), 0o644))

	// Intentionally put variants in unsorted manifest order (v4, v2, v1, v3).
	baseManifest := &builder.Manifest{
		AppName:       "v3-stream-det",
		Package:       pkgDir,
		Stub:          stubFile,
		TargetOS:      testOSLinux,
		TargetArch:    testArchAMD64,
		FormatVersion: format.FormatVersion3,
		Variants: []builder.VariantConfig{
			{Level: "v4", PGO: pgoOff},
			{Level: "v2", PGO: pgoOff},
			{Level: "v1", PGO: pgoOff},
			{Level: "v3", PGO: pgoOff},
		},
		Dir: tmpDir,
	}

	modes := []struct {
		name               string
		profile            string
		enableDict         bool
		dictProfitable     bool
		pruneRedundant     bool
		pruneMinUnique     int
		variantCompression map[string]pack.VariantCompressionOptions
	}{
		{
			name:    "eager_balanced",
			profile: codec.ProfileBalanced,
		},
		{
			name:    "eager_mixed_overrides",
			profile: codec.ProfileBalanced,
			variantCompression: map[string]pack.VariantCompressionOptions{
				"v1": {Compression: codec.AlgorithmNone},
				"v2": {Compression: codec.AlgorithmZstd, Level: testLevelFastest},
				"v3": {Compression: codec.AlgorithmZstd, Level: testLevelBest},
				"v4": {Compression: testCodecLZ4},
			},
		},
		{
			name:       "barrier_enable_dict",
			profile:    codec.ProfileBalanced,
			enableDict: true,
		},
		{
			name:           "barrier_dict_profitable_size",
			profile:        codec.ProfileSize,
			dictProfitable: true,
		},
		{
			name:           "barrier_prune_redundant",
			profile:        codec.ProfileBalanced,
			pruneRedundant: true,
			pruneMinUnique: 10000,
		},
	}

	const mib = int64(1024 * 1024)
	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			seqOut := filepath.Join(tmpDir, tc.name+"-seq.fat")
			var seqPrune *pack.V3PruneReport
			var seqABI *pack.ArtifactABIReport
			seqRes, err := builder.BuildAndPack(t.Context(), baseManifest, builder.BuildOptions{
				OutputPath:            seqOut,
				Concurrency:           1,
				KeepIntermediates:     true,
				SkipELFValidation:     true,
				Profile:               tc.profile,
				EnableDict:            tc.enableDict,
				DictProfitable:        tc.dictProfitable,
				DictSize:              8192,
				PruneRedundant:        tc.pruneRedundant,
				PruneMinUniqueBlocks:  tc.pruneMinUnique,
				VariantCompression:    tc.variantCompression,
				CreatedUnix:           epochPtr,
				ABIReportCallback:     func(r *pack.ArtifactABIReport) { seqABI = r },
				V3PruneReportCallback: func(r *pack.V3PruneReport) { seqPrune = r },
			})
			require.NoError(t, err)
			seqBytes, err := os.ReadFile(seqOut)
			require.NoError(t, err)
			seqSHA := sha256.Sum256(seqBytes)

			// Verify cross-path identity against direct pack.Pack on compiled intermediates.
			directOut := filepath.Join(tmpDir, tc.name+"-direct-pack.fat")
			directOpts := builder.AssemblePackOptionsForTest(
				baseManifest, stubFile, directOut, baseManifest.AppName, seqRes.CompiledVariants,
				builder.BuildOptions{
					Concurrency:          1,
					SkipELFValidation:    true,
					Profile:              tc.profile,
					EnableDict:           tc.enableDict,
					DictProfitable:       tc.dictProfitable,
					DictSize:             8192,
					PruneRedundant:       tc.pruneRedundant,
					PruneMinUniqueBlocks: tc.pruneMinUnique,
					VariantCompression:   tc.variantCompression,
					CreatedUnix:          epochPtr,
				},
			)
			_, err = pack.Pack(directOpts)
			require.NoError(t, err)
			directBytes, err := os.ReadFile(directOut)
			require.NoError(t, err)
			directSHA := sha256.Sum256(directBytes)
			assert.Equal(t, hex.EncodeToString(directSHA[:]), hex.EncodeToString(seqSHA[:]),
				"BuildAndPack must match direct pack.Pack byte-for-byte")

			for _, env := range []struct {
				name   string
				budget *pack.MemoryBudget
			}{
				{name: "128MiB", budget: pack.NewMemoryBudgetWithCeiling(128*mib, true)},
				{name: "256MiB", budget: pack.NewMemoryBudgetWithCeiling(256*mib, true)},
				{name: "512MiB", budget: pack.NewMemoryBudgetWithCeiling(512*mib, true)},
				{name: "unbounded", budget: pack.NewMemoryBudgetWithCeiling(0, false)},
			} {
				t.Run(env.name, func(t *testing.T) {
					concOut := filepath.Join(tmpDir, tc.name+"-"+env.name+".fat")
					var concPrune *pack.V3PruneReport
					var concABI *pack.ArtifactABIReport
					concRes, err := builder.BuildAndPack(t.Context(), baseManifest, builder.BuildOptions{
						OutputPath:            concOut,
						Concurrency:           4,
						SkipELFValidation:     true,
						Profile:               tc.profile,
						EnableDict:            tc.enableDict,
						DictProfitable:        tc.dictProfitable,
						DictSize:              8192,
						PruneRedundant:        tc.pruneRedundant,
						PruneMinUniqueBlocks:  tc.pruneMinUnique,
						VariantCompression:    tc.variantCompression,
						CreatedUnix:           epochPtr,
						MemoryBudget:          env.budget,
						ABIReportCallback:     func(r *pack.ArtifactABIReport) { concABI = r },
						V3PruneReportCallback: func(r *pack.V3PruneReport) { concPrune = r },
					})
					require.NoError(t, err)
					assert.Zero(t, env.budget.InUseBytes())
					assert.Equal(t, seqABI.Status, concABI.Status)
					assert.Equal(t, seqPrune, concPrune)
					assert.Equal(t, concABI, concRes.ABIReport)
					assert.Equal(t, concPrune, concRes.V3PruneReport)

					concBytes, err := os.ReadFile(concOut)
					require.NoError(t, err)
					concSHA := sha256.Sum256(concBytes)
					assert.Equal(t, hex.EncodeToString(seqSHA[:]), hex.EncodeToString(concSHA[:]),
						"concurrent streamed BuildAndPack must be bit-identical to sequential BuildAndPack")

					_, verResults, err := pack.VerifyBinary(bytes.NewReader(concBytes), int64(len(concBytes)))
					require.NoError(t, err)
					require.Len(t, verResults, 4)
					for _, vr := range verResults {
						assert.True(t, vr.Valid)
					}
				})
			}
		})
	}
}

func TestBuildAndPack_FormatV3ErrorAndCancellationPaths(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubFile := createDummyELF(t, tmpDir, "microfat-stub", testArchAMD64)

	pkgDir := filepath.Join(tmpDir, "pkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module v3errpkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

	t.Run("bad_stub_fails_fast_before_go_build", func(t *testing.T) {
		t.Parallel()
		nonELFStub := filepath.Join(tmpDir, "not-an-elf-stub")
		require.NoError(t, os.WriteFile(nonELFStub, []byte("plain-text-stub"), 0o755))
		marker := filepath.Join(tmpDir, "go_should_not_run")
		fakeGo := filepath.Join(tmpDir, "fail_if_invoked.sh")
		require.NoError(t, os.WriteFile(fakeGo, []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 1\n", marker)), 0o755))

		m := &builder.Manifest{
			AppName:       "v3-badstub",
			Package:       pkgDir,
			Output:        filepath.Join(tmpDir, "badstub.fat"),
			Stub:          nonELFStub,
			TargetOS:      testOSLinux,
			TargetArch:    testArchAMD64,
			FormatVersion: format.FormatVersion3,
			Variants:      []builder.VariantConfig{{Level: "v1", PGO: pgoOff}},
			Dir:           tmpDir,
		}
		_, err := builder.BuildAndPack(t.Context(), m, builder.BuildOptions{GoBinary: fakeGo})
		require.Error(t, err)
		assert.NoFileExists(t, marker)
	})

	t.Run("warmup_and_fanout_compile_failures", func(t *testing.T) {
		t.Parallel()
		badPkg := filepath.Join(tmpDir, "badpkg")
		require.NoError(t, os.MkdirAll(badPkg, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(badPkg, "main.go"), []byte("package main\nfunc broken("), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(badPkg, "go.mod"),
			[]byte("module v3badpkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		mWarmupFail := &builder.Manifest{
			AppName:       "v3-warmup-fail",
			Package:       badPkg,
			Output:        filepath.Join(tmpDir, "warmup-fail.fat"),
			Stub:          stubFile,
			TargetOS:      testOSLinux,
			TargetArch:    testArchAMD64,
			FormatVersion: format.FormatVersion3,
			Variants:      []builder.VariantConfig{{Level: "v3", PGO: pgoOff}, {Level: "v1", PGO: pgoOff}},
			Dir:           tmpDir,
		}
		_, err := builder.BuildAndPack(t.Context(), mWarmupFail, builder.BuildOptions{SkipELFValidation: true})
		require.ErrorContains(t, err, "compiling variant v1")

		// Warmup v1 succeeds, fanout v3 fails via wrapper.
		realGo, err := exec.LookPath("go")
		require.NoError(t, err)
		failV3Go := filepath.Join(tmpDir, "fail_v3.sh")
		script := fmt.Sprintf("#!/bin/sh\nif [ \"${GOAMD64:-}\" = \"v3\" ]; then echo boom-v3 >&2; exit 2; fi\nexec %q \"$@\"\n", realGo)
		require.NoError(t, os.WriteFile(failV3Go, []byte(script), 0o755))

		mFanoutFail := &builder.Manifest{
			AppName:       "v3-fanout-fail",
			Package:       pkgDir,
			Output:        filepath.Join(tmpDir, "fanout-fail.fat"),
			Stub:          stubFile,
			TargetOS:      testOSLinux,
			TargetArch:    testArchAMD64,
			FormatVersion: format.FormatVersion3,
			Variants:      []builder.VariantConfig{{Level: "v3", PGO: pgoOff}, {Level: "v1", PGO: pgoOff}},
			Dir:           tmpDir,
		}
		_, err = builder.BuildAndPack(t.Context(), mFanoutFail, builder.BuildOptions{
			GoBinary:          failV3Go,
			SkipELFValidation: true,
		})
		require.ErrorContains(t, err, "compiling variant v3")
	})

	t.Run("cancellation_between_variants_and_staged_identity_tamper_v3", func(t *testing.T) {
		t.Parallel()
		binDir := filepath.Join(tmpDir, "v3-cancel-bin")
		require.NoError(t, os.MkdirAll(binDir, 0o755))
		outFile := filepath.Join(binDir, "cancel_v3.fat")
		pre := []byte("ORIGINAL_V3_BYTES")
		require.NoError(t, os.WriteFile(outFile, pre, 0o755))

		m := &builder.Manifest{
			AppName:       "v3-cancel",
			Package:       pkgDir,
			Output:        outFile,
			Stub:          stubFile,
			TargetOS:      testOSLinux,
			TargetArch:    testArchAMD64,
			FormatVersion: format.FormatVersion3,
			Variants:      []builder.VariantConfig{{Level: "v3", PGO: pgoOff}, {Level: "v1", PGO: pgoOff}},
			Dir:           tmpDir,
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, err := builder.BuildAndPack(ctx, m, builder.BuildOptions{
			Concurrency:       1,
			SkipELFValidation: true,
			Stdout:            &cancellingWriter{cancel: cancel},
		})
		require.ErrorIs(t, err, context.Canceled)
		got, err := os.ReadFile(outFile)
		require.NoError(t, err)
		assert.Equal(t, pre, got)

		// Tamper modtime after v1 compiled in Format v3 -> ErrStagedArtifactModified.
		tamperDir := filepath.Join(tmpDir, "v3-tamper-bin")
		require.NoError(t, os.MkdirAll(tamperDir, 0o755))
		tamperOut := filepath.Join(tamperDir, "tamper_v3.fat")
		mTamper := *m
		mTamper.Output = tamperOut
		mTamper.Variants = []builder.VariantConfig{{Level: "v1", PGO: pgoOff}}
		_, err = builder.BuildAndPack(t.Context(), &mTamper, builder.BuildOptions{
			SkipELFValidation: true,
			Stdout:            &fileMutatingWriter{searchDir: tamperDir, restoreTime: false},
		})
		require.ErrorIs(t, err, builder.ErrStagedArtifactModified)

		// Wrong buildinfo metadata in fan-out variant triggers ErrInvalidArtifactBuildInfo in Format v3.
		realGo, err := exec.LookPath("go")
		require.NoError(t, err)
		wrongV3Go := filepath.Join(tmpDir, "wrong_v3.sh")
		require.NoError(t, os.WriteFile(wrongV3Go,
			[]byte(fmt.Sprintf("#!/bin/sh\nif [ \"${GOAMD64:-}\" = \"v3\" ]; then export GOAMD64=v4; fi\nexec %q \"$@\"\n", realGo)),
			0o755))
		mWrong := *m
		mWrong.Output = filepath.Join(tmpDir, "wrong-v3.fat")
		_, err = builder.BuildAndPack(t.Context(), &mWrong, builder.BuildOptions{
			GoBinary:          wrongV3Go,
			SkipELFValidation: true,
		})
		require.ErrorIs(t, err, builder.ErrInvalidArtifactBuildInfo)

		// Pre-cancelled context fails cleanly on Format v3 warmup.
		preCancelCtx, preCancel := context.WithCancel(t.Context())
		preCancel()
		_, err = builder.BuildAndPack(preCancelCtx, &mWrong, builder.BuildOptions{SkipELFValidation: true})
		require.ErrorIs(t, err, context.Canceled)

		// Context cancelled mid-build inside GoBinary wrapper cancels compileSingleVariant cleanly.
		midCancelCtx, midCancel := context.WithCancel(t.Context())
		startedMarker := filepath.Join(tmpDir, "slow_go_started")
		slowGo := filepath.Join(tmpDir, "slow_go.sh")
		require.NoError(t, os.WriteFile(slowGo,
			[]byte(fmt.Sprintf("#!/bin/sh\ntouch %q\nsleep 5\nexit 1\n", startedMarker)), 0o755))
		go func() {
			for {
				if _, statErr := os.Stat(startedMarker); statErr == nil {
					midCancel()
					return
				}
			}
		}()
		_, err = builder.BuildAndPack(midCancelCtx, &mWrong, builder.BuildOptions{
			GoBinary:          slowGo,
			SkipELFValidation: true,
		})
		require.ErrorIs(t, err, context.Canceled)

		// Streaming AddVariant failure (legacy Go binary mis-validated or non-ELF stub disabled?
		// Trigger AddVariant failure via corrupt ELF section headers after ValidateArtifactBuildInfo).
		badABIStub := createDummyELF(t, tmpDir, "bad-abi-stub", testArchAMD64)
		mAddErr := *m
		mAddErr.Stub = badABIStub
		mAddErr.Output = filepath.Join(tmpDir, "add-err.fat")
		// Wrapper compiles real Go binary, then appends bogus section header count so AddVariant's
		// v3ExecutableRangesELF or ValidateELFBinary rejects it inside recordAndStream.
		corruptWrap := filepath.Join(tmpDir, "corrupt_elf.sh")
		require.NoError(t, os.WriteFile(corruptWrap, []byte(fmt.Sprintf(`#!/bin/sh
%q "$@"
rc=$?
[ "$rc" -ne 0 ] && exit "$rc"
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi
done
# Overwrite e_shoff (offset 40) with invalid huge offset to trigger AddVariant error while preserving buildinfo.
printf '\xff\xff\xff\xff\xff\xff\xff\x0f' | dd of="$out" bs=1 seek=40 count=8 conv=notrunc 2>/dev/null
`, realGo)), 0o755))
		_, err = builder.BuildAndPack(t.Context(), &mAddErr, builder.BuildOptions{
			GoBinary:          corruptWrap,
			SkipELFValidation: true,
		})
		require.Error(t, err)
	})
}
