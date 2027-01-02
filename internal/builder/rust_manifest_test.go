package builder

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testISA1MaskV1      = uint32(1 << 0)
	testISA1MaskV3      = uint32(1 << 2)
	testCrateDir        = "rustpkg"
	testRustCrateDir    = "crate"
	testCustomTag       = "rusttag"
	testAMD64MuslTriple = "x86_64-unknown-linux-musl"
	testARM64MuslTriple = "aarch64-unknown-linux-musl"
)

func createX86PropertyELF(t *testing.T, dir, name string, isaMask uint32) string {
	t.Helper()
	const (
		ehdrSize        = 64
		phdrSize        = 56
		phCount         = 2
		baseAddr        = uint64(0x400000)
		pageAlign       = uint64(0x1000)
		noteAlign       = uint64(8)
		noteTypeProp    = uint32(5)
		propX86ISA1Need = uint32(0xc0008002)
		propDescSize    = 16
		noteTotalSize   = 32
		elfHeaderPhoff  = 64
		ptLoad          = uint32(1)
		ptNote          = uint32(4)
		pfRX            = uint32(5)
		pfR             = uint32(4)
		x86RetOpcode    = byte(0xc3)
	)

	hdrEnd := ehdrSize + phCount*phdrSize // 176 (8-byte aligned)
	codeSize := 8
	noteOff := hdrEnd + codeSize
	totalSize := noteOff + noteTotalSize

	buf := make([]byte, totalSize)
	copy(buf[0:4], "\x7fELF")
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[24:32], baseAddr+uint64(hdrEnd))
	binary.LittleEndian.PutUint64(buf[32:40], elfHeaderPhoff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)
	binary.LittleEndian.PutUint16(buf[56:58], phCount)

	writePhdr := func(idx int, pType, flags uint32, off, vaddr, filesz, align uint64) {
		p := buf[ehdrSize+idx*phdrSize : ehdrSize+(idx+1)*phdrSize]
		binary.LittleEndian.PutUint32(p[0:4], pType)
		binary.LittleEndian.PutUint32(p[4:8], flags)
		binary.LittleEndian.PutUint64(p[8:16], off)
		binary.LittleEndian.PutUint64(p[16:24], vaddr)
		binary.LittleEndian.PutUint64(p[24:32], vaddr)
		binary.LittleEndian.PutUint64(p[32:40], filesz)
		binary.LittleEndian.PutUint64(p[40:48], filesz)
		binary.LittleEndian.PutUint64(p[48:56], align)
	}
	writePhdr(0, ptLoad, pfRX, 0, baseAddr, uint64(totalSize), pageAlign)
	writePhdr(1, ptNote, pfR, uint64(noteOff), baseAddr+uint64(noteOff), noteTotalSize, noteAlign)

	buf[hdrEnd] = x86RetOpcode

	n := buf[noteOff:]
	binary.LittleEndian.PutUint32(n[0:4], 4)
	binary.LittleEndian.PutUint32(n[4:8], propDescSize)
	binary.LittleEndian.PutUint32(n[8:12], noteTypeProp)
	copy(n[12:16], "GNU\x00")
	binary.LittleEndian.PutUint32(n[16:20], propX86ISA1Need)
	binary.LittleEndian.PutUint32(n[20:24], 4)
	binary.LittleEndian.PutUint32(n[24:28], isaMask)

	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, buf, 0o755))
	return p
}

func resolveRustTargetToolchain(t *testing.T, triple string) (string, bool) {
	t.Helper()
	if _, err := exec.LookPath("cargo"); err != nil {
		return "", false
	}
	if _, err := exec.LookPath("rustc"); err != nil {
		return "", false
	}
	var candidates []string
	if envTC := strings.TrimSpace(os.Getenv("RUSTUP_TOOLCHAIN")); envTC != "" {
		candidates = []string{envTC}
	} else {
		if pinned := strings.TrimSpace(microfat.ToolPin("RUST_VERSION")); pinned != "" {
			candidates = append(candidates, pinned)
		}
		candidates = append(candidates, "")
	}
	for _, tc := range candidates {
		cmd := exec.Command("rustc", "--print", "target-libdir", "--target", triple)
		if tc != "" {
			cmd.Env = setEnvKey(os.Environ(), "RUSTUP_TOOLCHAIN", tc)
		}
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		libdir := strings.TrimSpace(string(out))
		stat, statErr := os.Stat(libdir)
		if statErr == nil && stat.IsDir() {
			return tc, true
		}
	}
	return "", false
}

func setEnvKey(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, prefix+val)
}

func createOfflineRustCrate(t *testing.T, dir, crateName, toolchain string) {
	t.Helper()
	cargoToml := fmt.Sprintf(`[package]
name = %q
version = "0.1.0"
edition = "2021"
`, crateName)
	srcDir := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(srcDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargoToml), 0o644))
	mainRS := `fn main() {
    println!("hello from rust");
}
`
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "main.rs"), []byte(mainRS), 0o644))

	cmd := exec.Command("cargo", "generate-lockfile", "--offline")
	cmd.Dir = dir
	if toolchain != "" {
		cmd.Env = setEnvKey(os.Environ(), "RUSTUP_TOOLCHAIN", toolchain)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cargo generate-lockfile failed: %s", string(out))
}

func TestValidateManifest_ToolchainsAndCloning(t *testing.T) {
	t.Parallel()

	t.Run("default_toolchain_is_go_and_unknown_fails", func(t *testing.T) {
		t.Parallel()
		m := &Manifest{Variants: []VariantConfig{{Level: "v1"}}}
		require.NoError(t, ValidateManifest(m))
		assert.Equal(t, ToolchainGo, m.Toolchain)

		bad := &Manifest{
			Toolchain: "zig",
			Variants:  []VariantConfig{{Level: "v1"}},
		}
		err := ValidateManifest(bad)
		require.ErrorIs(t, err, ErrInvalidManifest)
		assert.Contains(t, err.Error(), "unsupported toolchain")
	})

	t.Run("config_and_flag_exclusivity", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			m       *Manifest
			wantErr string
		}{
			{
				name: "cargo_block_with_go_toolchain",
				m: &Manifest{
					Toolchain: ToolchainGo,
					Cargo:     &CargoConfig{},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
				wantErr: "cargo configuration is only supported",
			},
			{
				name: "exec_block_with_cargo_toolchain",
				m: &Manifest{
					Toolchain: ToolchainCargo,
					Exec:      &ExecConfig{Command: []string{"cc", "-o", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
				wantErr: "exec configuration is only supported",
			},
			{
				name: "tags_with_cargo_toolchain",
				m: &Manifest{
					Toolchain: ToolchainCargo,
					Tags:      []string{testCustomTag},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
				wantErr: "tags are only supported",
			},
			{
				name: "tags_with_exec_toolchain",
				m: &Manifest{
					Toolchain: ToolchainExec,
					Tags:      []string{testCustomTag},
					Exec:      &ExecConfig{Command: []string{"cc", "-o", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
				wantErr: "tags are only supported",
			},
			{
				name: "variant_rustflags_with_go",
				m: &Manifest{
					Toolchain: ToolchainGo,
					Variants:  []VariantConfig{{Level: "v1", Rustflags: []string{"-C", "opt-level=3"}}},
				},
				wantErr: "rustflags are only supported",
			},
			{
				name: "variant_rustflags_with_exec",
				m: &Manifest{
					Toolchain: ToolchainExec,
					Exec:      &ExecConfig{Command: []string{"cc", "-o", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1", Rustflags: []string{"-C", "opt-level=3"}}},
				},
				wantErr: "rustflags are only supported",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				err := ValidateManifest(tc.m)
				require.ErrorIs(t, err, ErrInvalidManifest)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})

	t.Run("cargo_target_triples_and_rustflags_validation", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			arch   string
			target string
			ok     bool
		}{
			{testArchAMD64, "x86_64-unknown-linux-musl", true},
			{testArchAMD64, "x86_64-unknown-linux-gnu", true},
			{testArchAMD64, "aarch64-unknown-linux-musl", false},
			{testArchAMD64, "x86_64-apple-darwin", false},
			{testArchARM64, "aarch64-unknown-linux-musl", true},
			{testArchARM64, "aarch64-unknown-linux-gnu", true},
			{testArchARM64, "x86_64-unknown-linux-musl", false},
		} {
			lvl := "v1"
			if tc.arch == testArchARM64 {
				lvl = tierV8_0
			}
			m := &Manifest{
				Toolchain:  ToolchainCargo,
				TargetArch: tc.arch,
				Cargo:      &CargoConfig{Target: tc.target},
				Variants:   []VariantConfig{{Level: lvl}},
			}
			err := ValidateManifest(m)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidManifest)
			}
		}

		// Out-of-tier rustflags in root cargo or variant rejected.
		badRoot := &Manifest{
			Toolchain:  ToolchainCargo,
			TargetArch: testArchAMD64,
			Cargo:      &CargoConfig{Rustflags: []string{"-C", "target-cpu=x86-64-v3"}},
			Variants:   []VariantConfig{{Level: "v1"}},
		}
		require.ErrorIs(t, ValidateManifest(badRoot), ErrInvalidManifest)

		badARM64Preset := &Manifest{
			Toolchain:  ToolchainCargo,
			TargetArch: testArchARM64,
			Variants:   []VariantConfig{{Level: variantCompressionARMLevel, Rustflags: []string{"-C", "target-cpu=neoverse-n1"}}},
		}
		require.ErrorIs(t, ValidateManifest(badARM64Preset), ErrInvalidManifest)

		// Control byte \x1f rejected.
		badControl := &Manifest{
			Toolchain: ToolchainCargo,
			Cargo:     &CargoConfig{Rustflags: []string{"-C\x1fopt-level=3"}},
			Variants:  []VariantConfig{{Level: "v1"}},
		}
		require.ErrorIs(t, ValidateManifest(badControl), ErrInvalidManifest)
	})

	t.Run("cargo_rejects_forbidden_env_and_controlled_flags", func(t *testing.T) {
		t.Parallel()
		for _, envKey := range []string{
			"RUSTFLAGS",
			"CARGO_ENCODED_RUSTFLAGS",
			"CARGO_BUILD_RUSTFLAGS",
			"CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
		} {
			rootM := &Manifest{
				Toolchain: ToolchainCargo,
				Env:       map[string]string{envKey: "-C target-cpu=native"},
				Variants:  []VariantConfig{{Level: "v1"}},
			}
			err := ValidateManifest(rootM)
			require.ErrorIs(t, err, ErrInvalidManifest)
			require.ErrorIs(t, err, ErrInvalidTargetEnv)

			varM := &Manifest{
				Toolchain: ToolchainCargo,
				Variants:  []VariantConfig{{Level: "v1", Env: map[string]string{envKey: "-C opt-level=2"}}},
			}
			err = ValidateManifest(varM)
			require.ErrorIs(t, err, ErrInvalidManifest)
			require.ErrorIs(t, err, ErrInvalidTargetEnv)
		}

		for _, flag := range []string{
			"--message-format",
			"--message-format=short",
			"--target",
			"--target=x86_64-unknown-linux-gnu",
			"--target-dir",
			"--target-dir=/tmp/out",
			"--manifest-path",
			"--manifest-path=Cargo.toml",
			"-p",
			"-p=crate",
			"--package",
			"--package=crate",
			"--bin",
			"--bin=app",
		} {
			rootM := &Manifest{
				Toolchain:  ToolchainCargo,
				BuildFlags: []string{flag},
				Variants:   []VariantConfig{{Level: "v1"}},
			}
			require.ErrorIs(t, ValidateManifest(rootM), ErrInvalidManifest)

			varM := &Manifest{
				Toolchain: ToolchainCargo,
				Variants:  []VariantConfig{{Level: "v1", Flags: []string{flag}}},
			}
			require.ErrorIs(t, ValidateManifest(varM), ErrInvalidManifest)
		}
	})

	t.Run("exec_validation_rules", func(t *testing.T) {
		t.Parallel()
		for _, badExec := range []*ExecConfig{
			nil,
			{Command: nil},
			{Command: []string{"   ", execOutputPlaceholder}},
			{Command: []string{"zig", "build-exe"}},
			{Command: []string{"zig\x00", execOutputPlaceholder}},
			{Command: []string{"zig", execOutputPlaceholder}, WorkDir: "sub\x00dir"},
		} {
			m := &Manifest{
				Toolchain: ToolchainExec,
				Exec:      badExec,
				Variants:  []VariantConfig{{Level: "v1"}},
			}
			require.ErrorIs(t, ValidateManifest(m), ErrInvalidManifest)
		}

		good := &Manifest{
			Toolchain: ToolchainExec,
			Exec:      &ExecConfig{Command: []string{"cc", "-o", execOutputPlaceholder, "main.c"}, WorkDir: "."},
			Variants:  []VariantConfig{{Level: "v1"}},
		}
		require.NoError(t, ValidateManifest(good))
	})

	t.Run("yaml_json_parse_and_clone_manifest_deep_copy", func(t *testing.T) {
		t.Parallel()
		yamlText := `
name: rust-app
toolchain: cargo
cargo:
  manifest_path: crate/Cargo.toml
  package: rust-app-pkg
  binary: rust-app
  target: x86_64-unknown-linux-musl
  profile: release
  locked: false
  features: [simd]
  no_default_features: true
  rustflags: ["-C", "lto=thin"]
variants:
  - level: v1
    rustflags: ["-C", "opt-level=2"]
`
		m, err := ParseManifest([]byte(yamlText), ".yaml")
		require.NoError(t, err)
		require.NoError(t, ValidateManifest(m))

		cloned := cloneManifest(m)
		require.NotNil(t, cloned.Cargo)
		assert.Equal(t, "rust-app-pkg", cloned.Cargo.Package)
		cloned.Cargo.Package = "mutated-pkg"
		assert.Equal(t, "rust-app-pkg", m.Cargo.Package)
		require.NotNil(t, cloned.Cargo.Locked)
		*cloned.Cargo.Locked = true
		cloned.Cargo.Features[0] = "mutated"
		cloned.Cargo.Rustflags[1] = "lto=fat"
		cloned.Variants[0].Rustflags[1] = "opt-level=0"

		assert.False(t, *m.Cargo.Locked)
		assert.Equal(t, "simd", m.Cargo.Features[0])
		assert.Equal(t, "lto=thin", m.Cargo.Rustflags[1])
		assert.Equal(t, "opt-level=2", m.Variants[0].Rustflags[1])

		execJSON := `{"toolchain":"exec","exec":{"command":["./build.sh","{output}"],"work_dir":"sub"},"variants":[{"level":"v1"}]}`
		mExec, err := ParseManifest([]byte(execJSON), ".json")
		require.NoError(t, err)
		require.NoError(t, ValidateManifest(mExec))
		clonedExec := cloneManifest(mExec)
		clonedExec.Exec.Command[0] = "other"
		assert.Equal(t, "./build.sh", mExec.Exec.Command[0])
	})
}

func TestAssembleNonGoTargetEnv(t *testing.T) {
	t.Parallel()

	t.Run("cargo_strips_ambient_rustflags_defaults_incremental_and_preserves_epoch", func(t *testing.T) {
		t.Parallel()
		ambient := []string{
			"PATH=/usr/bin",
			"RUSTFLAGS=-C target-cpu=native",
			"CARGO_ENCODED_RUSTFLAGS=bad",
			"CARGO_BUILD_RUSTFLAGS=bad",
			"CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS=bad",
			"CARGO_INCREMENTAL=1",
			"SOURCE_DATE_EPOCH=1700000000",
			"SHARED=ambient",
		}
		m := &Manifest{
			Toolchain: ToolchainCargo,
			Env: map[string]string{
				"SHARED":            "root",
				"SOURCE_DATE_EPOCH": "999",
			},
		}
		v := VariantConfig{
			Level: "v3",
			Env: map[string]string{
				"SHARED": "variant",
			},
		}
		env := assembleNonGoTargetEnv(ambient, m, v, map[string]string{
			cargoEncodedRustflagsEnv: "-C\x1ftarget-cpu=x86-64-v3",
		})
		require.True(t, slices.IsSorted(env))

		got := make(map[string]string, len(env))
		for _, entry := range env {
			k, val, ok := strings.Cut(entry, "=")
			require.True(t, ok)
			got[k] = val
		}
		assert.NotContains(t, got, "RUSTFLAGS")
		assert.NotContains(t, got, "CARGO_BUILD_RUSTFLAGS")
		assert.NotContains(t, got, "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS")
		assert.Equal(t, "-C\x1ftarget-cpu=x86-64-v3", got[cargoEncodedRustflagsEnv])
		assert.Equal(t, "0", got[cargoIncrementalEnv])
		assert.Equal(t, "1700000000", got[sourceDateEpochEnv])
		assert.Equal(t, "variant", got["SHARED"])
	})

	t.Run("cargo_allows_manifest_override_of_incremental", func(t *testing.T) {
		t.Parallel()
		m := &Manifest{
			Toolchain: ToolchainCargo,
			Env:       map[string]string{cargoIncrementalEnv: "1"},
		}
		env := assembleNonGoTargetEnv(nil, m, VariantConfig{Level: "v1"}, nil)
		assert.Contains(t, env, "CARGO_INCREMENTAL=1")
	})
}

func TestResolveNonGoVariantPGOs(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	pkgDir := filepath.Join(tmpDir, testCrateDir)
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	// Must NOT be auto-discovered by non-Go toolchains.
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, defaultPGOFile), []byte("go-pgo"), 0o600))

	profPath := filepath.Join(tmpDir, "rust.profdata")
	require.NoError(t, os.WriteFile(profPath, []byte("profdata"), 0o600))

	mCargo := &Manifest{
		Toolchain:  ToolchainCargo,
		Package:    testCrateDir,
		DefaultPGO: "rust.profdata",
		Dir:        tmpDir,
		Variants: []VariantConfig{
			{Level: "v1", PGO: "OFF"},
			{Level: "v3"},
		},
	}
	pgoMap, err := resolveAllVariantPGOs(mCargo)
	require.NoError(t, err)
	assert.Equal(t, "off", pgoMap["v1"])
	assert.Equal(t, "-C profile-use="+profPath, pgoMap["v3"])

	mExec := &Manifest{
		Toolchain: ToolchainExec,
		Package:   testCrateDir,
		Dir:       tmpDir,
		Variants: []VariantConfig{
			{Level: "v1"},
			{Level: "v3", PGO: profPath},
		},
	}
	pgoExec, err := resolveAllVariantPGOs(mExec)
	require.NoError(t, err)
	assert.Equal(t, "off", pgoExec["v1"])
	assert.Equal(t, profPath, pgoExec["v3"])

	// Directory or missing file must fail with ErrProfileNotFound.
	mMissing := &Manifest{
		Toolchain:  ToolchainCargo,
		DefaultPGO: "missing.profdata",
		Dir:        tmpDir,
		Variants:   []VariantConfig{{Level: "v1"}},
	}
	_, err = resolveAllVariantPGOs(mMissing)
	require.ErrorIs(t, err, ErrProfileNotFound)

	mDir := &Manifest{
		Toolchain:  ToolchainExec,
		DefaultPGO: testCrateDir,
		Dir:        tmpDir,
		Variants:   []VariantConfig{{Level: "v1"}},
	}
	_, err = resolveAllVariantPGOs(mDir)
	require.ErrorIs(t, err, ErrProfileNotFound)
}

func TestBuildAndPack_CargoRealOfflineAndCrossLinker(t *testing.T) {
	t.Run("real_cargo_locked_build_with_stderr_and_source_date_epoch", func(t *testing.T) {
		var triple, tierLow, tierHigh, rustToolchain string
		var targetOK bool
		switch runtime.GOARCH {
		case testArchAMD64:
			triple = "x86_64-unknown-linux-musl"
			rustToolchain, targetOK = resolveRustTargetToolchain(t, triple)
			if !targetOK {
				triple = "x86_64-unknown-linux-gnu"
				rustToolchain, targetOK = resolveRustTargetToolchain(t, triple)
			}
			tierLow, tierHigh = "v1", "v3"
		case testArchARM64:
			triple = "aarch64-unknown-linux-musl"
			rustToolchain, targetOK = resolveRustTargetToolchain(t, triple)
			if !targetOK {
				triple = "aarch64-unknown-linux-gnu"
				rustToolchain, targetOK = resolveRustTargetToolchain(t, triple)
			}
			tierLow, tierHigh = tierV8_0, variantCompressionARMLevel
		default:
			t.Skipf("unsupported host arch %s", runtime.GOARCH)
		}
		if !targetOK {
			t.Skipf("rust target %s not installed", triple)
		}

		tmpDir := t.TempDir()
		crateDir := filepath.Join(tmpDir, testRustCrateDir)
		createOfflineRustCrate(t, crateDir, "rust_m3_test", rustToolchain)
		stub := createDummyELF(t, tmpDir, "stub", runtime.GOARCH)
		outBin := filepath.Join(tmpDir, "out", "rust_fat")

		// Wrap real cargo to verify --locked, --offline, separate stderr, and CARGO_INCREMENTAL=0.
		realCargo, err := exec.LookPath("cargo")
		require.NoError(t, err)
		argsLog := filepath.Join(tmpDir, "cargo_invocations.log")
		wrapper := filepath.Join(tmpDir, "cargo_wrapper.sh")
		script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
echo "ARGS:$*" >> %q
echo "INCR:${CARGO_INCREMENTAL:-unset}" >> %q
echo "warning: simulated human stderr diagnostic" >&2
exec %q "$@"
`, argsLog, argsLog, realCargo)
		require.NoError(t, os.WriteFile(wrapper, []byte(script), 0o755))

		var env map[string]string
		if rustToolchain != "" {
			env = map[string]string{"RUSTUP_TOOLCHAIN": rustToolchain}
		}
		m := &Manifest{
			AppName:    "rust-m3",
			Toolchain:  ToolchainCargo,
			Package:    testRustCrateDir,
			Output:     outBin,
			Stub:       stub,
			TargetOS:   testOSLinux,
			TargetArch: runtime.GOARCH,
			Env:        env,
			Cargo: &CargoConfig{
				Target: triple,
			},
			BuildFlags: []string{"--offline"},
			Variants: []VariantConfig{
				{Level: tierLow},
				{Level: tierHigh},
			},
			Dir: tmpDir,
		}

		epoch := int64(1700000123)
		res, err := BuildAndPack(context.Background(), m, BuildOptions{
			CargoBinary:       wrapper,
			KeepIntermediates: true,
			CreatedUnix:       &epoch,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, "off", res.VariantPGOApplied[tierLow])
		assert.Equal(t, "off", res.VariantPGOApplied[tierHigh])

		logBytes, err := os.ReadFile(argsLog)
		require.NoError(t, err)
		logStr := string(logBytes)
		assert.Contains(t, logStr, "--locked")
		assert.Contains(t, logStr, "--message-format=json")
		assert.Contains(t, logStr, "INCR:0")

		f, err := os.Open(outBin)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		require.NoError(t, err)
		idx, results, err := pack.VerifyBinary(f, st.Size())
		require.NoError(t, err)
		assert.Equal(t, epoch, idx.CreatedUnix)
		require.Len(t, results, 2)
		for _, r := range results {
			assert.True(t, r.Valid)
		}
	})

	t.Run("arm64_cross_musl_sets_rust_lld_unless_overridden_and_passes_pgo", func(t *testing.T) {
		tmpDir := t.TempDir()
		crateDir := filepath.Join(tmpDir, testRustCrateDir)
		require.NoError(t, os.MkdirAll(crateDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(crateDir, "Cargo.toml"), []byte("[package]\nname=\"demo\"\n"), 0o644))

		pgoFile := filepath.Join(tmpDir, "app.profdata")
		require.NoError(t, os.WriteFile(pgoFile, []byte("prof"), 0o600))

		m := &Manifest{
			Toolchain:  ToolchainCargo,
			TargetArch: testArchARM64,
			Cargo:      &CargoConfig{Target: "aarch64-unknown-linux-musl"},
			Dir:        tmpDir,
		}
		v := VariantConfig{Level: variantCompressionARMLevel}
		encoded, err := buildCargoEncodedRustflags(m, v, "aarch64-unknown-linux-musl", pgoFile, crateDir, tmpDir, nil)
		require.NoError(t, err)
		parts := strings.Split(encoded, cargoEncodedSep)
		assert.Contains(t, parts, "target-feature=+neon,+lse,+crc,+fp16")
		assert.Contains(t, parts, "-C")
		assert.Contains(t, parts, "profile-use="+pgoFile)
		if runtime.GOARCH != testArchARM64 {
			assert.Contains(t, parts, "linker=rust-lld")
			assert.Contains(t, parts, "linker-flavor=ld.lld")
		}

		// Explicit linker env suppresses default rust-lld.
		encodedWithEnv, err := buildCargoEncodedRustflags(
			m, v, "aarch64-unknown-linux-musl", "", crateDir, tmpDir,
			[]string{"CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc"},
		)
		require.NoError(t, err)
		assert.NotContains(t, encodedWithEnv, "linker=rust-lld")

		// Real cross-compile check if aarch64-unknown-linux-musl is installed.
		if armTC, ok := resolveRustTargetToolchain(t, testARM64MuslTriple); runtime.GOARCH == testArchAMD64 && ok {
			crossCrate := filepath.Join(tmpDir, "cross_crate")
			createOfflineRustCrate(t, crossCrate, "cross_demo", armTC)
			armStub := createDummyELF(t, tmpDir, "arm-stub", testArchARM64)
			armOut := filepath.Join(tmpDir, "arm_fat")
			var crossEnv map[string]string
			if armTC != "" {
				crossEnv = map[string]string{"RUSTUP_TOOLCHAIN": armTC}
			}
			crossM := &Manifest{
				AppName:    "cross-arm64",
				Toolchain:  ToolchainCargo,
				Package:    "cross_crate",
				Output:     armOut,
				Stub:       armStub,
				TargetOS:   testOSLinux,
				TargetArch: testArchARM64,
				Env:        crossEnv,
				BuildFlags: []string{"--offline"},
				Variants:   []VariantConfig{{Level: tierV8_0}},
				Dir:        tmpDir,
			}
			res, err := BuildAndPack(context.Background(), crossM, BuildOptions{})
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.Empty(t, res.ABIReport.Warnings)
		}
	})

	t.Run("cargo_driver_errors_and_ndjson_cases", func(t *testing.T) {
		_, err := parseCargoArtifactPath([]byte(`{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"foo"},"executable":""}`), "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no binary artifact")

		multi := `{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"a"},"executable":"/tmp/a"}
{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"b"},"executable":"/tmp/b"}`
		_, err = parseCargoArtifactPath([]byte(multi), "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "multiple binary artifacts")

		selected, err := parseCargoArtifactPath([]byte(multi), "b")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/b", selected)

		// Unit-test harness binaries (profile.test=true) must be ignored even when kind includes "bin".
		testHarnessMsg := `{"reason":"compiler-artifact","profile":{"test":true},` +
			`"target":{"kind":["bin"],"name":"app"},"executable":"/tmp/test-harness"}`
		appBinMsg := `{"reason":"compiler-artifact","profile":{"test":false},` +
			`"target":{"kind":["bin"],"name":"app"},"executable":"/tmp/app"}`
		selectedReal, err := parseCargoArtifactPath([]byte(testHarnessMsg+"\n"+appBinMsg), "")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/app", selectedReal)

		_, err = parseCargoArtifactPath([]byte(testHarnessMsg), "app")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no binary artifact")

		// Fake cargo script emitting stderr on failure.
		tmpDir := t.TempDir()
		crateDir := filepath.Join(tmpDir, testRustCrateDir)
		require.NoError(t, os.MkdirAll(crateDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(crateDir, "Cargo.toml"), []byte("[package]\nname=\"x\"\n"), 0o644))
		stub := createDummyELF(t, tmpDir, "stub", testArchAMD64)
		fakeCargo := filepath.Join(tmpDir, "fail-cargo.sh")
		require.NoError(t, os.WriteFile(fakeCargo, []byte("#!/usr/bin/env bash\necho 'boom stderr' >&2\nexit 1\n"), 0o755))

		m := &Manifest{
			Toolchain: ToolchainCargo,
			Package:   testRustCrateDir,
			Output:    filepath.Join(tmpDir, "out"),
			Stub:      stub,
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}
		_, err = BuildAndPack(context.Background(), m, BuildOptions{CargoBinary: fakeCargo})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "boom stderr")
	})
}

func TestBuildAndPack_ExecHookAndTierValidation(t *testing.T) {
	t.Run("exec_relative_argv0_templates_env_and_pgo", func(t *testing.T) {
		tmpDir := t.TempDir()
		workDir := filepath.Join(tmpDir, "hooks")
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		v1Src := createX86PropertyELF(t, tmpDir, "src_v1", testISA1MaskV1)
		v3Src := createX86PropertyELF(t, tmpDir, "src_v3", testISA1MaskV3)
		stub := createDummyELF(t, tmpDir, "stub", testArchAMD64)
		prof := filepath.Join(tmpDir, "exec.prof")
		require.NoError(t, os.WriteFile(prof, []byte("pgo"), 0o600))

		envCapture := filepath.Join(tmpDir, "captured.txt")
		hookScript := filepath.Join(workDir, "build.sh")
		scriptBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
out="$1"
level="$2"
pgo_arg="$3"
pkg="$4"
mdir="$5"
out_match=$([ "$out" = "$MICROFAT_BUILD_OUTPUT" ] && echo yes || echo no)
printf 'LVL=%%s|PGO_ARG=%%s|ENV_PGO=%%s|PKG=%%s|MDIR=%%s|OUT_MATCH=%%s\n' \
  "${level}" "${pgo_arg}" "${MICROFAT_BUILD_PGO}" "${pkg}" "${mdir}" "${out_match}" >> %q
if [ "${level}" = "v1" ]; then
  cp %q "${out}"
else
  cp %q "${out}"
fi
`, envCapture, v1Src, v3Src)
		require.NoError(t, os.WriteFile(hookScript, []byte(scriptBody), 0o755))

		outBin := filepath.Join(tmpDir, "exec_fat")
		m := &Manifest{
			AppName:   "exec-app",
			Toolchain: ToolchainExec,
			Package:   "my-pkg",
			Output:    outBin,
			Stub:      stub,
			Exec: &ExecConfig{
				WorkDir: "hooks",
				Command: []string{"./build.sh", execOutputPlaceholder, "{level}", "{pgo}", "{package}", "{manifest_dir}"},
			},
			Variants: []VariantConfig{
				{Level: "v1"},
				{Level: "v3", PGO: "exec.prof"},
			},
			Dir: tmpDir,
		}
		res, err := BuildAndPack(context.Background(), m, BuildOptions{Concurrency: 2})
		require.NoError(t, err)
		assert.Equal(t, "off", res.VariantPGOApplied["v1"])
		assert.Equal(t, prof, res.VariantPGOApplied["v3"])

		captured, err := os.ReadFile(envCapture)
		require.NoError(t, err)
		lines := string(captured)
		assert.Contains(t, lines, "LVL=v1|PGO_ARG=|ENV_PGO=|PKG=my-pkg|MDIR="+tmpDir+"|OUT_MATCH=yes")
		assert.Contains(t, lines, "LVL=v3|PGO_ARG="+prof+"|ENV_PGO="+prof+"|PKG=my-pkg|MDIR="+tmpDir+"|OUT_MATCH=yes")
	})

	t.Run("exec_rejects_symlink_and_empty_outputs", func(t *testing.T) {
		tmpDir := t.TempDir()
		stub := createDummyELF(t, tmpDir, "stub", testArchAMD64)
		targetELF := createDummyELF(t, tmpDir, "target", testArchAMD64)

		symScript := filepath.Join(tmpDir, "symlink.sh")
		require.NoError(t, os.WriteFile(symScript, []byte(fmt.Sprintf("#!/usr/bin/env bash\nln -s %q \"$1\"\n", targetELF)), 0o755))

		mSym := &Manifest{
			Toolchain: ToolchainExec,
			Output:    filepath.Join(tmpDir, "out_sym"),
			Stub:      stub,
			Exec:      &ExecConfig{Command: []string{"./symlink.sh", execOutputPlaceholder}},
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}
		_, err := BuildAndPack(context.Background(), mSym, BuildOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not be a symlink")

		emptyScript := filepath.Join(tmpDir, "empty.sh")
		require.NoError(t, os.WriteFile(emptyScript, []byte("#!/usr/bin/env bash\n: > \"$1\"\n"), 0o755))
		mEmpty := &Manifest{
			Toolchain: ToolchainExec,
			Output:    filepath.Join(tmpDir, "out_empty"),
			Stub:      stub,
			Exec:      &ExecConfig{Command: []string{"./empty.sh", execOutputPlaceholder}},
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}
		_, err = BuildAndPack(context.Background(), mEmpty, BuildOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-empty regular file")
	})

	t.Run("tier_validation_fail_closed_allow_mismatch_skip_elf_and_single_absent_warning", func(t *testing.T) {
		tmpDir := t.TempDir()
		stub := createDummyELF(t, tmpDir, "stub", testArchAMD64)
		v3ELF := createX86PropertyELF(t, tmpDir, "v3_elf", testISA1MaskV3)
		plainELF := createDummyELF(t, tmpDir, "plain_elf", testArchAMD64)

		copyScript := filepath.Join(tmpDir, "cp_v3.sh")
		require.NoError(t, os.WriteFile(copyScript, []byte(fmt.Sprintf("#!/usr/bin/env bash\ncp %q \"$1\"\n", v3ELF)), 0o755))

		mMismatch := &Manifest{
			Toolchain: ToolchainExec,
			Output:    filepath.Join(tmpDir, "mismatch_fat"),
			Stub:      stub,
			Exec:      &ExecConfig{Command: []string{"./cp_v3.sh", execOutputPlaceholder}},
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}

		// Fails closed by default.
		_, err := BuildAndPack(context.Background(), mMismatch, BuildOptions{})
		require.ErrorIs(t, err, pack.ErrInvalidELF)

		// Succeeds with AllowTierMismatch and emits exactly 1 [OVERRIDDEN] warning per mismatched variant across Format v2 and v3.
		for _, fmtVer := range []int{format.FormatVersion2, format.FormatVersion3} {
			var warnMu sync.Mutex
			var warnings []string
			mFmt := *mMismatch
			mFmt.FormatVersion = fmtVer
			mFmt.Output = filepath.Join(tmpDir, fmt.Sprintf("mismatch_v%d_fat", fmtVer))
			res, ovrErr := BuildAndPack(context.Background(), &mFmt, BuildOptions{
				AllowTierMismatch: true,
				WarnFunc: func(formatStr string, args ...any) {
					warnMu.Lock()
					defer warnMu.Unlock()
					warnings = append(warnings, fmt.Sprintf(formatStr, args...))
				},
			})
			require.NoError(t, ovrErr)
			require.NotNil(t, res)
			overriddenCount := 0
			for _, w := range warnings {
				if strings.Contains(w, "[OVERRIDDEN]") {
					overriddenCount++
				}
			}
			assert.Equal(t, 1, overriddenCount, "expected exactly 1 [OVERRIDDEN] warning in format v%d, got %v", fmtVer, warnings)
		}

		// SkipELFValidation=true skips ELF and tier validation even for non-ELF output.
		nonELFScript := filepath.Join(tmpDir, "non_elf.sh")
		require.NoError(t, os.WriteFile(nonELFScript, []byte("#!/usr/bin/env bash\necho 'not an elf' > \"$1\"\n"), 0o755))
		mSkip := &Manifest{
			Toolchain: ToolchainExec,
			Output:    filepath.Join(tmpDir, "skip_fat"),
			Stub:      stub,
			Exec:      &ExecConfig{Command: []string{"./non_elf.sh", execOutputPlaceholder}},
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}
		_, err = BuildAndPack(context.Background(), mSkip, BuildOptions{SkipELFValidation: true})
		require.NoError(t, err)

		// Plain ELF without NT_GNU_PROPERTY_TYPE_0 emits at most ONE absent-note warning per variant across Format v2 and v3.
		plainScript := filepath.Join(tmpDir, "cp_plain.sh")
		require.NoError(t, os.WriteFile(plainScript, []byte(fmt.Sprintf("#!/usr/bin/env bash\ncp %q \"$1\"\n", plainELF)), 0o755))
		for _, fmtVer := range []int{format.FormatVersion2, format.FormatVersion3} {
			var absentWarnings []string
			mPlain := &Manifest{
				Toolchain:     ToolchainExec,
				FormatVersion: fmtVer,
				Output:        filepath.Join(tmpDir, fmt.Sprintf("plain_v%d_fat", fmtVer)),
				Stub:          stub,
				Exec:          &ExecConfig{Command: []string{"./cp_plain.sh", execOutputPlaceholder}},
				Variants:      []VariantConfig{{Level: "v1"}, {Level: "v3"}},
				Dir:           tmpDir,
			}
			_, err := BuildAndPack(context.Background(), mPlain, BuildOptions{
				Concurrency: 2,
				WarnFunc: func(formatStr string, args ...any) {
					// Intentionally unsynchronized append to verify safeWarnFunc serializes under -race.
					absentWarnings = append(absentWarnings, fmt.Sprintf(formatStr, args...))
				},
			})
			require.NoError(t, err)
			count := 0
			for _, w := range absentWarnings {
				if strings.Contains(w, "NT_GNU_PROPERTY_TYPE_0") {
					count++
				}
			}
			assert.Equal(t, 2, count, "expected exactly 1 absent-note warning per variant in format v%d", fmtVer)
		}
	})
}

func TestCargoAndExecHelperCoverageBranches(t *testing.T) {
	t.Run("resolve_cargo_binary_env_and_default", func(t *testing.T) {
		t.Setenv("CARGO", "/custom/cargo")
		assert.Equal(t, "/custom/cargo", resolveCargoBinary(BuildOptions{}))
		assert.Equal(t, "/flag/cargo", resolveCargoBinary(BuildOptions{CargoBinary: "/flag/cargo"}))
		t.Setenv("CARGO", "")
		assert.Equal(t, defaultCargoBinary, resolveCargoBinary(BuildOptions{}))
	})

	t.Run("cargo_manifest_path_args_and_linker_flags", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		subDir := filepath.Join(tmpDir, "sub")
		require.NoError(t, os.MkdirAll(subDir, 0o755))
		tomlPath := filepath.Join(subDir, "Cargo.toml")
		require.NoError(t, os.WriteFile(tomlPath, []byte("[package]\nname=\"demo\"\n"), 0o644))

		mExplicit := &Manifest{
			Toolchain: ToolchainCargo,
			Dir:       tmpDir,
			Cargo:     &CargoConfig{ManifestPath: filepath.Join("sub", "Cargo.toml")},
		}
		gotPath, err := resolveCargoManifestPath(mExplicit)
		require.NoError(t, err)
		assert.Equal(t, tomlPath, gotPath)

		_, err = resolveCargoManifestPath(&Manifest{
			Toolchain: ToolchainCargo,
			Dir:       tmpDir,
			Cargo:     &CargoConfig{ManifestPath: "sub"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a regular file")

		_, err = resolveCargoManifestPath(&Manifest{
			Toolchain: ToolchainCargo,
			Dir:       tmpDir,
			Cargo:     &CargoConfig{ManifestPath: "missing/Cargo.toml"},
		})
		require.Error(t, err)

		lockedFalse := false
		mArgs := &Manifest{
			Toolchain: ToolchainCargo,
			Cargo: &CargoConfig{
				Package:           "  my-crate  ",
				Profile:           "dev",
				Locked:            &lockedFalse,
				NoDefaultFeatures: true,
				Features:          []string{"f1", "f2"},
				Binary:            "  mybin  ",
			},
			BuildFlags: []string{"--offline"},
		}
		devArgs := buildCargoArgs(mArgs, VariantConfig{Level: "v1", Flags: []string{"-v"}}, tomlPath, testAMD64MuslTriple, tmpDir)
		assert.NotContains(t, devArgs, "--release")
		assert.NotContains(t, devArgs, "--locked")
		assert.Contains(t, devArgs, "--no-default-features")
		assert.Contains(t, devArgs, "--features")
		assert.Contains(t, devArgs, "f1,f2")
		pkgIdx := slices.Index(devArgs, "--package")
		require.GreaterOrEqual(t, pkgIdx, 0)
		assert.Equal(t, "my-crate", devArgs[pkgIdx+1])
		binIdx := slices.Index(devArgs, "--bin")
		require.GreaterOrEqual(t, binIdx, 0)
		assert.Equal(t, "mybin", devArgs[binIdx+1])
		assert.Less(t, pkgIdx, binIdx)

		mNoPkg := &Manifest{
			Toolchain: ToolchainCargo,
			Cargo:     &CargoConfig{Package: "   ", Binary: "   "},
		}
		noPkgArgs := buildCargoArgs(mNoPkg, VariantConfig{Level: "v1"}, tomlPath, testAMD64MuslTriple, tmpDir)
		assert.NotContains(t, noPkgArgs, "--package")
		assert.NotContains(t, noPkgArgs, "--bin")

		mArgs.Cargo.Profile = "dist"
		distArgs := buildCargoArgs(mArgs, VariantConfig{Level: "v1"}, tomlPath, testAMD64MuslTriple, tmpDir)
		assert.Contains(t, distArgs, "--profile")
		assert.Contains(t, distArgs, "dist")

		assert.True(t, rustflagsContainLinker([]string{"-C", "linker=rust-lld"}))
		assert.True(t, rustflagsContainLinker([]string{"-Clinker-flavor=ld.lld"}))
		assert.True(t, rustflagsContainLinker([]string{"-C", "linker_flavor=ld.lld"}))
		assert.True(t, rustflagsContainLinker([]string{"--codegen=linker=aarch64-linux-musl-gcc"}))
		assert.True(t, rustflagsContainLinker([]string{"--codegen", "linker_flavor=ld.lld"}))
		assert.False(t, rustflagsContainLinker([]string{"-C", "opt-level=3"}))
		assert.False(t, rustflagsContainLinker([]string{"-C", "lto"}))
		assert.False(t, rustflagsContainLinker([]string{"--codegen", "opt-level=3"}))

		// Explicit rustflags linker suppresses cross-musl default rust-lld.
		mCrossFlag := &Manifest{
			Toolchain:  ToolchainCargo,
			TargetArch: testArchARM64,
			Cargo: &CargoConfig{
				Target:    testARM64MuslTriple,
				Rustflags: []string{"-C", "linker=aarch64-linux-musl-gcc"},
			},
			Env: map[string]string{"CARGO_HOME": filepath.Join(tmpDir, "chome")},
			Dir: tmpDir,
		}
		encoded, err := buildCargoEncodedRustflags(
			mCrossFlag, VariantConfig{Level: tierV8_0}, testARM64MuslTriple, "", subDir, tmpDir, nil,
		)
		require.NoError(t, err)
		assert.NotContains(t, encoded, "linker=rust-lld")
		assert.Contains(t, encoded, "=/cargo-home")

		// Invalid NDJSON returns error.
		_, err = parseCargoArtifactPath([]byte("{not-json}\n"), "")
		require.Error(t, err)
		_, err = parseCargoArtifactPath([]byte(""), "missing-bin")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing-bin")
	})

	t.Run("exec_workdir_and_missing_output_errors", func(t *testing.T) {
		tmpDir := t.TempDir()
		stub := createDummyELF(t, tmpDir, "stub", testArchAMD64)
		notADir := filepath.Join(tmpDir, "file.txt")
		require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o644))

		dotWD, err := resolveExecWorkDir(&Manifest{Exec: &ExecConfig{WorkDir: "."}})
		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(dotWD))
		assert.True(t, filepath.IsAbs(filepath.Join(dotWD, "./script.sh")))

		_, err = resolveExecWorkDir(&Manifest{Dir: tmpDir, Exec: &ExecConfig{WorkDir: "missing"}})
		require.Error(t, err)
		_, err = resolveExecWorkDir(&Manifest{Dir: tmpDir, Exec: &ExecConfig{WorkDir: "file.txt"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a directory")

		noopScript := filepath.Join(tmpDir, "noop.sh")
		require.NoError(t, os.WriteFile(noopScript, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755))
		mNoOut := &Manifest{
			Toolchain: ToolchainExec,
			Output:    filepath.Join(tmpDir, "no_out_fat"),
			Stub:      stub,
			Exec:      &ExecConfig{Command: []string{"./noop.sh", execOutputPlaceholder}},
			Variants:  []VariantConfig{{Level: "v1"}},
			Dir:       tmpDir,
		}
		_, err = BuildAndPack(context.Background(), mNoOut, BuildOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not produce output")
	})
}

func TestValidateManifest_CargoControlledShortFlagBypass(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{
		"-p",
		"-pother",
		"-p=other",
		"-m",
		"-m=Cargo.toml",
		"-mCargo.toml",
		"-r",
		"-rfoo",
		"-r=true",
		"-vr",
		"-vp",
		"-vvpsvc-a",
		"-qFfeat",
		"-qr",
		"-F",
		"-Ffeat",
		"-F=feat1,feat2",
		"--config",
		"--config=build.jobs=2",
		"--workspace",
		"--all",
		"--all-targets",
		"--bins",
		"--lib",
		"--tests",
		"--test",
		"--test=unit_integration",
		"--examples",
		"--example",
		"--example=demo",
		"--benches",
		"--bench",
		"--bench=micro",
		"--release",
		"--profile",
		"--profile=dist",
		"--features",
		"--features=simd,avx2",
		"--all-features",
		"--no-default-features",
	} {
		t.Run("root_"+flag, func(t *testing.T) {
			t.Parallel()
			assert.True(t, isCargoControlledFlag(flag))
			m := &Manifest{
				Toolchain:  ToolchainCargo,
				BuildFlags: []string{flag},
				Variants:   []VariantConfig{{Level: "v1"}},
			}
			require.ErrorIs(t, ValidateManifest(m), ErrInvalidManifest)
		})
		t.Run("variant_"+flag, func(t *testing.T) {
			t.Parallel()
			m := &Manifest{
				Toolchain: ToolchainCargo,
				Variants:  []VariantConfig{{Level: "v1", Flags: []string{flag}}},
			}
			require.ErrorIs(t, ValidateManifest(m), ErrInvalidManifest)
		})
	}

	for _, allowed := range []string{
		"--offline",
		"--frozen",
		"-v",
		"-vv",
		"-q",
		"-j4",
		"--jobs=4",
	} {
		t.Run("allowed_"+allowed, func(t *testing.T) {
			t.Parallel()
			assert.False(t, isCargoControlledFlag(allowed))
			m := &Manifest{
				Toolchain:  ToolchainCargo,
				BuildFlags: []string{allowed},
				Variants:   []VariantConfig{{Level: "v1", Flags: []string{allowed}}},
			}
			require.NoError(t, ValidateManifest(m))
		})
	}
}

func TestValidateManifest_CargoPackageBinaryProfileConstraints(t *testing.T) {
	t.Parallel()

	invalidCases := []struct {
		name  string
		cargo *CargoConfig
	}{
		{name: "package_nul", cargo: &CargoConfig{Package: "my\x00pkg"}},
		{name: "binary_nul", cargo: &CargoConfig{Binary: "my\x00bin"}},
		{name: "profile_nul", cargo: &CargoConfig{Profile: "my\x00profile"}},
		{name: "package_leading_dash", cargo: &CargoConfig{Package: "-evil"}},
		{name: "package_whitespace_leading_dash", cargo: &CargoConfig{Package: "  --all-targets"}},
		{name: "binary_leading_dash", cargo: &CargoConfig{Binary: "-evil"}},
		{name: "binary_whitespace_leading_dash", cargo: &CargoConfig{Binary: "\t--bin"}},
		{name: "profile_leading_dash", cargo: &CargoConfig{Profile: "-r"}},
		{name: "profile_whitespace_leading_dash", cargo: &CargoConfig{Profile: "  --release"}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := &Manifest{
				Toolchain: ToolchainCargo,
				Cargo:     tc.cargo,
				Variants:  []VariantConfig{{Level: "v1"}},
			}
			require.ErrorIs(t, ValidateManifest(m), ErrInvalidManifest)
		})
	}

	valid := &Manifest{
		Toolchain: ToolchainCargo,
		Cargo: &CargoConfig{
			Package: "my-workspace-pkg",
			Binary:  "my-bin",
			Profile: "release-lto",
		},
		Variants: []VariantConfig{{Level: "v1"}},
	}
	require.NoError(t, ValidateManifest(valid))
}

func TestCargoExecManifestAndBuilderErrorBranches(t *testing.T) {
	t.Parallel()

	t.Run("manifest_validation_nul_and_unsupported_arch", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, ValidateManifest(nil), ErrInvalidManifest)
		assert.False(t, isSupportedCargoTarget("mips64", "mips64-unknown-linux-gnuabi64"))

		cases := []struct {
			name string
			m    *Manifest
		}{
			{
				name: "cargo_manifest_path_nul",
				m: &Manifest{
					Toolchain: ToolchainCargo,
					Cargo:     &CargoConfig{ManifestPath: "a\x00b"},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "cargo_features_nul",
				m: &Manifest{
					Toolchain: ToolchainCargo,
					Cargo:     &CargoConfig{Features: []string{"ok", "bad\x00"}},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "cargo_build_flags_nul",
				m: &Manifest{
					Toolchain:  ToolchainCargo,
					BuildFlags: []string{"--offline\x00"},
					Variants:   []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "exec_workdir_nul",
				m: &Manifest{
					Toolchain: ToolchainExec,
					Exec:      &ExecConfig{WorkDir: "a\x00b", Command: []string{"tool", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "exec_command_nul",
				m: &Manifest{
					Toolchain: ToolchainExec,
					Exec:      &ExecConfig{Command: []string{"tool\x00", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "exec_build_flags_nul",
				m: &Manifest{
					Toolchain:  ToolchainExec,
					BuildFlags: []string{"flag\x00"},
					Exec:       &ExecConfig{Command: []string{"tool", execOutputPlaceholder}},
					Variants:   []VariantConfig{{Level: "v1"}},
				},
			},
			{
				name: "exec_variant_flags_nul",
				m: &Manifest{
					Toolchain: ToolchainExec,
					Exec:      &ExecConfig{Command: []string{"tool", execOutputPlaceholder}},
					Variants:  []VariantConfig{{Level: "v1", Flags: []string{"x\x00"}}},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				require.ErrorIs(t, ValidateManifest(tc.m), ErrInvalidManifest)
			})
		}
	})

	t.Run("cargo_compile_and_copy_error_branches", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		crateDir := filepath.Join(tmpDir, testRustCrateDir)
		require.NoError(t, os.MkdirAll(crateDir, 0o755))
		tomlPath := filepath.Join(crateDir, "Cargo.toml")
		require.NoError(t, os.WriteFile(tomlPath, []byte("[package]\nname=\"demo\"\n"), 0o644))

		budget := pack.NewMemoryBudget()

		_, err := cargoTargetTriple(&Manifest{TargetArch: "mips64"})
		require.ErrorIs(t, err, ErrUnsupportedArch)

		// Missing Cargo.toml and unsupported arch in compileCargoVariant.
		_, err = compileCargoVariant(
			t.Context(), defaultCargoBinary, &Manifest{Dir: tmpDir, Package: "missing", TargetArch: testArchAMD64},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.Error(t, err)
		_, err = compileCargoVariant(
			t.Context(), defaultCargoBinary, &Manifest{Dir: tmpDir, Package: testRustCrateDir, TargetArch: "mips64"},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, ErrUnsupportedArch)

		// Invalid tier and control byte in buildCargoEncodedRustflags.
		mValid := &Manifest{Dir: tmpDir, Package: testRustCrateDir, TargetArch: testArchAMD64}
		_, err = buildCargoEncodedRustflags(mValid, VariantConfig{Level: "v9"}, testAMD64MuslTriple, "", crateDir, tmpDir, nil)
		require.Error(t, err)
		_, err = buildCargoEncodedRustflags(
			mValid, VariantConfig{Level: "v1", Rustflags: []string{"-C", "opt-level=3\x1f"}},
			testAMD64MuslTriple, "", crateDir, tmpDir, nil,
		)
		require.Error(t, err)

		// Cancelled context on budget acquire and during cmd.Run.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = compileCargoVariant(
			canceledCtx, defaultCargoBinary, mValid, VariantConfig{Level: "v1"}, "",
			filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, context.Canceled)

		slowCargo := filepath.Join(tmpDir, "slow-cargo.sh")
		require.NoError(t, os.WriteFile(slowCargo, []byte("#!/usr/bin/env bash\nexec sleep 5\n"), 0o755))
		runCtx, runCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer runCancel()
		_, err = compileCargoVariant(
			runCtx, slowCargo, mValid, VariantConfig{Level: "v1"}, "",
			filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, context.DeadlineExceeded)

		// Invalid NDJSON, missing artifact source, and non-ELF artifact from fake cargo.
		badJSONCargo := filepath.Join(tmpDir, "bad-json-cargo.sh")
		require.NoError(t, os.WriteFile(badJSONCargo, []byte("#!/usr/bin/env bash\necho '{bad'\n"), 0o755))
		_, err = compileCargoVariant(
			t.Context(), badJSONCargo, mValid, VariantConfig{Level: "v1"}, "",
			filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.Error(t, err)

		missingBin := filepath.Join(tmpDir, "nonexistent-bin")
		missingArtCargo := filepath.Join(tmpDir, "missing-art-cargo.sh")
		artFmt := "#!/usr/bin/env bash\n" +
			"echo '{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"demo\"},\"executable\":\"%s\"}'\n"
		require.NoError(t, os.WriteFile(missingArtCargo, []byte(fmt.Sprintf(artFmt, missingBin)), 0o755))
		_, err = compileCargoVariant(
			t.Context(), missingArtCargo, mValid, VariantConfig{Level: "v1"}, "",
			filepath.Join(tmpDir, "out"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.Error(t, err)

		nonELFSrc := filepath.Join(tmpDir, "not-elf")
		require.NoError(t, os.WriteFile(nonELFSrc, []byte("plain text"), 0o755))
		nonELFCargo := filepath.Join(tmpDir, "non-elf-cargo.sh")
		require.NoError(t, os.WriteFile(nonELFCargo, []byte(fmt.Sprintf(artFmt, nonELFSrc)), 0o755))
		_, err = compileCargoVariant(
			t.Context(), nonELFCargo, &Manifest{Dir: tmpDir, Package: testRustCrateDir, TargetOS: testOSLinux, TargetArch: testArchAMD64},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "out-nonelf"), tmpDir, nil, BuildOptions{}, budget,
		)
		require.Error(t, err)

		// atomicCopyFile error branches (missing src, missing dst dir, dst is existing dir).
		require.Error(t, atomicCopyFile(filepath.Join(tmpDir, "missing"), filepath.Join(tmpDir, "dst"), cargoBinaryMode))
		require.Error(t, atomicCopyFile(nonELFSrc, filepath.Join(tmpDir, "missing-dir", "dst"), cargoBinaryMode))
		existingDir := filepath.Join(tmpDir, "existing-dir")
		require.NoError(t, os.MkdirAll(existingDir, 0o755))
		require.Error(t, atomicCopyFile(nonELFSrc, existingDir, cargoBinaryMode))
		require.ErrorIs(t, atomicCopyFileWithLimit(nonELFSrc, filepath.Join(tmpDir, "too-big"), cargoBinaryMode, 4), format.ErrPayloadTooLarge)

		// rustflagsContainLinker non-codegen / token without '=' and lookupEffectiveEnv precedence.
		assert.False(t, rustflagsContainLinker([]string{"--cfg", "foo", "-C", "prefer-dynamic"}))
		assert.Equal(t, "from-variant", lookupEffectiveEnv(
			[]string{"K=ambient"}, map[string]string{"K": "from-root"}, map[string]string{"K": "from-variant"}, "K",
		))
		assert.Equal(t, "from-root", lookupEffectiveEnv([]string{"K=ambient"}, map[string]string{"K": "from-root"}, nil, "K"))
		assert.Equal(t, tomlPath, func() string {
			p, e := resolveCargoManifestPath(mValid)
			require.NoError(t, e)
			return p
		}())
	})

	t.Run("exec_and_builder_helper_error_branches", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		budget := pack.NewMemoryBudget()

		// resolveExecWorkDir empty Dir defaults to cwd.
		wd, err := resolveExecWorkDir(&Manifest{})
		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(wd))

		// Nil/empty exec config and missing work_dir.
		_, err = compileExecVariant(
			t.Context(), &Manifest{}, VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "o"), nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, ErrInvalidManifest)
		_, err = compileExecVariant(
			t.Context(), &Manifest{Dir: tmpDir, Exec: &ExecConfig{WorkDir: "nope", Command: []string{"true", execOutputPlaceholder}}},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "o"), nil, BuildOptions{}, budget,
		)
		require.Error(t, err)

		// Empty resolved argv[0].
		_, err = compileExecVariant(
			t.Context(), &Manifest{Dir: tmpDir, Exec: &ExecConfig{Command: []string{"{pgo}", execOutputPlaceholder}}},
			VariantConfig{Level: "v1"}, "off", filepath.Join(tmpDir, "o"), nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, ErrInvalidManifest)

		// BuildFlags and v.Flags placeholder expansion + non-ELF output rejection.
		nonELFScript := filepath.Join(tmpDir, "write-nonelf.sh")
		require.NoError(t, os.WriteFile(nonELFScript, []byte("#!/usr/bin/env bash\nprintf 'nope:%s:%s' \"$2\" \"$3\" > \"$1\"\n"), 0o755))
		outNonELF := filepath.Join(tmpDir, "exec-nonelf")
		_, err = compileExecVariant(
			t.Context(),
			&Manifest{
				Dir:        tmpDir,
				TargetOS:   testOSLinux,
				TargetArch: testArchAMD64,
				BuildFlags: []string{"{arch}"},
				Exec:       &ExecConfig{Command: []string{"./write-nonelf.sh", execOutputPlaceholder}},
			},
			VariantConfig{Level: "v1", Flags: []string{"{level}"}}, "", outNonELF, nil, BuildOptions{}, budget,
		)
		require.Error(t, err)
		data, rErr := os.ReadFile(outNonELF)
		require.NoError(t, rErr)
		assert.Equal(t, "nope:amd64:v1", string(data))

		// Cancelled context on budget acquire and during command execution.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = compileExecVariant(
			canceledCtx,
			&Manifest{Dir: tmpDir, Exec: &ExecConfig{Command: []string{"./write-nonelf.sh", execOutputPlaceholder}}},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "canceled"), nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, context.Canceled)

		slowExec := filepath.Join(tmpDir, "slow-exec.sh")
		require.NoError(t, os.WriteFile(slowExec, []byte("#!/usr/bin/env bash\nexec sleep 5\n"), 0o755))
		execCtx, execCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer execCancel()
		_, err = compileExecVariant(
			execCtx,
			&Manifest{Dir: tmpDir, Exec: &ExecConfig{Command: []string{"./slow-exec.sh", execOutputPlaceholder}}},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "timeout"), nil, BuildOptions{}, budget,
		)
		require.ErrorIs(t, err, context.DeadlineExceeded)

		// Unreadable output file (non-root only).
		if os.Geteuid() != 0 {
			unreadableScript := filepath.Join(tmpDir, "write-unreadable.sh")
			unreadableBody := "#!/usr/bin/env bash\nprintf 'data' > \"$1\"\nchmod 000 \"$1\"\n"
			require.NoError(t, os.WriteFile(unreadableScript, []byte(unreadableBody), 0o755))
			_, err = compileExecVariant(
				t.Context(),
				&Manifest{Dir: tmpDir, Exec: &ExecConfig{Command: []string{"./write-unreadable.sh", execOutputPlaceholder}}},
				VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "unreadable"), nil, BuildOptions{}, budget,
			)
			require.Error(t, err)
		}

		// Directory created at {output} is rejected as non-regular.
		dirOutScript := filepath.Join(tmpDir, "mkdir-out.sh")
		require.NoError(t, os.WriteFile(dirOutScript, []byte("#!/usr/bin/env bash\nmkdir -p \"$1\"\n"), 0o755))
		_, err = compileExecVariant(
			t.Context(),
			&Manifest{Dir: tmpDir, Exec: &ExecConfig{Command: []string{"./mkdir-out.sh", execOutputPlaceholder}}},
			VariantConfig{Level: "v1"}, "", filepath.Join(tmpDir, "dir-output"), nil, BuildOptions{}, budget,
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-empty regular file")

		// resolveNonGoVariantPGO default_pgo="off", captureStagedIdentity missing path, and validateNonGoVariantELF invalid ELF.
		pgoVal, err := resolveNonGoVariantPGO(VariantConfig{Level: "v1"}, "OFF", tmpDir)
		require.NoError(t, err)
		assert.Empty(t, pgoVal)
		_, err = captureStagedIdentity(filepath.Join(tmpDir, "missing-identity"))
		require.Error(t, err)
		err = validateNonGoVariantELF("v1", outNonELF, testOSLinux, testArchAMD64, BuildOptions{})
		require.Error(t, err)
	})
}
