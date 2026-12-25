//go:build linux

package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rustTargetsRequiredEnv    = "MICROFAT_RUST_TARGETS"
	rustTargetsRequiredVal    = "required"
	rustFlagOff               = "--offline"
	rustFlagLocked            = "--locked"
	rustFlagManifest          = "--manifest"
	rustFlagTarget            = "--target"
	rustFlagTargetDir         = "--target-dir"
	rustCrateName             = "rust_e2e_app"
	rustDispatchPrefix        = "rust-e2e:ok:dispatch="
	rustExitProbeCode         = 42
	rustExpectedVariants      = 2
	rustFormatV2              = 2
	rustFormatV3              = 3
	rustEpochStr              = "1700000000"
	rustEpochUnix             = int64(1700000000)
	rustTripleAMD64Musl       = "x86_64-unknown-linux-musl"
	rustTripleAMD64Gnu        = "x86_64-unknown-linux-gnu"
	rustTripleARM64Musl       = "aarch64-unknown-linux-musl"
	rustTripleARM64Gnu        = "aarch64-unknown-linux-gnu"
	rustNoteAlign8            = 8
	rustNoteAlign4            = 4
	rustNoteHeaderBytes       = 12
	rustGNUPropertyNoteType   = uint32(5)
	rustExecModeAuto          = "MICROFAT_EXEC_MODE=auto"
	rustExecModeMemfd         = "MICROFAT_EXEC_MODE=memfd"
	rustForceLevelPrefix      = "MICROFAT_FORCE_LEVEL="
	rustCargoEncodedSep       = "\x1f"
	rustCrossTargetARM64Level = "v8.2"
)

func rustHostConfig(t *testing.T) (arch, lowTier, highTier, muslTriple, gnuTriple string) {
	t.Helper()
	switch runtime.GOARCH {
	case archAMD64:
		return archAMD64, "v1", "v3", rustTripleAMD64Musl, rustTripleAMD64Gnu
	case archARM64:
		return archARM64, manifestARM64Base, rustCrossTargetARM64Level, rustTripleARM64Musl, rustTripleARM64Gnu
	default:
		t.Skipf("unsupported host architecture %q for native Rust E2E qualification", runtime.GOARCH)
		return "", "", "", "", ""
	}
}

func resolveRustTargetToolchain(triple string) (string, bool, string) {
	if _, err := exec.LookPath("cargo"); err != nil {
		return "", false, "cargo binary not found in PATH"
	}
	if _, err := exec.LookPath("rustc"); err != nil {
		return "", false, "rustc binary not found in PATH"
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

	lastReason := fmt.Sprintf("rustc target %s unavailable", triple)
	for _, tc := range candidates {
		cmd := exec.Command("rustc", "--print", "target-libdir", rustFlagTarget, triple)
		if tc != "" {
			cmd.Env = setRustTestEnv(os.Environ(), "RUSTUP_TOOLCHAIN", tc)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			lastReason = fmt.Sprintf("rustc target %s unavailable: %s", triple, strings.TrimSpace(string(out)))
			continue
		}
		libdir := strings.TrimSpace(string(out))
		stat, statErr := os.Stat(libdir)
		if statErr == nil && stat.IsDir() {
			return tc, true, ""
		}
		lastReason = fmt.Sprintf("rust target stdlib missing for %s (%s)", triple, libdir)
	}
	return "", false, lastReason
}

func setRustTestEnv(env []string, key, val string) []string {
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

func requireOrSkipRustTarget(t *testing.T, triple string) string {
	t.Helper()
	toolchain, ok, reason := resolveRustTargetToolchain(triple)
	if ok {
		return toolchain
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv(rustTargetsRequiredEnv)), rustTargetsRequiredVal) {
		t.Fatalf("%s=%s: %s", rustTargetsRequiredEnv, rustTargetsRequiredVal, reason)
	}
	t.Skipf("skipping (%s=%s to enforce): %s", rustTargetsRequiredEnv, rustTargetsRequiredVal, reason)
	return ""
}

func writeOfflineRustCrate(t *testing.T, dir, crateName, toolchain string) {
	t.Helper()
	srcDir := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(srcDir, defaultFilePerm))

	cargoToml := fmt.Sprintf(`[package]
name = %q
version = "0.1.0"
edition = "2021"
`, crateName)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargoToml), privateFilePerm))

	mainRS := `use std::env;
use std::process;

fn main() {
    let mut exit_code = 0;
    for arg in env::args().skip(1) {
        if let Some(raw) = arg.strip_prefix("--exit=") {
            exit_code = raw.parse::<i32>().unwrap_or(2);
        }
    }
    let dispatch = env::var("MICROFAT_DISPATCH_MODE").unwrap_or_default();
    println!("rust-e2e:ok:dispatch={}", dispatch);
    if exit_code != 0 {
        process::exit(exit_code);
    }
}
`
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "main.rs"), []byte(mainRS), privateFilePerm))

	cmd := exec.Command("cargo", "generate-lockfile", rustFlagOff)
	cmd.Dir = dir
	if toolchain != "" {
		cmd.Env = setRustTestEnv(os.Environ(), "RUSTUP_TOOLCHAIN", toolchain)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cargo generate-lockfile %s failed: %s", rustFlagOff, string(out))
}

func canonicalTestRustflags(arch, tier string) []string {
	switch arch {
	case archAMD64:
		switch tier {
		case "v1":
			return []string{"-C", "target-cpu=x86-64"}
		case "v3":
			return []string{"-C", "target-cpu=x86-64-v3"}
		}
	case archARM64:
		switch tier {
		case manifestARM64Base:
			return []string{"-C", "target-feature=+neon"}
		case rustCrossTargetARM64Level:
			return []string{"-C", "target-feature=+neon,+lse,+crc,+fp16"}
		}
	}
	return nil
}

func cleanCargoEnv(toolchain, encodedRustflags string, extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra)+rustExpectedVariants+1)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if key == "RUSTFLAGS" ||
			key == "CARGO_ENCODED_RUSTFLAGS" ||
			key == "CARGO_BUILD_RUSTFLAGS" ||
			key == "CARGO_INCREMENTAL" ||
			(toolchain != "" && key == "RUSTUP_TOOLCHAIN") ||
			(strings.HasPrefix(key, "CARGO_TARGET_") && strings.HasSuffix(key, "_RUSTFLAGS")) {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "CARGO_INCREMENTAL=0")
	if toolchain != "" {
		env = append(env, "RUSTUP_TOOLCHAIN="+toolchain)
	}
	if encodedRustflags != "" {
		env = append(env, "CARGO_ENCODED_RUSTFLAGS="+encodedRustflags)
	}
	return append(env, extra...)
}

func buildCargoVariantBinary(t *testing.T, crateDir, triple, targetDir, toolchain string, rustflags []string) string {
	t.Helper()
	cmd := exec.Command("cargo", "build", "--release", rustFlagLocked, rustFlagOff,
		"--manifest-path", filepath.Join(crateDir, "Cargo.toml"),
		rustFlagTarget, triple,
		rustFlagTargetDir, targetDir,
	)
	cmd.Dir = crateDir
	cmd.Env = cleanCargoEnv(toolchain, strings.Join(rustflags, rustCargoEncodedSep))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cargo build (%s) failed: %s", triple, string(out))

	binPath := filepath.Join(targetDir, triple, "release", rustCrateName)
	require.FileExists(t, binPath)
	return binPath
}

func verifyELFLinkage(t *testing.T, binPath string, expectDynamic bool) {
	t.Helper()
	f, err := elf.Open(binPath)
	require.NoError(t, err, "opening ELF %s", binPath)
	defer func() { _ = f.Close() }()

	hasInterp := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			hasInterp = true
			break
		}
	}
	require.Equal(t, expectDynamic, hasInterp, "unexpected PT_INTERP state for %s", binPath)
}

func verifyRustDispatchModes(t *testing.T, fatPath, forceLevel string) {
	t.Helper()

	t.Run("memfd", func(t *testing.T) {
		root := t.TempDir()
		cacheDir := filepath.Join(root, "cache")
		env := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+forceLevel, rustExecModeMemfd, envDebugTrue)

		stdout, stderr, exitCode, err := executeFatBinary(t, fatPath, env)
		require.NoError(t, err, "memfd execution failed (exit %d): %s", exitCode, stderr)
		assert.Equal(t, defaultExitCode, exitCode)
		assert.Contains(t, stdout, rustDispatchPrefix+execModeMemfd)
		assert.Contains(t, stderr, "exec_mode="+execModeMemfd)
		assert.Contains(t, stderr, "selected_variant="+forceLevel)
		_, statErr := os.Stat(cacheDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "memfd mode must not create cache dir")

		exitArg := fmt.Sprintf("--exit=%d", rustExitProbeCode)
		stdoutExit, stderrExit, exitProbeCode, exitErr := executeFatBinary(t, fatPath, env, exitArg)
		require.Error(t, exitErr, "expected non-zero exit code propagation")
		assert.Equal(t, rustExitProbeCode, exitProbeCode, "stderr: %s", stderrExit)
		assert.Contains(t, stdoutExit, rustDispatchPrefix+execModeMemfd)
	})

	t.Run("cache_cold_and_warm", func(t *testing.T) {
		root := t.TempDir()
		cacheDir := filepath.Join(root, "cache")

		// Cold cache: explicit cache mode creates verified entry on disk.
		coldEnv := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+forceLevel, envExecCache, envDebugTrue)
		stdoutCold, stderrCold, coldCode, coldErr := executeFatBinary(t, fatPath, coldEnv)
		require.NoError(t, coldErr, "cold cache execution failed (exit %d): %s", coldCode, stderrCold)
		assert.Equal(t, defaultExitCode, coldCode)
		assert.Contains(t, stdoutCold, rustDispatchPrefix+execModeCache)
		assert.Contains(t, stderrCold, "exec_mode="+execModeCache)

		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "expected exactly 1 cache entry after cold cache run")
		entryPath := filepath.Join(cacheDir, entries[0].Name())
		coldInfo, err := os.Stat(entryPath)
		require.NoError(t, err)

		// Warm cache: cache-first auto-dispatch hits existing verified entry without recreating it.
		warmEnv := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+forceLevel, rustExecModeAuto, envDebugTrue)
		stdoutWarm, stderrWarm, warmCode, warmErr := executeFatBinary(t, fatPath, warmEnv)
		require.NoError(t, warmErr, "warm cache execution failed (exit %d): %s", warmCode, stderrWarm)
		assert.Equal(t, defaultExitCode, warmCode)
		assert.Contains(t, stdoutWarm, rustDispatchPrefix+execModeCache)
		assert.Contains(t, stderrWarm, "exec_mode="+execModeCache)

		warmInfo, err := os.Stat(entryPath)
		require.NoError(t, err)
		assert.True(t, os.SameFile(coldInfo, warmInfo), "warm cache hit must reuse existing inode")
		assert.True(t, coldInfo.ModTime().Equal(warmInfo.ModTime()), "warm cache hit must not rewrite entry")
	})
}

func runCLIWithSeparateStreams(t *testing.T, workDir string, env []string, args ...string) (string, string, error) {
	t.Helper()
	var stdoutBuf, stderrBuf bytes.Buffer
	err := runFixtureCommand(func() *exec.Cmd {
		cmd := exec.Command(cliPath, args...)
		if workDir != "" {
			cmd.Dir = workDir
		}
		if len(env) > 0 {
			cmd.Env = env
		}
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		return cmd
	})
	return stdoutBuf.String(), stderrBuf.String(), err
}

func inspectStubEngineJSON(t *testing.T, fatPath string) (int, string, int) {
	t.Helper()
	out, err := exec.Command(cliPath, "inspect", "--json", fatPath).Output()
	require.NoError(t, err, "inspect --json failed on %s", fatPath)
	var parsed struct {
		Version    int              `json:"version"`
		StubEngine string           `json:"stub_engine"`
		Arch       string           `json:"arch"`
		Variants   []inspectVariant `json:"variants"`
	}
	require.NoError(t, json.Unmarshal(out, &parsed), "unmarshaling inspect JSON: %s", string(out))
	return parsed.Version, parsed.StubEngine, len(parsed.Variants)
}

func TestRustDispatchMatrix_MuslAndGnu(t *testing.T) {
	t.Parallel()
	arch, lowTier, highTier, muslTriple, gnuTriple := rustHostConfig(t)

	type linkageSpec struct {
		name          string
		triple        string
		expectDynamic bool
	}

	linkages := []linkageSpec{
		{name: "musl", triple: muslTriple, expectDynamic: false},
		{name: "gnu", triple: gnuTriple, expectDynamic: true},
	}

	stubs := []struct {
		name       string
		path       string
		wantEngine string
	}{
		{name: launcherMinimalProfile, path: minimalStubPath, wantEngine: format.StubEngineRustMinimal},
		{name: launcherFullProfile, path: stubPath, wantEngine: format.StubEngineRustFull},
	}

	formats := []int{rustFormatV2, rustFormatV3}

	for _, link := range linkages {
		t.Run(link.name, func(t *testing.T) {
			t.Parallel()
			toolchain := requireOrSkipRustTarget(t, link.triple)

			tmpDir := t.TempDir()
			crateDir := filepath.Join(tmpDir, "crate")
			writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)

			lowBin := buildCargoVariantBinary(t, crateDir, link.triple,
				filepath.Join(tmpDir, "target-"+lowTier), toolchain, canonicalTestRustflags(arch, lowTier))
			highBin := buildCargoVariantBinary(t, crateDir, link.triple,
				filepath.Join(tmpDir, "target-"+highTier), toolchain, canonicalTestRustflags(arch, highTier))

			verifyELFLinkage(t, lowBin, link.expectDynamic)
			verifyELFLinkage(t, highBin, link.expectDynamic)

			for _, stub := range stubs {
				for _, fmtVer := range formats {
					caseName := fmt.Sprintf("%s/format_v%d", stub.name, fmtVer)
					t.Run(caseName, func(t *testing.T) {
						fatPath := filepath.Join(tmpDir, fmt.Sprintf("rust_%s_%s_v%d.fat", link.name, stub.name, fmtVer))
						stdout, stderr, packErr := runCLIWithSeparateStreams(t, "", nil,
							inputPackCommand,
							mountArchFlag, arch,
							inputStubFlag, stub.path,
							"--format-version", strconv.Itoa(fmtVer),
							"-v", lowTier+"="+lowBin,
							"-v", highTier+"="+highBin,
							"-o", fatPath,
						)
						require.NoError(t, packErr, "pack failed\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

						verifyFatIntegrity(t, fatPath)
						gotVer, gotEngine, gotVariants := inspectStubEngineJSON(t, fatPath)
						assert.Equal(t, fmtVer, gotVer)
						assert.Equal(t, stub.wantEngine, gotEngine)
						assert.Equal(t, rustExpectedVariants, gotVariants)

						verifyRustDispatchModes(t, fatPath, lowTier)

						if microarch.TierSatisfies(arch, highTier, currentHostLevel) {
							autoEnv := stubInfoProcessEnvironment(filepath.Join(t.TempDir(), "auto-cache"),
								rustExecModeMemfd, envDebugTrue)
							autoOut, autoErrOut, autoCode, autoErr := executeFatBinary(t, fatPath, autoEnv)
							require.NoError(t, autoErr, "auto-tier execution failed (code %d): %s", autoCode, autoErrOut)
							assert.Contains(t, autoOut, rustDispatchPrefix+execModeMemfd)
							assert.Contains(t, autoErrOut, "selected_variant="+highTier)
						}
					})
				}
			}
		})
	}
}

func TestRustManifest_CargoAndExec(t *testing.T) {
	t.Parallel()
	arch, lowTier, highTier, muslTriple, _ := rustHostConfig(t)

	t.Run("cargo_manifest_deterministic_epoch", func(t *testing.T) {
		t.Parallel()
		toolchain := requireOrSkipRustTarget(t, muslTriple)

		buildAndPack := func(root string) ([]byte, string) {
			crateDir := filepath.Join(root, "crate")
			writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)
			fatPath := filepath.Join(root, "cargo_app.fat")
			manifestPath := filepath.Join(root, "microfat.yaml")

			manifestYAML := fmt.Sprintf(`name: rust-cargo-e2e
toolchain: cargo
package: crate
output: %s
stub: %s
target_os: linux
target_arch: %s
cargo:
  target: %s
build_flags:
  - %s
variants:
  - level: %s
  - level: %s
`, fatPath, stubPath, arch, muslTriple, rustFlagOff, lowTier, highTier)
			require.NoError(t, os.WriteFile(manifestPath, []byte(manifestYAML), privateFilePerm))

			env := cleanCargoEnv(toolchain, "", "SOURCE_DATE_EPOCH="+rustEpochStr)
			stdout, stderr, err := runCLIWithSeparateStreams(t, root, env, inputPackCommand, rustFlagManifest, manifestPath)
			require.NoError(t, err, "manifest cargo pack failed\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

			verifyFatIntegrity(t, fatPath)
			idx := inspectCreationEpoch(t, fatPath)
			assert.Equal(t, rustEpochUnix, idx.CreatedUnix)
			assert.Len(t, idx.Variants, rustExpectedVariants)

			data, readErr := os.ReadFile(fatPath)
			require.NoError(t, readErr)
			return data, fatPath
		}

		bytesA, fatA := buildAndPack(t.TempDir())
		bytesB, _ := buildAndPack(t.TempDir())
		assert.Equal(t, sha256.Sum256(bytesA), sha256.Sum256(bytesB),
			"independent SOURCE_DATE_EPOCH cargo manifest builds must yield identical SHA-256")

		verifyRustDispatchModes(t, fatA, lowTier)
	})

	t.Run("exec_manifest_driver", func(t *testing.T) {
		t.Parallel()
		toolchain := requireOrSkipRustTarget(t, muslTriple)

		root := t.TempDir()
		crateDir := filepath.Join(root, "crate")
		writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)

		hookScript := filepath.Join(root, "build-rust.sh")
		var flagCase string
		if arch == archAMD64 {
			flagCase = fmt.Sprintf(`case "$level" in
  %s) rflags="-C target-cpu=x86-64" ;;
  %s) rflags="-C target-cpu=x86-64-v3" ;;
  *) echo "unexpected level: $level" >&2; exit 1 ;;
esac`, lowTier, highTier)
		} else {
			flagCase = fmt.Sprintf(`case "$level" in
  %s) rflags="-C target-feature=+neon" ;;
  %s) rflags="-C target-feature=+neon,+lse,+crc,+fp16" ;;
  *) echo "unexpected level: $level" >&2; exit 1 ;;
esac`, lowTier, highTier)
		}

		scriptBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
out="$1"
level="$2"
if [ "$out" != "$MICROFAT_BUILD_OUTPUT" ]; then
  echo "MICROFAT_BUILD_OUTPUT mismatch" >&2
  exit 1
fi
%s
tdir="target-${level}"
RUSTFLAGS="$rflags" CARGO_INCREMENTAL=0 cargo build --release %s %s \
  --manifest-path crate/Cargo.toml %s %s %s "$tdir"
cp "$tdir/%s/release/%s" "$out"
`, flagCase, rustFlagLocked, rustFlagOff, rustFlagTarget, muslTriple, rustFlagTargetDir, muslTriple, rustCrateName)
		require.NoError(t, os.WriteFile(hookScript, []byte(scriptBody), defaultFilePerm))

		fatOut := filepath.Join(root, "exec_app.fat")
		manifestPath := filepath.Join(root, "exec_manifest.yaml")
		manifestYAML := fmt.Sprintf(`name: rust-exec-e2e
toolchain: exec
package: crate
output: %s
stub: %s
target_os: linux
target_arch: %s
exec:
  work_dir: "."
  command: ["./build-rust.sh", "{output}", "{level}"]
variants:
  - level: %s
  - level: %s
`, fatOut, stubPath, arch, lowTier, highTier)
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestYAML), privateFilePerm))

		env := cleanCargoEnv(toolchain, "")
		stdout, stderr, err := runCLIWithSeparateStreams(t, root, env, inputPackCommand, rustFlagManifest, manifestPath)
		require.NoError(t, err, "manifest exec pack failed\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

		verifyFatIntegrity(t, fatOut)
		verifyRustDispatchModes(t, fatOut, lowTier)
	})
}

func elfHasGNUPropertyNote(t *testing.T, binPath string) bool {
	t.Helper()
	f, err := elf.Open(binPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	raw, err := os.Open(binPath)
	require.NoError(t, err)
	defer func() { _ = raw.Close() }()

	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 {
			continue
		}
		buf := make([]byte, p.Filesz)
		_, readErr := raw.ReadAt(buf, int64(p.Off))
		require.NoError(t, readErr)

		for off := uint64(0); off+rustNoteHeaderBytes <= uint64(len(buf)); {
			namesz := uint64(f.ByteOrder.Uint32(buf[off : off+4]))
			descsz := uint64(f.ByteOrder.Uint32(buf[off+4 : off+8]))
			nType := f.ByteOrder.Uint32(buf[off+8 : off+12])
			align := uint64(rustNoteAlign4)
			if p.Align == rustNoteAlign8 {
				align = rustNoteAlign8
			}
			alignUp := func(v uint64) uint64 {
				return (v + align - 1) &^ (align - 1)
			}
			nameStart := off + rustNoteHeaderBytes
			nameStep := alignUp(namesz)
			if p.Align == rustNoteAlign8 {
				nameStep = alignUp(rustNoteHeaderBytes+namesz) - rustNoteHeaderBytes
			}
			descStart := nameStart + nameStep
			descStep := alignUp(descsz)
			if descStart+descsz > uint64(len(buf)) {
				break
			}
			owner := strings.TrimRight(string(buf[nameStart:nameStart+namesz]), "\x00")
			if owner == "GNU" && nType == rustGNUPropertyNoteType {
				return true
			}
			off = descStart + descStep
		}
	}
	return false
}

func TestRustGNUProperty_TierMismatchAndOverride(t *testing.T) {
	t.Parallel()
	if runtime.GOARCH != archAMD64 {
		t.Skipf("NT_GNU_PROPERTY_TYPE_0 x86 ISA tier check is amd64-gated (host=%s)", runtime.GOARCH)
	}
	toolchain := requireOrSkipRustTarget(t, rustTripleAMD64Gnu)
	if _, err := exec.LookPath("ld.bfd"); err != nil {
		t.Skip("skipping NT_GNU_PROPERTY_TYPE_0 ld.bfd mismatch test: ld.bfd not found in PATH")
	}

	tmpDir := t.TempDir()
	crateDir := filepath.Join(tmpDir, "crate")
	writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)

	v3Flags := []string{
		"-C", "target-cpu=x86-64-v3",
		"-C", "link-arg=-fuse-ld=bfd",
		"-C", "link-arg=-Wl,-z,x86-64-v3",
	}
	v3Bin := buildCargoVariantBinary(t, crateDir, rustTripleAMD64Gnu, filepath.Join(tmpDir, "target-v3"), toolchain, v3Flags)
	require.True(t, elfHasGNUPropertyNote(t, v3Bin), "expected ld.bfd -Wl,-z,x86-64-v3 binary to contain NT_GNU_PROPERTY_TYPE_0")

	fatFailOut := filepath.Join(tmpDir, "fail_mismatch.fat")
	stdoutFail, stderrFail, failErr := runCLIWithSeparateStreams(t, "", nil,
		inputPackCommand,
		mountArchFlag, archAMD64,
		inputStubFlag, stubPath,
		"-v", "v1="+v3Bin,
		"-o", fatFailOut,
	)
	require.Error(t, failErr, "packing x86-64-v3 ELF into v1 slot must fail closed")
	combinedFail := stdoutFail + "\n" + stderrFail
	assert.Contains(t, combinedFail, "NT_GNU_PROPERTY_TYPE_0")
	assert.Contains(t, combinedFail, "x86-64 v3")
	_, statErr := os.Stat(fatFailOut)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "failed pack must not leave output file")

	fatOverrideOut := filepath.Join(tmpDir, "override_mismatch.fat")
	stdoutOK, stderrOK, okErr := runCLIWithSeparateStreams(t, "", nil,
		inputPackCommand,
		mountArchFlag, archAMD64,
		inputStubFlag, stubPath,
		"-v", "v1="+v3Bin,
		"-o", fatOverrideOut,
		"--allow-tier-mismatch",
	)
	require.NoError(t, okErr, "pack with --allow-tier-mismatch failed\nstdout:\n%s\nstderr:\n%s", stdoutOK, stderrOK)
	assert.Contains(t, stderrOK, "[OVERRIDDEN]")
	verifyFatIntegrity(t, fatOverrideOut)
}

func TestRustOriginRPathWarning(t *testing.T) {
	t.Parallel()
	arch, lowTier, _, _, gnuTriple := rustHostConfig(t)
	toolchain := requireOrSkipRustTarget(t, gnuTriple)

	tmpDir := t.TempDir()
	crateDir := filepath.Join(tmpDir, "crate")
	writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)

	flags := append(canonicalTestRustflags(arch, lowTier), "-C", "link-arg=-Wl,-rpath,$ORIGIN/lib")
	originBin := buildCargoVariantBinary(t, crateDir, gnuTriple, filepath.Join(tmpDir, "target-origin"), toolchain, flags)

	ef, err := elf.Open(originBin)
	require.NoError(t, err)
	rpaths, _ := ef.DynString(elf.DT_RPATH)
	runpaths, _ := ef.DynString(elf.DT_RUNPATH)
	_ = ef.Close()
	combinedPaths := strings.Join(append(rpaths, runpaths...), ":")
	require.Contains(t, combinedPaths, "$ORIGIN/lib", "expected compiled Rust ELF to declare $ORIGIN/lib RPATH/RUNPATH")

	fatOut := filepath.Join(tmpDir, "origin_warn.fat")
	stdout, stderr, packErr := runCLIWithSeparateStreams(t, "", nil,
		inputPackCommand,
		mountArchFlag, arch,
		inputStubFlag, stubPath,
		"-v", lowTier+"="+originBin,
		"-o", fatOut,
	)
	require.NoError(t, packErr, "pack with $ORIGIN RPATH should warn without failing\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

	assert.Contains(t, stdout, "Declared ABI Requirements:")
	assert.Contains(t, stdout, "[!] Warning:")
	assert.Contains(t, stdout, "$ORIGIN")
	assert.Contains(t, stderr, "[microfat:warn]")
	assert.Contains(t, stderr, "$ORIGIN")
	verifyFatIntegrity(t, fatOut)
}

func TestRustCrossArchARM64MuslManifest(t *testing.T) {
	t.Parallel()
	toolchain := requireOrSkipRustTarget(t, rustTripleARM64Musl)

	tmpDir := t.TempDir()
	armStub := filepath.Join(tmpDir, "arm64-minimal-stub")
	require.NoError(t, buildStubForArch(archARM64, launcherMinimalProfile, armStub))

	crateDir := filepath.Join(tmpDir, "crate")
	writeOfflineRustCrate(t, crateDir, rustCrateName, toolchain)

	fatOut := filepath.Join(tmpDir, "arm64_cross.fat")
	manifestPath := filepath.Join(tmpDir, "arm64_manifest.yaml")
	manifestYAML := fmt.Sprintf(`name: rust-arm64-cross
toolchain: cargo
package: crate
output: %s
stub: %s
target_os: linux
target_arch: arm64
cargo:
  target: %s
build_flags:
  - %s
variants:
  - level: %s
  - level: %s
`, fatOut, armStub, rustTripleARM64Musl, rustFlagOff, manifestARM64Base, rustCrossTargetARM64Level)
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestYAML), privateFilePerm))

	env := cleanCargoEnv(toolchain, "")
	stdout, stderr, err := runCLIWithSeparateStreams(t, tmpDir, env, inputPackCommand, rustFlagManifest, manifestPath)
	require.NoError(t, err, "cross-arch arm64 cargo manifest pack failed\nstdout:\n%s\nstderr:\n%s", stdout, stderr)

	verifyFatIntegrity(t, fatOut)
	out, inspectErr := exec.Command(cliPath, "inspect", "--json", fatOut).Output()
	require.NoError(t, inspectErr)
	var inspected struct {
		Arch       string           `json:"arch"`
		StubEngine string           `json:"stub_engine"`
		Variants   []inspectVariant `json:"variants"`
	}
	require.NoError(t, json.Unmarshal(out, &inspected))
	assert.Equal(t, archARM64, inspected.Arch)
	assert.Equal(t, format.StubEngineRustMinimal, inspected.StubEngine)
	require.Len(t, inspected.Variants, rustExpectedVariants)
	assert.Equal(t, manifestARM64Base, inspected.Variants[0].Level)
	assert.Equal(t, rustCrossTargetARM64Level, inspected.Variants[1].Level)
}
