package builder

import (
	"bufio"
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
)

const (
	defaultCargoBinary       = "cargo"
	cargoEncodedRustflagsEnv = "CARGO_ENCODED_RUSTFLAGS"
	cargoEncodedSep          = "\x1f"
	cargoBinaryMode          = 0o755
)

type cargoMessage struct {
	Reason     string `json:"reason"`
	Executable string `json:"executable"`
	Profile    struct {
		Test bool `json:"test"`
	} `json:"profile"`
	Target struct {
		Name string   `json:"name"`
		Kind []string `json:"kind"`
	} `json:"target"`
}

func resolveCargoBinary(opts BuildOptions) string {
	if opts.CargoBinary != "" {
		return opts.CargoBinary
	}
	if envCargo := os.Getenv("CARGO"); envCargo != "" {
		return envCargo
	}
	return defaultCargoBinary
}

func resolveCargoManifestPath(m *Manifest) (string, error) {
	var raw string
	if m.Cargo != nil && m.Cargo.ManifestPath != "" {
		raw = m.Cargo.ManifestPath
		if !filepath.IsAbs(raw) && m.Dir != "" {
			raw = filepath.Join(m.Dir, raw)
		}
	} else {
		pkgDir := m.Package
		if !filepath.IsAbs(pkgDir) && m.Dir != "" {
			pkgDir = filepath.Join(m.Dir, pkgDir)
		}
		raw = filepath.Join(pkgDir, "Cargo.toml")
	}

	absPath, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolving Cargo.toml path %s: %w", raw, err)
	}
	stat, err := os.Stat(absPath)
	if err != nil {
		return "", fmt.Errorf("locating Cargo.toml %s: %w", absPath, err)
	}
	if stat.IsDir() || !stat.Mode().IsRegular() {
		return "", fmt.Errorf("Cargo.toml path %s is not a regular file", absPath)
	}
	return absPath, nil
}

func cargoTargetTriple(m *Manifest) (string, error) {
	if m.Cargo != nil && m.Cargo.Target != "" {
		return m.Cargo.Target, nil
	}
	switch m.TargetArch {
	case microarch.ArchAMD64:
		return "x86_64-unknown-linux-musl", nil
	case microarch.ArchARM64:
		return "aarch64-unknown-linux-musl", nil
	default:
		return "", fmt.Errorf("%w: unsupported target architecture %q for cargo", ErrUnsupportedArch, m.TargetArch)
	}
}

func compileCargoVariant(
	ctx context.Context,
	cargoBinary string,
	m *Manifest,
	v VariantConfig,
	pgoFlag string,
	outBinary string,
	tmpDir string,
	ambient []string,
	opts BuildOptions,
	budget *pack.MemoryBudget,
) (*StagedArtifactIdentity, error) {
	cargoTomlPath, err := resolveCargoManifestPath(m)
	if err != nil {
		return nil, err
	}
	triple, err := cargoTargetTriple(m)
	if err != nil {
		return nil, err
	}

	workDir := filepath.Dir(cargoTomlPath)
	pgoPath := strings.TrimPrefix(pgoFlag, "-C profile-use=")
	if pgoFlag == "" || pgoFlag == pgoOffValue {
		pgoPath = ""
	}

	encodedRustflags, err := buildCargoEncodedRustflags(m, v, triple, pgoPath, workDir, tmpDir, ambient)
	if err != nil {
		return nil, fmt.Errorf("building cargo rustflags for variant %s: %w", v.Level, err)
	}

	targetDir := filepath.Join(tmpDir, "cargo-target-"+v.Level)
	args := buildCargoArgs(m, v, cargoTomlPath, triple, targetDir)

	releaseBuild, acqErr := budget.Acquire(ctx, defaultGoBuildMemoryBytes)
	if acqErr != nil {
		return nil, acqErr
	}

	// #nosec G204,G702 -- cargoBinary is user-configured or PATH-discovered and args are structured flags.
	cmd := exec.CommandContext(ctx, cargoBinary, args...)
	cmd.Dir = workDir
	cmd.Env = assembleNonGoTargetEnv(ambient, m, v, map[string]string{
		cargoEncodedRustflagsEnv: encodedRustflags,
	})

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	releaseBuild()
	if runErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("compiling cargo variant %s: %w\nCargo stderr:\n%s",
			v.Level, runErr, strings.TrimSpace(stderrBuf.String()))
	}

	wantedBin := ""
	if m.Cargo != nil {
		wantedBin = strings.TrimSpace(m.Cargo.Binary)
	}
	artifactPath, err := parseCargoArtifactPath(stdoutBuf.Bytes(), wantedBin)
	if err != nil {
		return nil, fmt.Errorf("resolving cargo artifact for variant %s: %w", v.Level, err)
	}

	if err := atomicCopyFile(artifactPath, outBinary, cargoBinaryMode); err != nil {
		return nil, fmt.Errorf("staging cargo artifact for variant %s: %w", v.Level, err)
	}

	identity, err := captureStagedIdentity(outBinary)
	if err != nil {
		return nil, fmt.Errorf("capturing identity for variant %s: %w", v.Level, err)
	}

	if err := validateNonGoVariantELF(v.Level, outBinary, m.TargetOS, m.TargetArch, opts); err != nil {
		return nil, err
	}
	return identity, nil
}

func buildCargoArgs(m *Manifest, v VariantConfig, cargoTomlPath, triple, targetDir string) []string {
	args := []string{
		"build",
		"--message-format=json",
		"--manifest-path", cargoTomlPath,
		"--target", triple,
		"--target-dir", targetDir,
	}

	profile := ""
	if m.Cargo != nil {
		profile = strings.TrimSpace(m.Cargo.Profile)
	}
	switch profile {
	case "", "release":
		args = append(args, "--release")
	case "dev":
		// Cargo uses the dev profile when no profile flag is passed.
	default:
		args = append(args, "--profile", profile)
	}

	if m.Cargo == nil || m.Cargo.Locked == nil || *m.Cargo.Locked {
		args = append(args, "--locked")
	}
	if m.Cargo != nil && m.Cargo.NoDefaultFeatures {
		args = append(args, "--no-default-features")
	}
	if m.Cargo != nil && len(m.Cargo.Features) > 0 {
		args = append(args, "--features", strings.Join(m.Cargo.Features, ","))
	}
	if m.Cargo != nil {
		if pkg := strings.TrimSpace(m.Cargo.Package); pkg != "" {
			args = append(args, "--package", pkg)
		}
		if bin := strings.TrimSpace(m.Cargo.Binary); bin != "" {
			args = append(args, "--bin", bin)
		}
	}

	args = append(args, m.BuildFlags...)
	args = append(args, v.Flags...)
	return args
}

func buildCargoEncodedRustflags(
	m *Manifest,
	v VariantConfig,
	triple, pgoPath, workDir, tmpDir string,
	ambient []string,
) (string, error) {
	tierFlags, err := microarch.CanonicalRustflagsForTier(m.TargetArch, v.Level)
	if err != nil {
		return "", err
	}

	flags := make([]string, 0, len(tierFlags)+len(v.Rustflags)+8)
	flags = append(flags, tierFlags...)

	if m.TargetArch != runtime.GOARCH && strings.HasSuffix(triple, "-musl") && !hasExplicitCargoLinker(m, v, triple, ambient) {
		flags = append(flags, "-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld")
	}
	if pgoPath != "" {
		flags = append(flags, "-C", "profile-use="+pgoPath)
	}

	flags = append(flags, "--remap-path-prefix="+workDir+"=/src")
	if tmpDir != "" && tmpDir != workDir {
		flags = append(flags, "--remap-path-prefix="+tmpDir+"=/tmp/microfat-build")
	}
	if cargoHome := lookupEffectiveEnv(ambient, m.Env, v.Env, "CARGO_HOME"); cargoHome != "" {
		flags = append(flags, "--remap-path-prefix="+cargoHome+"=/cargo-home")
	}

	if m.Cargo != nil {
		flags = append(flags, m.Cargo.Rustflags...)
	}
	flags = append(flags, v.Rustflags...)

	for _, f := range flags {
		if strings.ContainsAny(f, "\x00\x1f") {
			return "", fmt.Errorf("rustflag element %q contains forbidden control byte", f)
		}
	}
	return strings.Join(flags, cargoEncodedSep), nil
}

func hasExplicitCargoLinker(m *Manifest, v VariantConfig, triple string, ambient []string) bool {
	upperTriple := strings.ToUpper(strings.ReplaceAll(triple, "-", "_"))
	if lookupEffectiveEnv(ambient, m.Env, v.Env, "CARGO_TARGET_"+upperTriple+"_LINKER") != "" {
		return true
	}

	var allFlags []string
	if m.Cargo != nil {
		allFlags = append(allFlags, m.Cargo.Rustflags...)
	}
	allFlags = append(allFlags, v.Rustflags...)
	return rustflagsContainLinker(allFlags)
}

func rustflagsContainLinker(flags []string) bool {
	expectCodegen := false
	for _, raw := range flags {
		trimmed := strings.TrimSpace(raw)
		var codegen string
		switch {
		case expectCodegen:
			codegen = trimmed
			expectCodegen = false
		case trimmed == "-C" || trimmed == "--codegen":
			expectCodegen = true
			continue
		case strings.HasPrefix(trimmed, "--codegen="):
			codegen = strings.TrimSpace(strings.TrimPrefix(trimmed, "--codegen="))
		case strings.HasPrefix(trimmed, "-C"):
			codegen = strings.TrimSpace(strings.TrimPrefix(trimmed, "-C"))
		default:
			continue
		}
		key, _, hasEq := strings.Cut(codegen, "=")
		if !hasEq {
			continue
		}
		key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "_", "-")
		if key == "linker" || key == "linker-flavor" {
			return true
		}
	}
	return false
}

func lookupEffectiveEnv(ambient []string, rootEnv, variantEnv map[string]string, key string) string {
	if val, ok := variantEnv[key]; ok {
		return val
	}
	if val, ok := rootEnv[key]; ok {
		return val
	}
	val := ""
	for _, entry := range ambient {
		k, v, ok := strings.Cut(entry, "=")
		if ok && k == key {
			val = v
		}
	}
	return val
}

func parseCargoArtifactPath(stdout []byte, wantedBin string) (string, error) {
	var matches []string
	reader := bufio.NewReader(bytes.NewReader(stdout))
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var msg cargoMessage
			if err := json.Unmarshal(trimmed, &msg); err != nil {
				return "", fmt.Errorf("parsing cargo JSON line: %w", err)
			}
			if msg.Reason == "compiler-artifact" &&
				msg.Executable != "" &&
				!msg.Profile.Test &&
				slices.Contains(msg.Target.Kind, "bin") &&
				(wantedBin == "" || msg.Target.Name == wantedBin) {
				if !slices.Contains(matches, msg.Executable) {
					matches = append(matches, msg.Executable)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", fmt.Errorf("reading cargo stdout: %w", readErr)
		}
	}

	switch len(matches) {
	case 0:
		if wantedBin != "" {
			return "", fmt.Errorf("cargo produced no binary artifact matching %q", wantedBin)
		}
		return "", errors.New("cargo produced no binary artifact")
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("cargo produced multiple binary artifacts (%s); set cargo.binary", strings.Join(matches, ", "))
	}
}

func atomicCopyFile(srcPath, dstPath string, mode os.FileMode) error {
	return atomicCopyFileWithLimit(srcPath, dstPath, mode, format.MaxPayloadSize)
}

func atomicCopyFileWithLimit(srcPath, dstPath string, mode os.FileMode, maxBytes int64) error {
	src, err := inputfile.Open(srcPath)
	if err != nil {
		return fmt.Errorf("opening compiled artifact %s: %w", srcPath, err)
	}
	defer func() { _ = src.Close() }()

	tmpFile, err := os.CreateTemp(filepath.Dir(dstPath), ".microfat-stage-*.tmp")
	if err != nil {
		return fmt.Errorf("creating staged artifact temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		_ = tmpFile.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	n, err := io.Copy(tmpFile, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return fmt.Errorf("copying compiled artifact %s to %s: %w", srcPath, dstPath, err)
	}
	if n > maxBytes {
		return fmt.Errorf("compiled artifact %s exceeds max payload size %d: %w", srcPath, maxBytes, format.ErrPayloadTooLarge)
	}
	if err := tmpFile.Chmod(mode); err != nil {
		return fmt.Errorf("chmodding staged artifact %s: %w", dstPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("closing staged artifact %s: %w", dstPath, err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("moving staged artifact %s to %s: %w", tmpPath, dstPath, err)
	}
	cleanup = false
	return nil
}
