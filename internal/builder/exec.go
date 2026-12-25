package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/pack"
)

const execOutputPlaceholder = "{output}"

func resolveExecWorkDir(m *Manifest) (string, error) {
	workDir := m.Dir
	if m.Exec != nil && m.Exec.WorkDir != "" {
		raw := m.Exec.WorkDir
		if filepath.IsAbs(raw) || m.Dir == "" {
			workDir = filepath.Clean(raw)
		} else {
			workDir = filepath.Join(m.Dir, raw)
		}
	}
	if workDir == "" {
		workDir = "."
	}
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return "", fmt.Errorf("resolving exec work_dir %s: %w", workDir, err)
	}
	stat, err := os.Stat(absWorkDir)
	if err != nil {
		return "", fmt.Errorf("exec work_dir %s: %w", absWorkDir, err)
	}
	if !stat.IsDir() {
		return "", fmt.Errorf("exec work_dir %s is not a directory", absWorkDir)
	}
	return absWorkDir, nil
}

func compileExecVariant(
	ctx context.Context,
	m *Manifest,
	v VariantConfig,
	pgoFlag string,
	outBinary string,
	ambient []string,
	opts BuildOptions,
	budget *pack.MemoryBudget,
) (*StagedArtifactIdentity, error) {
	if m.Exec == nil || len(m.Exec.Command) == 0 {
		return nil, fmt.Errorf("%w: exec.command is empty", ErrInvalidManifest)
	}

	workDir, err := resolveExecWorkDir(m)
	if err != nil {
		return nil, err
	}

	pgoVal := pgoFlag
	if strings.EqualFold(pgoVal, pgoOffValue) {
		pgoVal = ""
	}

	replacer := strings.NewReplacer(
		execOutputPlaceholder, outBinary,
		"{level}", v.Level,
		"{arch}", m.TargetArch,
		"{os}", m.TargetOS,
		"{pgo}", pgoVal,
		"{package}", m.Package,
		"{manifest_dir}", m.Dir,
	)

	argv := make([]string, 0, len(m.Exec.Command)+len(m.BuildFlags)+len(v.Flags))
	for _, arg := range m.Exec.Command {
		argv = append(argv, replacer.Replace(arg))
	}
	for _, arg := range m.BuildFlags {
		argv = append(argv, replacer.Replace(arg))
	}
	for _, arg := range v.Flags {
		argv = append(argv, replacer.Replace(arg))
	}

	if strings.TrimSpace(argv[0]) == "" {
		return nil, fmt.Errorf("%w: resolved exec.command[0] is empty", ErrInvalidManifest)
	}
	if !filepath.IsAbs(argv[0]) && strings.ContainsAny(argv[0], "/"+string(filepath.Separator)) {
		argv[0] = filepath.Join(workDir, argv[0])
	}

	releaseBuild, acqErr := budget.Acquire(ctx, defaultGoBuildMemoryBytes)
	if acqErr != nil {
		return nil, acqErr
	}

	// #nosec G204,G702 -- exec hook command is explicitly configured in the user build manifest without a shell.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = workDir
	cmd.Env = assembleNonGoTargetEnv(ambient, m, v, map[string]string{
		"MICROFAT_BUILD_OUTPUT": outBinary,
		"MICROFAT_BUILD_LEVEL":  v.Level,
		"MICROFAT_BUILD_ARCH":   m.TargetArch,
		"MICROFAT_BUILD_OS":     m.TargetOS,
		"MICROFAT_BUILD_PGO":    pgoVal,
	})

	out, runErr := cmd.CombinedOutput()
	releaseBuild()
	if runErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("executing build hook for variant %s: %w\nHook output:\n%s",
			v.Level, runErr, strings.TrimSpace(string(out)))
	}

	f, stat, err := inputfile.OpenRegularNoFollow(outBinary)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("exec hook did not produce output %s for variant %s: %w", outBinary, v.Level, err)
		case errors.Is(err, inputfile.ErrSymlink):
			return nil, fmt.Errorf("exec hook output %s for variant %s must not be a symlink: %w", outBinary, v.Level, err)
		case errors.Is(err, inputfile.ErrNotRegular):
			return nil, fmt.Errorf("exec hook output %s for variant %s must be a non-empty regular file: %w", outBinary, v.Level, err)
		default:
			return nil, fmt.Errorf("opening exec hook output %s for variant %s: %w", outBinary, v.Level, err)
		}
	}
	_ = f.Close()
	if stat.Size() <= 0 {
		return nil, fmt.Errorf("exec hook output %s for variant %s must be a non-empty regular file", outBinary, v.Level)
	}

	identity := buildStagedIdentity(outBinary, stat)
	if err := validateNonGoVariantELF(v.Level, outBinary, m.TargetOS, m.TargetArch, opts); err != nil {
		return nil, err
	}
	return identity, nil
}
