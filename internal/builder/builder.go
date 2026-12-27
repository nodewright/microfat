package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
)

// Common constants for builder orchestration.
const (
	defaultGoBinary           = "go"
	tempDirPattern            = ".microfat-pgo-*"
	pgoOffFlag                = "-pgo=off"
	pgoOffValue               = "off"
	defaultPGOFile            = "default.pgo"
	defaultDirMode            = 0o750
	ownedTmpDirMode           = 0o700
	mebiByte                  = 1024 * 1024
	goBuildMemoryMiB          = 128
	defaultGoBuildMemoryBytes = int64(goBuildMemoryMiB) * mebiByte
	minVariantsForWarmup      = 2
)

// BuildOptions contains configuration parameters for building and packaging PGO variants.
type BuildOptions struct {
	ManifestPath          string
	OutputPath            string
	StubPath              string
	StubProfile           string
	Concurrency           int
	KeepIntermediates     bool
	GoBinary              string
	CargoBinary           string
	SkipELFValidation     bool
	AllowMixedABI         bool
	AllowTierMismatch     bool
	ABIReportCallback     func(report *pack.ArtifactABIReport)
	VerifyOutput          bool
	VerifyReportCallback  func(report *pack.PostPackVerifyReport)
	Profile               string
	Compression           string
	CompressionLevel      string
	VariantCompression    map[string]pack.VariantCompressionOptions
	EnableDict            bool
	DictProfitable        bool
	DictSize              int
	FormatVersion         int
	V3ChunkSize           int
	PruneRedundant        bool
	PruneMinUniqueBlocks  int
	V3PruneReportCallback func(report *pack.V3PruneReport)
	FsVerity              bool
	CreatedUnix           *int64             // Optional creation metadata for Pack; nil retains wall-clock time.
	MemoryBudget          *pack.MemoryBudget // Optional shared memory coordinator; nil uses pack.NewMemoryBudget.
	Stdout                io.Writer
	Stderr                io.Writer
	WarnFunc              pack.WarnFunc
}

// BuildResult contains metadata about the compiled and packaged fat binary.
type BuildResult struct {
	Index             *format.Index
	ABIReport         *pack.ArtifactABIReport
	V3PruneReport     *pack.V3PruneReport
	VerifyReport      *pack.PostPackVerifyReport
	OutputPath        string
	IntermediatesDir  string
	CompiledVariants  map[string]string // level -> temporary binary path
	VariantPGOApplied map[string]string // level -> pgo flag applied
}

func resolveEffectiveCompression(m *Manifest, opts BuildOptions) (profile, compression, level string) {
	var baseProfile, baseAlgo, baseLevel string
	if m != nil && m.Compression != nil {
		baseProfile = m.Compression.Profile
		baseAlgo = m.Compression.Algorithm
		baseLevel = m.Compression.Level
	}
	return codec.MergeCompressionOverrides(
		baseProfile, baseAlgo, baseLevel,
		opts.Profile, opts.Compression, opts.CompressionLevel,
	)
}

func validateBuildOptions(m *Manifest, opts BuildOptions) error {
	if m == nil {
		return ErrInvalidManifest
	}
	if opts.EnableDict && opts.DictProfitable {
		return pack.ErrConflictingDictOptions
	}
	if opts.DictSize < 0 || opts.DictSize > codec.MaxDictSize {
		return fmt.Errorf("invalid dictionary size %d: must be between 1 and %d bytes", opts.DictSize, codec.MaxDictSize)
	}
	if opts.FormatVersion == format.FormatVersion1 {
		return fmt.Errorf("%w: Format v1 was removed in v0.4.0; use Format v2", format.ErrUnsupportedVersion)
	}
	if opts.FormatVersion != 0 && opts.FormatVersion != format.FormatVersion2 && opts.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("%w: got version %d, expected %d or %d",
			format.ErrUnsupportedVersion, opts.FormatVersion, format.FormatVersion2, format.FormatVersion3)
	}
	if err := validatePruneBuildOptions(m, opts); err != nil {
		return err
	}
	if err := validateV3ChunkSizeBuildOptions(m, opts); err != nil {
		return err
	}
	if err := validateFsVerityBuildOptions(m, opts); err != nil {
		return err
	}
	effProfile, effAlgo, effLevel := resolveEffectiveCompression(m, opts)
	if effProfile != "" || effAlgo != "" || effLevel != "" {
		if err := codec.ValidateCompression(effProfile, effAlgo, effLevel); err != nil {
			return fmt.Errorf("invalid compression options: %w", err)
		}
	}
	manifestProfile, manifestAlgo := manifestRootCompression(m)
	for levelKey, vc := range assembleVariantCompression(
		manifestProfile, manifestAlgo, effProfile, effAlgo, m.Variants, opts.VariantCompression,
	) {
		baseAlgo, baseLevel := effAlgo, effLevel
		if vc.ClearInheritedLevel {
			baseLevel = ""
			if algo, inline := codec.ParseCompressionSpec(baseAlgo); inline != "" {
				baseAlgo = algo
			}
		}
		vp, va, vl := codec.MergeCompressionOverrides(
			effProfile, baseAlgo, baseLevel,
			vc.Profile, vc.Compression, vc.Level,
		)
		if err := codec.ValidateCompression(vp, va, vl); err != nil {
			return fmt.Errorf("invalid compression options for variant %s: %w", levelKey, err)
		}
	}
	return nil
}

func validatePruneBuildOptions(m *Manifest, opts BuildOptions) error {
	if opts.PruneMinUniqueBlocks < 0 {
		return fmt.Errorf("invalid --prune-min-unique-blocks %d: must be >= 1", opts.PruneMinUniqueBlocks)
	}
	pruneRedundant := opts.PruneRedundant || m.PruneRedundant
	pruneMinUnique := opts.PruneMinUniqueBlocks
	if pruneMinUnique == 0 {
		pruneMinUnique = m.PruneMinUniqueBlocks
	}
	if pruneMinUnique > 0 && !pruneRedundant {
		return errors.New("--prune-min-unique-blocks requires --prune-redundant")
	}
	effFormat := effectiveFormatVersion(opts.FormatVersion, m.FormatVersion)
	if pruneRedundant && effFormat != format.FormatVersion3 {
		return errors.New("--prune-redundant is only supported with Format v3 (--format-version 3)")
	}
	return nil
}

func validateV3ChunkSizeBuildOptions(m *Manifest, opts BuildOptions) error {
	if opts.V3ChunkSize != 0 &&
		(opts.V3ChunkSize < pack.V3MinAvgChunkSize || opts.V3ChunkSize > pack.V3MaxAvgChunkSize) {
		return fmt.Errorf("invalid --v3-chunk-size %d: must be between %d and %d bytes",
			opts.V3ChunkSize, pack.V3MinAvgChunkSize, pack.V3MaxAvgChunkSize)
	}
	if m.V3ChunkSize != 0 &&
		(m.V3ChunkSize < pack.V3MinAvgChunkSize || m.V3ChunkSize > pack.V3MaxAvgChunkSize) {
		return fmt.Errorf("%w: v3_chunk_size %d must be between %d and %d bytes",
			ErrInvalidManifest, m.V3ChunkSize, pack.V3MinAvgChunkSize, pack.V3MaxAvgChunkSize)
	}
	effFormat := effectiveFormatVersion(opts.FormatVersion, m.FormatVersion)
	if opts.V3ChunkSize != 0 && effFormat != format.FormatVersion3 {
		return errors.New("--v3-chunk-size is only supported with Format v3 (--format-version 3)")
	}
	if opts.V3ChunkSize == 0 && m.V3ChunkSize != 0 && effFormat != format.FormatVersion3 {
		return errors.New("v3_chunk_size is only supported with Format v3 (--format-version 3)")
	}
	return nil
}

func validateFsVerityBuildOptions(m *Manifest, opts BuildOptions) error {
	if !(opts.FsVerity || m.FsVerity) {
		return nil
	}
	effFormat := effectiveFormatVersion(opts.FormatVersion, m.FormatVersion)
	if effFormat != format.FormatVersion3 {
		return errors.New("--fs-verity requires --format-version 3")
	}
	return nil
}

func effectiveFormatVersion(cliVersion, manifestVersion int) int {
	if cliVersion != 0 {
		return cliVersion
	}
	if manifestVersion != 0 {
		return manifestVersion
	}
	return format.FormatVersionCurrent
}

// BuildAndPack orchestrates concurrent compilation of all manifest variants with Profile-Guided
// Optimization flags, then packages the resulting ELF binaries into a self-dispatching fat executable.
func BuildAndPack(ctx context.Context, m *Manifest, opts BuildOptions) (*BuildResult, error) {
	if err := validateBuildOptions(m, opts); err != nil {
		return nil, err
	}

	mOwned := cloneManifest(m)
	if err := ValidateManifest(mOwned); err != nil {
		return nil, err
	}
	m = mOwned

	opts.WarnFunc = resolveSafeWarnFunc(opts)

	finalOutput, stubPath, toolBinary, absOutDir, err := resolveBuildInputs(m, opts)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absOutDir, defaultDirMode); err != nil {
		return nil, fmt.Errorf("creating output directory %s: %w", absOutDir, err)
	}

	tmpDir, err := createOwnedBuildTempDir(absOutDir)
	if err != nil {
		return nil, err
	}
	if !opts.KeepIntermediates {
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()
	}

	appName := m.AppName
	if appName == "" {
		appName = filepath.Base(finalOutput)
	}
	pgoMap, err := resolveAllVariantPGOs(m)
	if err != nil {
		return nil, err
	}

	return buildAndPackageWithStaging(ctx, m, opts, pgoMap, tmpDir, finalOutput, stubPath, toolBinary, appName)
}

func resolveBuildInputs(m *Manifest, opts BuildOptions) (finalOutput, stubPath, toolBinary, absOutDir string, err error) {
	finalOutput = opts.OutputPath
	outputFromManifest := false
	if finalOutput == "" {
		finalOutput = m.Output
		outputFromManifest = true
	}
	if finalOutput == "" {
		return "", "", "", "", errors.New("output destination path must be specified via manifest 'output' or CLI '--output'")
	}
	finalOutput = filepath.Clean(finalOutput)
	if outputFromManifest && !filepath.IsAbs(finalOutput) && m.Dir != "" {
		finalOutput = filepath.Join(m.Dir, finalOutput)
	}

	stubPath, err = ResolveStubWithOptions(ResolveStubOptions{
		CLIStub:         opts.StubPath,
		CLIProfile:      opts.StubProfile,
		ManifestStub:    m.Stub,
		ManifestProfile: m.StubProfile,
		ManifestDir:     m.Dir,
		TargetArch:      m.TargetArch,
		WarnFunc:        opts.WarnFunc,
	})
	if err != nil {
		return "", "", "", "", err
	}

	switch m.Toolchain {
	case ToolchainCargo:
		toolBinary = resolveCargoBinary(opts)
	case ToolchainExec:
		toolBinary = ""
	default:
		toolBinary = opts.GoBinary
		if toolBinary == "" {
			toolBinary = os.Getenv("GO")
		}
		if toolBinary == "" {
			toolBinary = defaultGoBinary
		}
	}

	outDir := filepath.Dir(finalOutput)
	absOutDir, err = filepath.Abs(outDir)
	if err != nil {
		return "", "", "", "", fmt.Errorf("resolving absolute output directory %s: %w", outDir, err)
	}
	return finalOutput, stubPath, toolBinary, absOutDir, nil
}

func buildAndPackageWithStaging(
	ctx context.Context,
	m *Manifest,
	opts BuildOptions,
	pgoMap map[string]string,
	tmpDir, finalOutput, stubPath, goBinary, appName string,
) (*BuildResult, error) {
	var artifactABIReport *pack.ArtifactABIReport
	userCB := opts.ABIReportCallback
	opts.ABIReportCallback = func(report *pack.ArtifactABIReport) {
		artifactABIReport = report
		if userCB != nil {
			userCB(report)
		}
	}

	var pruneReport *pack.V3PruneReport
	userPruneCB := opts.V3PruneReportCallback
	opts.V3PruneReportCallback = func(report *pack.V3PruneReport) {
		pruneReport = report
		if userPruneCB != nil {
			userPruneCB(report)
		}
	}

	var verifyReport *pack.PostPackVerifyReport
	userVerifyCB := opts.VerifyReportCallback
	opts.VerifyReportCallback = func(report *pack.PostPackVerifyReport) {
		verifyReport = report
		if userVerifyCB != nil {
			userVerifyCB(report)
		}
	}

	budget := opts.MemoryBudget
	if budget == nil {
		budget = pack.NewMemoryBudget()
	}

	var streamPacker *pack.V3StreamPacker
	if effectiveFormatVersion(opts.FormatVersion, m.FormatVersion) == format.FormatVersion3 {
		preMapped := make(map[string]string, len(m.Variants))
		for _, v := range m.Variants {
			preMapped[v.Level] = variantOutputPath(tmpDir, m.TargetArch, v.Level)
		}
		streamOpts := assemblePackOptions(m, stubPath, finalOutput, appName, preMapped, opts)
		streamOpts.OwnedVariantDir = tmpDir
		var err error
		streamPacker, err = pack.NewV3StreamPackerWithBudget(streamOpts, budget)
		if err != nil {
			return nil, fmt.Errorf("packaging fat binary: %w", err)
		}
		defer func() {
			_ = streamPacker.Close()
		}()
	}

	compiledMap, identities, err := compileVariantsConcurrently(
		ctx, m, pgoMap, tmpDir, goBinary, opts, budget, streamPacker,
	)
	if err != nil {
		if len(identities) > 0 {
			if idErr := verifyStagedIdentities(identities); errors.Is(idErr, ErrStagedArtifactModified) {
				return nil, idErr
			}
		}
		return nil, err
	}

	if err := verifyStagedIdentities(identities); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var idx *format.Index
	if streamPacker != nil {
		idx, err = streamPacker.Finish(ctx)
	} else {
		packOpts := assemblePackOptions(m, stubPath, finalOutput, appName, compiledMap, opts)
		packOpts.OwnedVariantDir = tmpDir
		idx, err = pack.Pack(packOpts)
	}
	if err != nil {
		return nil, fmt.Errorf("packaging fat binary: %w", err)
	}

	return &BuildResult{
		Index:             idx,
		ABIReport:         artifactABIReport,
		V3PruneReport:     pruneReport,
		VerifyReport:      verifyReport,
		OutputPath:        finalOutput,
		IntermediatesDir:  tmpDir,
		CompiledVariants:  compiledMap,
		VariantPGOApplied: pgoMap,
	}, nil
}

func createOwnedBuildTempDir(absOutDir string) (string, error) {
	canonicalOutDir, err := filepath.EvalSymlinks(absOutDir)
	if err != nil {
		return "", fmt.Errorf("canonicalizing output directory %s: %w", absOutDir, err)
	}

	tmpDir, err := os.MkdirTemp(canonicalOutDir, tempDirPattern)
	if err != nil {
		return "", fmt.Errorf("creating temporary build directory: %w", err)
	}
	// #nosec G302,G703 -- owner-only directory permissions (0o700) for private build staging under newly created canonical dir.
	if err := os.Chmod(tmpDir, ownedTmpDirMode); err != nil {
		// #nosec G703 -- tmpDir is the newly created private temporary directory
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("securing temporary build directory %s: %w", tmpDir, err)
	}
	return tmpDir, nil
}

func resolveAllVariantPGOs(m *Manifest) (map[string]string, error) {
	pkgDir := m.Package
	if !filepath.IsAbs(pkgDir) && m.Dir != "" {
		pkgDir = filepath.Join(m.Dir, pkgDir)
	}

	pgoMap := make(map[string]string, len(m.Variants))
	for _, v := range m.Variants {
		var (
			pgoFlag string
			err     error
		)
		switch m.Toolchain {
		case ToolchainCargo, ToolchainExec:
			var absPath string
			absPath, err = resolveNonGoVariantPGO(v, m.DefaultPGO, m.Dir)
			if err == nil {
				switch {
				case absPath == "":
					pgoFlag = pgoOffValue
				case m.Toolchain == ToolchainCargo:
					pgoFlag = "-C profile-use=" + absPath
				default:
					pgoFlag = absPath
				}
			}
		default:
			pgoFlag, err = resolveVariantPGO(v, m.DefaultPGO, m.Dir, pkgDir)
		}
		if err != nil {
			return nil, err
		}
		pgoMap[v.Level] = pgoFlag
	}
	return pgoMap, nil
}

func resolveNonGoVariantPGO(v VariantConfig, defaultPGO, manifestDir string) (string, error) {
	if v.PGO != "" {
		if strings.EqualFold(v.PGO, pgoOffValue) {
			return "", nil
		}
		return resolveExistingProfilePath(v.PGO, manifestDir, fmt.Sprintf("for variant %s", v.Level))
	}
	if defaultPGO != "" {
		if strings.EqualFold(defaultPGO, pgoOffValue) {
			return "", nil
		}
		return resolveExistingProfilePath(defaultPGO, manifestDir, "(default_pgo)")
	}
	return "", nil
}

func resolveExistingProfilePath(rawPath, manifestDir, label string) (string, error) {
	resolved := rawPath
	if !filepath.IsAbs(resolved) && manifestDir != "" {
		resolved = filepath.Join(manifestDir, resolved)
	}
	stat, err := os.Stat(resolved)
	if err != nil || stat.IsDir() {
		return "", fmt.Errorf("%w %s: %s", ErrProfileNotFound, label, resolved)
	}
	absResolved, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolving PGO profile path %s: %w", label, err)
	}
	return absResolved, nil
}

func resolveVariantPGO(v VariantConfig, defaultPGO, manifestDir, pkgDir string) (string, error) {
	pgoVal := v.PGO
	if strings.EqualFold(pgoVal, "off") {
		return pgoOffFlag, nil
	}

	if pgoVal != "" {
		resolved := pgoVal
		if !filepath.IsAbs(resolved) && manifestDir != "" {
			resolved = filepath.Join(manifestDir, resolved)
		}
		if _, err := os.Stat(resolved); err != nil {
			return "", fmt.Errorf("%w for variant %s: %s", ErrProfileNotFound, v.Level, resolved)
		}
		absResolved, err := filepath.Abs(resolved)
		if err != nil {
			return "", fmt.Errorf("resolving PGO profile path for variant %s: %w", v.Level, err)
		}
		return "-pgo=" + absResolved, nil
	}

	// Fallback to top-level default_pgo
	defVal := defaultPGO
	if strings.EqualFold(defVal, "off") {
		return pgoOffFlag, nil
	}

	if defVal != "" {
		resolved := defVal
		if !filepath.IsAbs(resolved) && manifestDir != "" {
			resolved = filepath.Join(manifestDir, resolved)
		}
		if _, err := os.Stat(resolved); err != nil {
			return "", fmt.Errorf("%w (default_pgo): %s", ErrProfileNotFound, resolved)
		}
		absResolved, err := filepath.Abs(resolved)
		if err != nil {
			return "", fmt.Errorf("resolving default PGO profile path: %w", err)
		}
		return "-pgo=" + absResolved, nil
	}

	// Fallback to default.pgo in package directory
	pkgDefault := filepath.Join(pkgDir, defaultPGOFile)
	if stat, err := os.Stat(pkgDefault); err == nil && !stat.IsDir() {
		absDefault, err := filepath.Abs(pkgDefault)
		if err != nil {
			return "", fmt.Errorf("resolving package default PGO profile path: %w", err)
		}
		return "-pgo=" + absDefault, nil
	}

	return pgoOffFlag, nil
}

func variantOutputPath(tmpDir, targetArch, level string) string {
	return filepath.Join(tmpDir, fmt.Sprintf("bin_%s_%s", targetArch, level))
}

func sortVariantsByMicroarchRank(targetArch string, variants []VariantConfig) []VariantConfig {
	sorted := slices.Clone(variants)
	slices.SortStableFunc(sorted, func(a, b VariantConfig) int {
		if cmp := microarch.Compare(targetArch, a.Level, b.Level); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Level, b.Level)
	})
	return sorted
}

func compileSingleVariant(
	ctx context.Context,
	toolBinary string,
	m *Manifest,
	v VariantConfig,
	pgoFlag string,
	outBinary string,
	tmpDir string,
	ambient []string,
	opts BuildOptions,
	budget *pack.MemoryBudget,
) (*StagedArtifactIdentity, error) {
	switch m.Toolchain {
	case ToolchainCargo:
		return compileCargoVariant(ctx, toolBinary, m, v, pgoFlag, outBinary, tmpDir, ambient, opts, budget)
	case ToolchainExec:
		return compileExecVariant(ctx, m, v, pgoFlag, outBinary, ambient, opts, budget)
	}

	releaseBuild, acqErr := budget.Acquire(ctx, defaultGoBuildMemoryBytes)
	if acqErr != nil {
		return nil, acqErr
	}
	cmd := buildGoCommand(ctx, toolBinary, m, v, pgoFlag, outBinary, ambient)
	out, err := cmd.CombinedOutput()
	releaseBuild()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("compiling variant %s: %w\nGo compiler output:\n%s",
			v.Level, err, strings.TrimSpace(string(out)))
	}

	expected := ExpectedTarget{
		OS:   m.TargetOS,
		Arch: m.TargetArch,
		Tier: v.Level,
	}
	identity, valErr := ValidateArtifactBuildInfo(outBinary, expected)
	if valErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("validating variant %s artifact: %w", v.Level, valErr)
	}
	return identity, nil
}

func compileVariantsConcurrently(
	ctx context.Context,
	m *Manifest,
	pgoMap map[string]string,
	tmpDir string,
	toolBinary string,
	opts BuildOptions,
	budget *pack.MemoryBudget,
	streamPacker *pack.V3StreamPacker,
) (map[string]string, map[string]*StagedArtifactIdentity, error) {
	sortedVariants := sortVariantsByMicroarchRank(m.TargetArch, m.Variants)
	ambient := os.Environ()
	opts.WarnFunc = resolveSafeWarnFunc(opts)

	var (
		mu          sync.Mutex
		firstErr    error
		compiledMap = make(map[string]string, len(sortedVariants))
		identities  = make(map[string]*StagedArtifactIdentity, len(sortedVariants))
		wg          sync.WaitGroup
		ingestWG    sync.WaitGroup
	)

	ctxCancel, cancel := context.WithCancel(ctx)
	defer cancel()

	recordAndStream := func(v VariantConfig, outBinary string, identity *StagedArtifactIdentity, pgoFlag string) {
		mu.Lock()
		compiledMap[v.Level] = outBinary
		identities[v.Level] = identity
		if opts.Stdout != nil {
			_, _ = fmt.Fprintf(opts.Stdout, "  ✔ Compiled %-6s (pgo: %s)\n", v.Level, pgoFlag)
		}
		mu.Unlock()

		if streamPacker != nil {
			ingestWG.Go(func() {
				if addErr := streamPacker.AddVariant(ctxCancel, v.Level, outBinary); addErr != nil {
					mu.Lock()
					if firstErr == nil {
						if ctx.Err() != nil {
							firstErr = ctx.Err()
						} else {
							firstErr = addErr
						}
						cancel()
					}
					mu.Unlock()
				}
			})
		}
	}

	remaining := sortedVariants
	if shouldWarmGoCache(m, len(sortedVariants)) {
		// Warm GOCACHE once using the lowest-ranked baseline variant before fanning out.
		base := sortedVariants[0]
		baseOut := variantOutputPath(tmpDir, m.TargetArch, base.Level)
		basePGO := pgoMap[base.Level]
		baseIdentity, baseErr := compileSingleVariant(
			ctxCancel, toolBinary, m, base, basePGO, baseOut, tmpDir, ambient, opts, budget,
		)
		if baseErr != nil {
			return nil, nil, baseErr
		}
		recordAndStream(base, baseOut, baseIdentity, basePGO)
		if err := ctx.Err(); err != nil {
			ingestWG.Wait()
			return nil, nil, err
		}
		remaining = sortedVariants[1:]
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = pack.EffectiveCPUBudget()
	}
	concurrency = min(max(concurrency, 1), len(remaining))

	type compileTask struct {
		variant VariantConfig
	}

	tasks := make(chan compileTask, len(remaining))
	for _, v := range remaining {
		tasks <- compileTask{variant: v}
	}
	close(tasks)

	setFirstErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			if ctx.Err() != nil {
				firstErr = ctx.Err()
			} else {
				firstErr = err
			}
			cancel()
		}
		mu.Unlock()
	}

	for range concurrency {
		wg.Go(func() {
			for task := range tasks {
				select {
				case <-ctxCancel.Done():
					setFirstErr(ctxCancel.Err())
					return
				default:
				}

				v := task.variant
				outBinary := variantOutputPath(tmpDir, m.TargetArch, v.Level)
				pgoFlag := pgoMap[v.Level]

				identity, compErr := compileSingleVariant(
					ctxCancel, toolBinary, m, v, pgoFlag, outBinary, tmpDir, ambient, opts, budget,
				)
				if compErr != nil {
					setFirstErr(compErr)
					return
				}

				recordAndStream(v, outBinary, identity, pgoFlag)
			}
		})
	}

	wg.Wait()
	ingestWG.Wait()

	if firstErr != nil {
		return compiledMap, identities, firstErr
	}

	if err := ctx.Err(); err != nil {
		return compiledMap, identities, err
	}

	if len(compiledMap) != len(m.Variants) {
		return nil, nil, fmt.Errorf("incomplete build: compiled %d of %d variants", len(compiledMap), len(m.Variants))
	}
	for _, v := range m.Variants {
		if _, ok := compiledMap[v.Level]; !ok {
			return nil, nil, fmt.Errorf("incomplete build: variant %s was not compiled", v.Level)
		}
	}

	return compiledMap, identities, nil
}

func shouldWarmGoCache(m *Manifest, variantCount int) bool {
	return (m.Toolchain == "" || m.Toolchain == ToolchainGo) && variantCount >= minVariantsForWarmup
}

func buildGoCommand(
	ctx context.Context,
	goBinary string,
	m *Manifest,
	v VariantConfig,
	pgoFlag string,
	outBinary string,
	ambient []string,
) *exec.Cmd {
	pkgTarget := m.Package
	workDir := m.Dir

	resolvedPkg := m.Package
	if !filepath.IsAbs(resolvedPkg) && m.Dir != "" {
		resolvedPkg = filepath.Join(m.Dir, resolvedPkg)
	}

	if stat, err := os.Stat(resolvedPkg); err == nil && stat.IsDir() {
		workDir = resolvedPkg
		pkgTarget = "."
	}

	args := []string{"build", "-o", outBinary}

	if pgoFlag != "" {
		args = append(args, pgoFlag)
	}

	if len(m.Tags) > 0 {
		args = append(args, "-tags="+strings.Join(m.Tags, ","))
	}

	args = append(args, m.BuildFlags...)
	args = append(args, v.Flags...)
	args = append(args, pkgTarget)

	// #nosec G204,G702 -- goBinary is user configured or PATH discovered
	cmd := exec.CommandContext(ctx, goBinary, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}

	cmd.Env = assembleTargetEnv(ambient, m, v)
	return cmd
}

func assemblePackOptions(
	m *Manifest,
	stubPath, finalOutput, appName string,
	compiledMap map[string]string,
	opts BuildOptions,
) pack.Options {
	packOpts := pack.DefaultOptions()
	packOpts.StubPath = stubPath
	packOpts.OutputPath = finalOutput
	packOpts.AppName = appName
	packOpts.CreatedUnix = opts.CreatedUnix
	if m.TargetOS != "" {
		packOpts.TargetOS = m.TargetOS
	}
	if m.TargetArch != "" {
		packOpts.TargetArch = m.TargetArch
	}
	packOpts.Variants = compiledMap
	packOpts.SkipELFValidation = opts.SkipELFValidation
	packOpts.AllowMixedABI = opts.AllowMixedABI
	packOpts.AllowTierMismatch = opts.AllowTierMismatch
	packOpts.ABIReportCallback = opts.ABIReportCallback
	packOpts.VerifyOutput = opts.VerifyOutput
	packOpts.VerifyReportCallback = opts.VerifyReportCallback
	if m.FormatVersion != 0 {
		packOpts.FormatVersion = m.FormatVersion
	}
	if opts.FormatVersion != 0 {
		packOpts.FormatVersion = opts.FormatVersion
	}
	applyV3PackOptions(&packOpts, m, opts)
	if opts.Concurrency > 0 {
		packOpts.VariantWorkerLimit = opts.Concurrency
	}

	if m.Compression != nil {
		if m.Compression.EnableDict {
			packOpts.EnableDict = true
		}
		if m.Compression.DictProfitable {
			packOpts.DictProfitable = true
		}
		if m.Compression.DictSize > 0 {
			packOpts.DictSize = m.Compression.DictSize
		}
	}

	effProfile, effCompression, effLevel := resolveEffectiveCompression(m, opts)
	if effProfile != "" {
		packOpts.Profile = effProfile
	}
	if effCompression != "" {
		packOpts.Compression = effCompression
	}
	if effLevel != "" {
		packOpts.CompressionLevel = effLevel
	}
	if opts.EnableDict {
		packOpts.EnableDict = true
		packOpts.DictProfitable = false
	}
	if opts.DictProfitable {
		packOpts.DictProfitable = true
		packOpts.EnableDict = false
	}
	if opts.DictSize > 0 {
		packOpts.DictSize = opts.DictSize
	}

	manifestProfile, manifestAlgo := manifestRootCompression(m)
	packOpts.VariantCompression = assembleVariantCompression(
		manifestProfile, manifestAlgo, effProfile, effCompression, m.Variants, opts.VariantCompression,
	)

	packOpts.WarnFunc = resolveSafeWarnFunc(opts)

	if m.Toolchain == "" || m.Toolchain == ToolchainGo {
		packOpts.VariantValidator = func(level, snapshottedPath string) error {
			expected := ExpectedTarget{
				OS:   m.TargetOS,
				Arch: m.TargetArch,
				Tier: level,
			}
			if _, err := ValidateArtifactBuildInfo(snapshottedPath, expected); err != nil {
				return fmt.Errorf("validating snapshotted variant %s build metadata: %w", level, err)
			}
			return nil
		}
	}

	return packOpts
}

func resolveSafeWarnFunc(opts BuildOptions) pack.WarnFunc {
	fn := opts.WarnFunc
	if fn == nil && opts.Stderr != nil {
		stderr := opts.Stderr
		fn = func(format string, args ...any) {
			var msg string
			if len(args) == 0 {
				msg = format
			} else {
				msg = fmt.Sprintf(format, args...)
			}
			_, _ = fmt.Fprintf(stderr, "[microfat:warn] %s\n", msg)
		}
	}
	return safeWarnFunc(fn)
}

func safeWarnFunc(fn pack.WarnFunc) pack.WarnFunc {
	if fn == nil {
		return nil
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fn(format, args...)
	}
}

func validateNonGoVariantELF(level, path, targetOS, targetArch string, opts BuildOptions) error {
	if opts.SkipELFValidation {
		return nil
	}
	if err := pack.ValidateELFBinary(path, targetOS, targetArch); err != nil {
		return fmt.Errorf("validating variant %s ELF: %w", level, err)
	}
	tierOpts := pack.TierValidationOptions{
		AllowMismatch:         opts.AllowTierMismatch,
		EmitAbsentNoteWarning: false,
		Warn:                  nil,
	}
	if err := pack.ValidateELFVariantTier(level, path, targetArch, tierOpts); err != nil {
		return fmt.Errorf("validating variant %s tier: %w", level, err)
	}
	return nil
}

func captureStagedIdentity(path string) (*StagedArtifactIdentity, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return buildStagedIdentity(path, stat), nil
}

func buildStagedIdentity(path string, stat os.FileInfo) *StagedArtifactIdentity {
	dev, ino, _ := fileDevIno(stat)
	return &StagedArtifactIdentity{
		Path:    path,
		Dev:     dev,
		Ino:     ino,
		Size:    stat.Size(),
		ModTime: stat.ModTime(),
	}
}

func applyV3PackOptions(packOpts *pack.Options, m *Manifest, opts BuildOptions) {
	if opts.V3ChunkSize != 0 {
		packOpts.V3AvgChunkSize = opts.V3ChunkSize
	} else if m.V3ChunkSize != 0 {
		packOpts.V3AvgChunkSize = m.V3ChunkSize
	}
	packOpts.V3PruneRedundant = opts.PruneRedundant || m.PruneRedundant
	if opts.PruneMinUniqueBlocks > 0 {
		packOpts.V3PruneMinUniqueBlocks = opts.PruneMinUniqueBlocks
	} else if m.PruneMinUniqueBlocks > 0 {
		packOpts.V3PruneMinUniqueBlocks = m.PruneMinUniqueBlocks
	}
	packOpts.V3PruneReportCallback = opts.V3PruneReportCallback
	packOpts.FsVerity = opts.FsVerity || m.FsVerity
}

func manifestRootCompression(m *Manifest) (profile, algo string) {
	if m == nil || m.Compression == nil {
		return "", ""
	}
	return m.Compression.Profile, m.Compression.Algorithm
}

func assembleVariantCompression(
	manifestRootProfile, manifestRootAlgo string,
	effRootProfile, effRootAlgo string,
	variants []VariantConfig,
	overrides map[string]pack.VariantCompressionOptions,
) map[string]pack.VariantCompressionOptions {
	merged := make(map[string]pack.VariantCompressionOptions, len(variants)+len(overrides))
	for _, variant := range variants {
		if variant.Compression != nil {
			merged[format.NormalizeVariant(variant.Level)] = pack.VariantCompressionOptions{
				Profile:     variant.Compression.Profile,
				Compression: variant.Compression.Algorithm,
				Level:       variant.Compression.Level,
			}
		}
	}
	for level, override := range overrides {
		level = format.NormalizeVariant(level)
		base := merged[level]
		p := firstNonEmpty(override.Profile, base.Profile)
		a := firstNonEmpty(override.Compression, base.Compression)
		_, baseInline := codec.ParseCompressionSpec(base.Compression)
		_, overrideInline := codec.ParseCompressionSpec(override.Compression)

		l := override.Level
		clearInherited := override.ClearInheritedLevel
		switch {
		case l != "":
			clearInherited = false
		case overrideInline != "":
			l = overrideInline
			clearInherited = false
		default:
			l = base.Level
			if override.Compression != "" && baseInline != "" {
				// Variant previously overrode root level inline; replacing its algorithm must
				// not resurrect the root's separate level onto the new codec.
				clearInherited = true
			}
			if l != "" && (override.Profile != "" || override.Compression != "") {
				prevEff := codec.EffectiveAlgorithm(
					firstNonEmpty(base.Profile, manifestRootProfile),
					firstNonEmpty(base.Compression, manifestRootAlgo),
				)
				newEff := codec.EffectiveAlgorithm(
					firstNonEmpty(p, effRootProfile),
					firstNonEmpty(a, effRootAlgo),
				)
				if newEff != prevEff {
					if c, err := codec.Get(newEff); err != nil || codec.ValidateLevel(c, l) != nil {
						l = ""
						clearInherited = true
					}
				}
			}
		}
		merged[level] = pack.VariantCompressionOptions{
			Profile:             p,
			Compression:         a,
			Level:               l,
			ClearInheritedLevel: clearInherited,
		}
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
