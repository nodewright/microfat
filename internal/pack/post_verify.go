package pack

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrPostPackVerificationFailed indicates that atomic pre-publication verification rejected a staged fat binary.
var ErrPostPackVerificationFailed = errors.New("post-pack verification failed")

// PostPackVerifyReport captures integrity and BuildInfo/dependency-drift verification results for a staged artifact.
type PostPackVerifyReport struct {
	Results   []VerificationResult `json:"results"`
	BuildInfo *BinaryBuildInfo     `json:"buildinfo"`
}

func finalizeVerifiedOutputFile(tmpFile *os.File, tmpPath string, opts *Options) error {
	if opts == nil {
		return errors.New("output options cannot be nil")
	}
	if opts.VerifyOutput {
		report, verifyErr := verifyStagedArtifact(tmpFile)
		if opts.VerifyReportCallback != nil && report != nil {
			opts.VerifyReportCallback(report)
		}
		if verifyErr != nil {
			return verifyErr
		}
	}
	return finalizeOutputFile(tmpFile, tmpPath, opts.OutputPath, opts.Permissions)
}

func verifyStagedArtifact(f *os.File) (*PostPackVerifyReport, error) {
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("%w: syncing staged artifact: %w", ErrPostPackVerificationFailed, err)
	}
	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat staged artifact: %w", ErrPostPackVerificationFailed, err)
	}
	idx, results, err := VerifyBinary(f, stat.Size())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPostPackVerificationFailed, err)
	}
	for _, r := range results {
		if !r.Valid {
			return &PostPackVerifyReport{Results: results},
				fmt.Errorf("%w: variant %s failed integrity check: %w", ErrPostPackVerificationFailed, r.Level, r.Error)
		}
	}
	buildInfo, err := InspectBuildInfoWithIndex(f, stat.Size(), idx)
	if err != nil {
		return &PostPackVerifyReport{Results: results},
			fmt.Errorf("%w: inspecting buildinfo: %w", ErrPostPackVerificationFailed, err)
	}
	report := &PostPackVerifyReport{
		Results:   results,
		BuildInfo: buildInfo,
	}
	var goCount, rustCount int
	for _, v := range buildInfo.Variants {
		if v.RustDepsError != "" {
			return report, fmt.Errorf("%w: variant %s has unreadable Rust dependency metadata: %s",
				ErrPostPackVerificationFailed, EscapeMetadata(v.Level), EscapeMetadata(v.RustDepsError))
		}
		if v.FDOPackageError != "" {
			return report, fmt.Errorf("%w: variant %s has unreadable FDO packaging metadata: %s",
				ErrPostPackVerificationFailed, EscapeMetadata(v.Level), EscapeMetadata(v.FDOPackageError))
		}
		if v.HasBuildInfo {
			goCount++
		}
		if v.HasRustDeps {
			rustCount++
		}
	}
	if len(buildInfo.Variants) > 1 {
		if goCount > 0 && goCount < len(buildInfo.Variants) {
			return report, fmt.Errorf("%w: asymmetric Go buildinfo across variants (%d of %d have buildinfo)",
				ErrPostPackVerificationFailed, goCount, len(buildInfo.Variants))
		}
		if rustCount > 0 && rustCount < len(buildInfo.Variants) {
			return report, fmt.Errorf("%w: asymmetric Rust dependency metadata across variants (%d of %d have .dep-v0)",
				ErrPostPackVerificationFailed, rustCount, len(buildInfo.Variants))
		}
	}
	if buildInfo.HasDrift {
		return report, fmt.Errorf("%w: cross-variant dependency drift detected (%s)",
			ErrPostPackVerificationFailed, formatPostVerifyDriftSummary(buildInfo.DependencyDrift))
	}
	return report, nil
}

func formatPostVerifyDriftSummary(drift []DependencyDrift) string {
	const maxListed = 5
	limit := min(len(drift), maxListed)
	parts := make([]string, 0, limit+1)
	for i := range limit {
		parts = append(parts, drift[i].Path)
	}
	if len(drift) > limit {
		parts = append(parts, fmt.Sprintf("+%d more", len(drift)-limit))
	}
	return strings.Join(parts, ", ")
}
