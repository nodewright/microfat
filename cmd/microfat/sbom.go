package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/nodewright/microfat/internal/sbom"
	"github.com/nodewright/microfat/internal/version"
	"github.com/spf13/cobra"
)

const sbomFileMode = 0o644

func newSbomCmd() *cobra.Command {
	var (
		rawFormat    string
		outputPath   string
		supplierName string
		supplierURL  string
		appVersion   string
	)

	cmd := &cobra.Command{
		Use:          "sbom <binary> [--format cyclonedx-json|cyclonedx-1.6-json|spdx-json|spdx-2.3-json] [-o <path|->]",
		Short:        "Generate a standalone CycloneDX or SPDX SBOM from a fat binary",
		SilenceUsage: true,
		Long: `Generate a self-validated CycloneDX 1.7 (default) or SPDX 3.0.1 JSON-LD SBOM, or an
opt-in CycloneDX 1.6 / SPDX 2.3 JSON compatibility export, combining outer Rust/Go launcher stub
provenance and embedded Go variant buildinfo without external Node/cdxgen tools.
Set SOURCE_DATE_EPOCH for reproducible SBOM generation timestamps and identifiers.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			formatName, err := normalizeSBOMFormat(rawFormat)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("output") && strings.TrimSpace(outputPath) == "" {
				return errors.New("destination output path (-o <path|->) cannot be empty")
			}
			if cmd.Flags().Changed("supplier") && strings.TrimSpace(supplierName) == "" {
				return errors.New("flag --supplier cannot be empty")
			}
			if cmd.Flags().Changed("supplier-url") {
				if err := validateSBOMSupplierURL(supplierURL); err != nil {
					return err
				}
			}
			var validatedAppVersion string
			if cmd.Flags().Changed("app-version") {
				var vErr error
				validatedAppVersion, vErr = sbom.ValidateAppVersion(appVersion)
				if vErr != nil {
					return fmt.Errorf("flag --app-version: %w", vErr)
				}
			}

			created, err := resolveSBOMCreatedTime()
			if err != nil {
				return err
			}

			var destPath string
			if outputPath != "-" {
				destPath = filepath.Clean(outputPath)
				if fi, sErr := os.Stat(destPath); sErr == nil && fi.IsDir() {
					return fmt.Errorf("destination output path %q is a directory", destPath)
				}
			}

			srcPath := filepath.Clean(args[0])
			f, fileSize, idx, err := openFatBinaryReadOnly(srcPath)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()

			if outputPath != "-" {
				if sameErr := rejectSameInputOutput(f, args[0], destPath); sameErr != nil {
					return sameErr
				}
			}

			bi, err := pack.InspectBuildInfoWithIndex(f, fileSize, idx)
			if err != nil {
				return fmt.Errorf("inspecting fat binary for SBOM: %w", err)
			}

			artifact := buildSBOMArtifact(srcPath, idx, bi)
			commit := version.Commit
			if commit == "none" {
				commit = ""
			}
			meta := sbom.GeneratorMetadata{
				ToolName:     "microfat",
				Version:      version.Version,
				Commit:       commit,
				Created:      created,
				SupplierName: strings.TrimSpace(supplierName),
				SupplierURL:  strings.TrimSpace(supplierURL),
				AppVersion:   validatedAppVersion,
			}

			payload, err := renderBinarySBOM(formatName, artifact, meta)
			if err != nil {
				return err
			}

			if outputPath == "-" {
				if _, wErr := cmd.OutOrStdout().Write(payload); wErr != nil {
					return fmt.Errorf("writing SBOM to stdout: %w", wErr)
				}
				return nil
			}
			if err := writeFileAtomicWithMode(destPath, sbomFileMode, func(tmpFile *os.File) error {
				_, wErr := tmpFile.Write(payload)
				return wErr
			}); err != nil {
				return fmt.Errorf("writing SBOM to %s: %w", destPath, err)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&rawFormat, "format", "f", sbom.FormatCycloneDX,
		"SBOM output format: cyclonedx-json (1.7), cyclonedx-1.6-json, spdx-json (3.0.1), or spdx-2.3-json")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "-",
		"Destination file path or '-' for stdout")
	cmd.Flags().StringVar(&supplierName, "supplier", "",
		"Explicit supplier organization name for the packaged application")
	cmd.Flags().StringVar(&supplierURL, "supplier-url", "",
		"Explicit supplier website URL (http or https) for the packaged application")
	cmd.Flags().StringVar(&appVersion, "app-version", "",
		"Explicit version override for the packaged application and embedded variants")
	return cmd
}

func validateSBOMSupplierURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("flag --supplier-url cannot be empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return fmt.Errorf("invalid --supplier-url %q: whitespace is not allowed in URL", raw)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" {
		return fmt.Errorf("invalid --supplier-url %q: expected an http or https URL with host", raw)
	}
	return nil
}

func renderBinarySBOM(formatName string, artifact sbom.BinaryArtifact, meta sbom.GeneratorMetadata) ([]byte, error) {
	var (
		payload []byte
		err     error
	)
	switch formatName {
	case sbom.FormatCycloneDX:
		payload, err = sbom.GenerateBinaryCycloneDX(artifact, meta)
	case sbom.FormatCycloneDX16:
		payload, err = sbom.GenerateBinaryCycloneDX16(artifact, meta)
	case sbom.FormatSPDX:
		payload, err = sbom.GenerateBinarySPDX(artifact, meta)
	case sbom.FormatSPDX23:
		payload, err = sbom.GenerateBinarySPDX23(artifact, meta)
	default:
		return nil, fmt.Errorf("unsupported SBOM format %q", formatName)
	}
	if err != nil {
		return nil, fmt.Errorf("generating %s SBOM: %w", formatName, err)
	}
	if !bytes.HasSuffix(payload, []byte("\n")) {
		payload = append(payload, '\n')
	}
	return payload, nil
}

func normalizeSBOMFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case sbom.FormatCycloneDX, "cyclonedx":
		return sbom.FormatCycloneDX, nil
	case sbom.FormatCycloneDX16, "cyclonedx-1.6":
		return sbom.FormatCycloneDX16, nil
	case sbom.FormatSPDX, "spdx":
		return sbom.FormatSPDX, nil
	case sbom.FormatSPDX23, "spdx-2.3":
		return sbom.FormatSPDX23, nil
	default:
		return "", fmt.Errorf("unsupported SBOM format %q (expected %s, %s, %s, or %s)",
			raw, sbom.FormatCycloneDX, sbom.FormatCycloneDX16, sbom.FormatSPDX, sbom.FormatSPDX23)
	}
}

func resolveSBOMCreatedTime() (time.Time, error) {
	epoch, err := sourceDateEpoch()
	if err != nil {
		return time.Time{}, err
	}
	if epoch == nil {
		return time.Now().UTC(), nil
	}
	if *epoch < minCreationDateUnix || *epoch > maxCreationDateUnix {
		return time.Time{}, fmt.Errorf("%s epoch %d is outside RFC3339 4-digit UTC year range",
			sourceDateEpochEnv, *epoch)
	}
	return time.Unix(*epoch, 0).UTC(), nil
}

func buildSBOMArtifact(srcPath string, idx *format.Index, bi *pack.BinaryBuildInfo) sbom.BinaryArtifact {
	diag := idx.Diagnostics()
	return sbom.BinaryArtifact{
		FileName:        filepath.Base(srcPath),
		AppName:         idx.AppName,
		TargetOS:        idx.TargetOS,
		TargetArch:      idx.TargetArch,
		ContainerFormat: diag.ContainerFormat,
		BinarySHA256:    bi.BinarySHA256,
		HasDrift:        bi.HasDrift,
		Stub: sbom.StubInventory{
			Engine:       bi.Stub.Engine,
			Impl:         bi.Stub.Impl,
			Profile:      bi.Stub.Profile,
			SHA256:       bi.Stub.SHA256,
			Toolchain:    bi.Stub.Toolchain,
			TargetTriple: bi.Stub.TargetTriple,
			BaselineTier: bi.Stub.BaselineTier,
			CrateVersion: bi.Stub.CrateVersion,
			Commit:       bi.Stub.Commit,
			MainPath:     bi.Stub.MainPath,
			MainModule:   bi.Stub.MainModule,
			MainVersion:  bi.Stub.MainVersion,
			Settings:     bi.Stub.Settings,
			GoDeps:       convertModuleDeps(bi.Stub.GoDeps),
			RustDeps:     convertCrateDeps(bi.Stub.RustDeps),
		},
		Variants: convertVariantBuildInfos(bi.Variants),
	}
}

func convertModuleDeps(in []pack.ModuleDep) []sbom.ModuleDep {
	if len(in) == 0 {
		return nil
	}
	out := make([]sbom.ModuleDep, len(in))
	for i, d := range in {
		out[i] = sbom.ModuleDep{
			Path:        d.Path,
			Version:     d.Version,
			Sum:         d.Sum,
			ReplacePath: d.ReplacePath,
			ReplaceVer:  d.ReplaceVer,
			ReplaceSum:  d.ReplaceSum,
		}
	}
	return out
}

func convertCrateDeps(in []pack.CrateDep) []sbom.CrateDep {
	if len(in) == 0 {
		return nil
	}
	out := make([]sbom.CrateDep, len(in))
	for i, c := range in {
		out[i] = sbom.CrateDep{Name: c.Name, Version: c.Version, Source: c.Source, Kind: c.Kind}
	}
	return out
}

func convertVariantBuildInfos(in []pack.VariantBuildInfo) []sbom.VariantInventory {
	out := make([]sbom.VariantInventory, len(in))
	for i, v := range in {
		vi := sbom.VariantInventory{
			Level:            v.Level,
			SHA256:           v.SHA256,
			UncompressedSize: v.UncompressedSize,
			HasBuildInfo:     v.HasBuildInfo,
			GoVersion:        v.GoVersion,
			MainPath:         v.MainPath,
			MainModule:       v.MainModule,
			MainVersion:      v.MainVersion,
			GOOS:             v.GOOS,
			GOARCH:           v.GOARCH,
			GOAMD64:          v.GOAMD64,
			GOARM64:          v.GOARM64,
			Settings:         v.Settings,
			Deps:             convertModuleDeps(v.Deps),
			HasRustDeps:      v.HasRustDeps,
			RustDeps:         convertCrateDeps(v.RustDeps),
		}
		if v.FDOPackage != nil {
			vi.FDOPackageType = v.FDOPackage.Type
			vi.FDOPackageName = v.FDOPackage.Name
			vi.FDOPackageVersion = v.FDOPackage.Version
		}
		out[i] = vi
	}
	return out
}
