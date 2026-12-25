package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nodewright/microfat/internal/pack"
	"github.com/spf13/cobra"
)

func validateDirectPackVariantFlags(cmd *cobra.Command, variantDir string, rawVariants []string, skipELF bool) error {
	dirChanged := cmd.Flags().Changed("variant-dir")
	if dirChanged && strings.TrimSpace(variantDir) == "" {
		return errors.New("flag --variant-dir cannot be empty")
	}
	if dirChanged && len(rawVariants) > 0 {
		return errors.New("flag --variant-dir cannot be combined with --variant")
	}
	if dirChanged && skipELF {
		return errors.New("flag --variant-dir cannot be combined with --skip-elf-validation")
	}
	return nil
}

func resolveDirectPackVariants(
	cmd *cobra.Command,
	variantDir, targetOS, targetArch, stubPath, outputPath string,
	rawVariants []string,
) (map[string]string, error) {
	if variantDir == "" {
		if len(rawVariants) == 0 {
			return nil, errors.New("required flag(s) \"variant\" not set (use --variant-dir or specify --manifest)")
		}
		return parseRawVariants(rawVariants)
	}
	res, err := pack.DiscoverVariants(pack.DiscoverOptions{
		Dir:          variantDir,
		TargetOS:     targetOS,
		TargetArch:   targetArch,
		ExcludePaths: []string{stubPath, outputPath},
	})
	if err != nil {
		return nil, fmt.Errorf("auto-discovering variants in %s: %w", variantDir, err)
	}
	parts := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		parts = append(parts, fmt.Sprintf("%s=%s (%s)", e.Level, e.Path, e.Source))
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Discovered %d variant(s) in %s: %s\n",
		len(res.Entries), variantDir, strings.Join(parts, ", "))
	return res.Variants, nil
}

func parseDirectVariantOverrides(
	rawVariants, rawCompression []string,
	targetArch string,
) (map[string]string, map[string]pack.VariantCompressionOptions, error) {
	variants, err := parseRawVariants(rawVariants)
	if err != nil {
		return nil, nil, err
	}
	vc, err := parseVariantsCompressionForMap(rawCompression, targetArch, variants)
	if err != nil {
		return nil, nil, err
	}
	return variants, vc, nil
}

func parseVariantsCompressionForMap(
	rawCompression []string,
	targetArch string,
	variants map[string]string,
) (map[string]pack.VariantCompressionOptions, error) {
	levels := make([]string, 0, len(variants))
	for level := range variants {
		levels = append(levels, level)
	}
	return parseVariantCompression(rawCompression, targetArch, levels)
}

func printPostPackVerifySummary(out io.Writer, report *pack.PostPackVerifyReport) {
	if report == nil {
		return
	}
	_, _ = fmt.Fprintf(out, "  • Verified: %d variant(s) passed SHA-256 integrity and buildinfo drift checks\n",
		len(report.Results))
}
