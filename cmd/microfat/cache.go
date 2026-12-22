package main

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"io"

	"github.com/nodewright/microfat/internal/format"
	"github.com/spf13/cobra"
)

func newCacheCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cache",
		Short: "Inspect and garbage-collect cached variant binaries",
		Long:  "Inspect descriptor-bound microfat cache status and safely prune stale, superseded, or oversized cache entries.",
	}
	cmd.AddCommand(newCacheStatusCmd())
	cmd.AddCommand(newCacheGCCmd())
	return cmd
}

func collectIndexVariantDigests(idx *format.Index) []string {
	if idx == nil || len(idx.Variants) == 0 {
		return nil
	}
	digests := make([]string, 0, len(idx.Variants))
	for _, v := range idx.Variants {
		if v.SHA256 != "" {
			digests = append(digests, v.SHA256)
		}
	}
	return digests
}

func writeCLIJSON(out io.Writer, value any, label string) error {
	var buf bytes.Buffer
	if err := json.MarshalWrite(&buf, value, jsontext.WithIndent("  ")); err != nil {
		return fmt.Errorf("encoding %s json: %w", label, err)
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("writing %s json: %w", label, err)
	}
	if _, err := fmt.Fprintln(out); err != nil {
		return fmt.Errorf("writing %s json: %w", label, err)
	}
	return nil
}
