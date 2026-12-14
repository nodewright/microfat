// Command coverage merges coverage profiles, partitions test shards, and enforces exact statement coverage.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nodewright/microfat/internal/coveragegate"
)

const (
	defaultThreshold = "95"
	percentScale     = 100
	dirPerm          = 0o750
	outputPerm       = 0o600
)

func main() {
	if err := runWithInput(os.Args[1:], os.Getenv("COVERAGE_THRESHOLD"), os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, threshold string, out io.Writer) error {
	return runWithInput(args, threshold, strings.NewReader(""), out)
}

func runWithInput(args []string, threshold string, in io.Reader, out io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "shard":
			return runShard(args[1:], in, out)
		case "merge-shards":
			return runMergeShards(args[1:], threshold, out)
		}
	}
	return runLegacyMerge(args, threshold, out)
}

func runLegacyMerge(args []string, threshold string, out io.Writer) error {
	const minimumArgs = 2
	if len(args) < minimumArgs {
		return errors.New("usage: coverage OUTPUT PROFILE [PROFILE...]")
	}
	if threshold == "" {
		threshold = defaultThreshold
	}
	profile, err := coveragegate.Merge(args[1:])
	if err != nil {
		return err
	}
	return writeAndCheckCoverage(profile, threshold, []string{args[0]}, out)
}

func writeAndCheckCoverage(profile coveragegate.Profile, threshold string, outPaths []string, out io.Writer) error {
	passed, err := coveragegate.MeetsThreshold(profile.Covered, profile.Total, threshold)
	if err != nil {
		return err
	}
	for _, outPath := range outPaths {
		if err := writeArtifact(outPath, []byte(profile.Text)); err != nil {
			return err
		}
	}
	display := float64(0)
	if profile.Total != 0 {
		display = percentScale * float64(profile.Covered) / float64(profile.Total)
	}
	if _, err := fmt.Fprintf(out, "Exact coverage: %d/%d statements (%.6f%%)\n", profile.Covered, profile.Total, display); err != nil {
		return err
	}
	if !passed {
		return fmt.Errorf("coverage below %s%% (without rounding)", threshold)
	}
	return nil
}

func writeArtifact(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		// #nosec G703 -- operator-selected coverage/JUnit output directory.
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return err
		}
	}
	// #nosec G703 -- operator-selected coverage/JUnit output path.
	return os.WriteFile(path, data, outputPerm)
}

func runShard(args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("coverage shard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	index := flags.Int("index", -1, "0-based shard index")
	total := flags.Int("total", 0, "total shard count")
	if err := flags.Parse(args); err != nil {
		return err
	}
	pkgs := flags.Args()
	if len(pkgs) == 0 {
		scanner := bufio.NewScanner(in)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				pkgs = append(pkgs, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return err
		}
	}
	selected, err := coveragegate.ShardPackages(pkgs, *index, *total)
	if err != nil {
		return err
	}
	for _, pkg := range selected {
		if _, err := fmt.Fprintln(out, pkg); err != nil {
			return err
		}
	}
	return nil
}

func runMergeShards(args []string, envThreshold string, out io.Writer) error {
	flags := flag.NewFlagSet("coverage merge-shards", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "root directory holding downloaded shard artifacts")
	expectShards := flags.Int("expect-shards", 0, "expected number of shards")
	thresholdFlag := flags.String("threshold", "", "minimum coverage percentage")
	outPath := flags.String("out", "", "unified coverage output file")
	defaultOutPath := flags.String("default-out", "", "default profile coverage output file")
	junitOutPath := flags.String("junit-out", "", "merged JUnit XML output file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("merge-shards accepts no positional arguments")
	}
	if *dir == "" || *expectShards < 1 || *outPath == "" || *defaultOutPath == "" || *junitOutPath == "" {
		return errors.New("merge-shards requires --dir, --expect-shards, --out, --default-out, and --junit-out")
	}
	threshold := *thresholdFlag
	if threshold == "" {
		threshold = envThreshold
	}
	if threshold == "" {
		threshold = defaultThreshold
	}
	covPaths, junitPaths, err := coveragegate.CollectShardArtifacts(*dir, *expectShards)
	if err != nil {
		return err
	}
	profile, err := coveragegate.Merge(covPaths)
	if err != nil {
		return err
	}
	junitBytes, err := coveragegate.MergeJUnit(junitPaths)
	if err != nil {
		return err
	}
	if err := writeArtifact(*junitOutPath, junitBytes); err != nil {
		return err
	}
	outPaths := []string{*outPath}
	if *defaultOutPath != *outPath {
		outPaths = append(outPaths, *defaultOutPath)
	}
	return writeAndCheckCoverage(profile, threshold, outPaths, out)
}
