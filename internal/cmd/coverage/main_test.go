package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

const (
	subcmdShard       = "shard"
	subcmdMergeShards = "merge-shards"
	shardIndexZero    = "--index=0"
	expectOneShard    = "--expect-shards=1"
)

func TestShardAndMergeShardsSubcommands(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	pkgsIn := "github.com/nodewright/microfat/cmd/microfat\n" +
		"github.com/nodewright/microfat/internal/pack\n" +
		"github.com/nodewright/microfat/internal/version\n"
	require.NoError(t, runWithInput([]string{subcmdShard, shardIndexZero, "--total=2"}, "", strings.NewReader(pkgsIn), &out))
	require.Equal(t, "github.com/nodewright/microfat/internal/pack\n", out.String())

	out.Reset()
	require.NoError(t, run([]string{subcmdShard, "--index=1", "--total=2", "cmd/microfat", "internal/version"}, "", &out))
	require.Equal(t, "internal/version\n", out.String())

	require.Error(t, run([]string{subcmdShard, "--bad"}, "", &out))
	require.Error(t, run([]string{subcmdShard, shardIndexZero, "--total=0"}, "", &out))
	require.Error(t, runWithInput([]string{subcmdShard, shardIndexZero, "--total=1"}, "", strings.NewReader(""), &out))
	require.Error(t, runWithInput([]string{subcmdShard, shardIndexZero, "--total=1"}, "", iotest.ErrReader(errors.New("read failed")), &out))
	require.Error(t, run([]string{subcmdShard, shardIndexZero, "--total=1", "pkg/a"}, "", failingWriter{}))

	root := t.TempDir()
	shardRoot := filepath.Join(root, "artifacts")
	s0 := filepath.Join(shardRoot, "unit-coverage-shard-0-99-1")
	s1 := filepath.Join(shardRoot, "unit-coverage-shard-1-99-1")
	s1Rerun := filepath.Join(shardRoot, "unit-coverage-shard-1-99-2")
	for _, dir := range []string{s0, s1, s1Rerun} {
		require.NoError(t, os.MkdirAll(dir, 0o750))
	}
	require.NoError(t, os.WriteFile(filepath.Join(s0, "default.out"),
		[]byte("mode: atomic\np/a.go:1.1,2.1 50 1\np/b.go:1.1,2.1 50 0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(s1, "default.out"),
		[]byte("mode: atomic\np/b.go:1.1,2.1 50 0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(s1Rerun, "default.out"),
		[]byte("mode: atomic\np/b.go:1.1,2.1 50 1\n"), 0o600))

	const junitTemplate = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<testsuites tests="1" failures="0" errors="0" time="0.5">` +
		`<testsuite name="%s" tests="1" failures="0" time="0.5">` +
		`<testcase classname="%s" name="T" time="0.5"></testcase>` +
		`</testsuite></testsuites>`
	require.NoError(t, os.WriteFile(filepath.Join(s0, "junit.xml"), []byte(strings.ReplaceAll(junitTemplate, "%s", "pkg/a")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(s1, "junit.xml"), []byte(strings.ReplaceAll(junitTemplate, "%s", "pkg/stale")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(s1Rerun, "junit.xml"), []byte(strings.ReplaceAll(junitTemplate, "%s", "pkg/b")), 0o600))

	outCov := filepath.Join(root, "out", "coverage.out")
	outDefault := filepath.Join(root, "out", "default.out")
	outJUnit := filepath.Join(root, "out", "junit-default.xml")

	out.Reset()
	require.NoError(t, run([]string{
		subcmdMergeShards,
		"--dir=" + shardRoot,
		"--expect-shards=2",
		"--threshold=95",
		"--out=" + outCov,
		"--default-out=" + outDefault,
		"--junit-out=" + outJUnit,
	}, "", &out))
	require.Equal(t, "Exact coverage: 100/100 statements (100.000000%)\n", out.String())

	covData, err := os.ReadFile(outCov)
	require.NoError(t, err)
	defData, err := os.ReadFile(outDefault)
	require.NoError(t, err)
	require.Equal(t, string(covData), string(defData))

	junitData, err := os.ReadFile(outJUnit)
	require.NoError(t, err)
	require.Contains(t, string(junitData), "pkg/a")
	require.Contains(t, string(junitData), "pkg/b")
	require.NotContains(t, string(junitData), "pkg/stale")

	require.ErrorContains(t, run([]string{
		subcmdMergeShards, "--dir=" + shardRoot, "--expect-shards=3",
		"--out=" + outCov, "--default-out=" + outDefault, "--junit-out=" + outJUnit,
	}, "", &out), "missing artifacts for shard 2")
	require.Error(t, run([]string{subcmdMergeShards, "--unknown"}, "", &out))
	require.Error(t, run([]string{subcmdMergeShards, "extra"}, "", &out))
	require.Error(t, run([]string{subcmdMergeShards}, "", &out))

	// Below-threshold failure still persists merged coverage and JUnit artifacts.
	lowRoot := filepath.Join(root, "low-shards")
	ls0 := filepath.Join(lowRoot, "unit-coverage-shard-0-1-1")
	require.NoError(t, os.MkdirAll(ls0, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "default.out"),
		[]byte("mode: atomic\np/a.go:1.1,2.1 50 1\np/b.go:1.1,2.1 50 0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "junit.xml"),
		[]byte(strings.ReplaceAll(junitTemplate, "%s", "pkg/low")), 0o600))
	lowCov := filepath.Join(root, "low-out", "coverage.out")
	lowDefault := filepath.Join(root, "low-out", "default.out")
	lowJUnit := filepath.Join(root, "low-out", "junit-default.xml")
	out.Reset()
	require.ErrorContains(t, run([]string{
		subcmdMergeShards, "--dir=" + lowRoot, expectOneShard,
		"--out=" + lowCov, "--default-out=" + lowDefault, "--junit-out=" + lowJUnit,
	}, "95", &out), "below 95%")
	require.FileExists(t, lowCov)
	require.FileExists(t, lowDefault)
	require.FileExists(t, lowJUnit)

	// Invalid profile, invalid JUnit XML, and unwritable output path fail closed.
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "default.out"), []byte("bad profile\n"), 0o600))
	require.Error(t, run([]string{
		subcmdMergeShards, "--dir=" + lowRoot, expectOneShard,
		"--out=" + lowCov, "--default-out=" + lowDefault, "--junit-out=" + lowJUnit,
	}, "", &out))
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "default.out"), []byte("mode: atomic\np/a.go:1.1,2.1 1 1\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "junit.xml"), []byte("<broken"), 0o600))
	require.Error(t, run([]string{
		subcmdMergeShards, "--dir=" + lowRoot, expectOneShard,
		"--out=" + lowCov, "--default-out=" + lowDefault, "--junit-out=" + lowJUnit,
	}, "", &out))
	require.NoError(t, os.WriteFile(filepath.Join(ls0, "junit.xml"),
		[]byte(strings.ReplaceAll(junitTemplate, "%s", "pkg/ok")), 0o600))
	require.Error(t, run([]string{
		subcmdMergeShards, "--dir=" + lowRoot, expectOneShard,
		"--out=" + lowCov, "--default-out=" + lowDefault, "--junit-out=" + filepath.Join(root, "low-out"),
	}, "", &out))
	blockingFile := filepath.Join(root, "blocking-file")
	require.NoError(t, os.WriteFile(blockingFile, []byte("x"), 0o600))
	require.Error(t, run([]string{
		subcmdMergeShards, "--dir=" + lowRoot, expectOneShard,
		"--out=" + lowCov, "--default-out=" + lowDefault, "--junit-out=" + filepath.Join(blockingFile, "nested", "junit.xml"),
	}, "", &out))
}

func TestCoverageCommand(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	input := filepath.Join(root, "input")
	output := filepath.Join(root, "output")
	const content = "mode: atomic\np/a.go:1.1,2.1 95 1\np/a.go:3.1,4.1 5 0\n"
	require.NoError(t, os.WriteFile(input, []byte(content), 0o600))
	args := []string{output, input, input}
	var out bytes.Buffer
	require.NoError(t, run([]string{output, input}, "", &out))
	require.Equal(t, "Exact coverage: 95/100 statements (95.000000%)\n", out.String())
	out.Reset()
	require.NoError(t, run(args, "", &out))
	require.Equal(t, "Exact coverage: 95/100 statements (95.000000%)\n", out.String())
	profile, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, content, string(profile))
	require.ErrorContains(t, run(args, "95.000001", &out), "without rounding")
	require.Error(t, run(args, "invalid", &out))
	require.Error(t, run(nil, "95", &out))
	require.ErrorContains(t, run([]string{output}, "95", &out), "usage: coverage")
	require.Error(t, run([]string{output, input, "missing"}, "95", &out))
	require.Error(t, run([]string{root, input, input}, "95", &out))
	require.Error(t, run(args, "95", failingWriter{}))
	require.NoError(t, os.WriteFile(input, []byte("mode: atomic\np/a.go:1.1,2.1 0 0\n"), 0o600))
	require.ErrorContains(t, run(args, "95", &out), "below")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestMainCommand(t *testing.T) {
	if os.Getenv("MICROFAT_COVERAGE_HELPER") == "1" {
		os.Args = []string{"coverage"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainCommand$")
	cmd.Env = append(os.Environ(), "MICROFAT_COVERAGE_HELPER=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(output), "usage: coverage")
}

func TestMainBelowThresholdSubprocess(t *testing.T) {
	if os.Getenv("MICROFAT_COVERAGE_HELPER") == "below_threshold" {
		outPath := os.Getenv("MICROFAT_COVERAGE_OUT")
		inPath := os.Getenv("MICROFAT_COVERAGE_IN")
		os.Args = []string{"coverage", outPath, inPath, inPath}
		main()
		return
	}
	root := t.TempDir()
	input := filepath.Join(root, "input")
	output := filepath.Join(root, "output.out")
	const content = "mode: atomic\np/a.go:1.1,2.1 50 1\np/a.go:3.1,4.1 50 0\n"
	require.NoError(t, os.WriteFile(input, []byte(content), 0o600))

	cmd := exec.Command(os.Args[0], "-test.run=^TestMainBelowThresholdSubprocess$")
	cmd.Env = append(os.Environ(),
		"MICROFAT_COVERAGE_HELPER=below_threshold",
		"MICROFAT_COVERAGE_OUT="+output,
		"MICROFAT_COVERAGE_IN="+input,
		"COVERAGE_THRESHOLD=95",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	require.Error(t, err, "subcommand must fail with nonzero exit status when coverage is below threshold")

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.Equal(t, 1, exitErr.ExitCode())

	require.Contains(t, stdout.String(), "Exact coverage: 50/100 statements (50.000000%)")
	require.Contains(t, stderr.String(), "coverage below 95% (without rounding)")

	written, readErr := os.ReadFile(output)
	require.NoError(t, readErr, "coverage output artifact must be written even when threshold gate fails")
	require.Contains(t, string(written), "mode: atomic")
	require.Contains(t, string(written), "p/a.go:1.1,2.1 50 1")
	require.Contains(t, string(written), "p/a.go:3.1,4.1 50 0")
}

func TestExplicitThresholdCannotBeOverriddenByEnv(t *testing.T) {
	t.Setenv("COVERAGE_THRESHOLD", "50")
	root := t.TempDir()
	input := filepath.Join(root, "input")
	output := filepath.Join(root, "output")
	const content = "mode: atomic\np/a.go:1.1,2.1 80 1\np/a.go:3.1,4.1 20 0\n"
	require.NoError(t, os.WriteFile(input, []byte(content), 0o600))
	args := []string{output, input, input}

	var out bytes.Buffer
	err := run(args, "95", &out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "coverage below 95% (without rounding)")
}
