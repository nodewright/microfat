package coveragegate

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	modulePrefix               = "github.com/nodewright/microfat"
	shardArtifactPrefix        = "unit-coverage-shard-"
	shardCoverageFile          = "default.out"
	shardJUnitFile             = "junit.xml"
	weightInternalPack         = 165
	weightCmdMicrofat          = 155
	weightBenchmarksRunner     = 125
	weightInternalReleaseAudit = 120
	weightRuntimeinfoExamples  = 95
	weightInternalReleaseCheck = 95
	weightInternalReleaseSBOM  = 86
	weightBenchmarksCI         = 85
	weightInternalCodec        = 70
	weightP99Investigation     = 60
	weightRuntimeinfoCheck     = 50
	weightInternalBuilder      = 45
	weightInstallRelease       = 33
	weightRuntimeQualify       = 27
	weightInternalSBOM         = 25
	weightInternalCigate       = 18
	weightDefault              = 3
)

var packageWeights = map[string]int{
	"internal/pack":                     weightInternalPack,
	"cmd/microfat":                      weightCmdMicrofat,
	"benchmarks/runner":                 weightBenchmarksRunner,
	"internal/releaseaudit":             weightInternalReleaseAudit,
	"internal/cmd/runtimeinfo-examples": weightRuntimeinfoExamples,
	"internal/releasecheck":             weightInternalReleaseCheck,
	"internal/releasesbom":              weightInternalReleaseSBOM,
	"benchmarks/ci":                     weightBenchmarksCI,
	"internal/codec":                    weightInternalCodec,
	"internal/p99investigation":         weightP99Investigation,
	"internal/runtimeinfocheck":         weightRuntimeinfoCheck,
	"internal/builder":                  weightInternalBuilder,
	"internal/installrelease":           weightInstallRelease,
	"internal/runtimequalify":           weightRuntimeQualify,
	"internal/sbom":                     weightInternalSBOM,
	"internal/cigate":                   weightInternalCigate,
}

func packageWeight(pkg string) int {
	trimmed := strings.TrimPrefix(pkg, modulePrefix)
	trimmed = strings.TrimPrefix(trimmed, "./")
	trimmed = strings.TrimPrefix(trimmed, "/")
	if w, ok := packageWeights[trimmed]; ok {
		return w
	}
	return weightDefault
}

// ShardPackages partitions packages deterministically across total shards using
// longest-processing-time-first bin packing over known package runtime weights.
func ShardPackages(packages []string, index, total int) ([]string, error) {
	if total < 1 {
		return nil, errors.New("shard total must be positive")
	}
	if index < 0 || index >= total {
		return nil, fmt.Errorf("shard index %d out of range [0,%d)", index, total)
	}
	if len(packages) == 0 {
		return nil, errors.New("package list must not be empty")
	}

	type weightedPkg struct {
		name   string
		weight int
	}
	seen := make(map[string]struct{}, len(packages))
	weighted := make([]weightedPkg, 0, len(packages))
	for _, pkg := range packages {
		if strings.TrimSpace(pkg) == "" {
			return nil, errors.New("package path must not be empty")
		}
		if _, dup := seen[pkg]; dup {
			return nil, fmt.Errorf("duplicate package %q", pkg)
		}
		seen[pkg] = struct{}{}
		weighted = append(weighted, weightedPkg{name: pkg, weight: packageWeight(pkg)})
	}

	slices.SortFunc(weighted, func(a, b weightedPkg) int {
		if diff := cmp.Compare(b.weight, a.weight); diff != 0 {
			return diff
		}
		return cmp.Compare(a.name, b.name)
	})

	loads := make([]int, total)
	buckets := make([][]string, total)
	for _, item := range weighted {
		best := 0
		for shard := 1; shard < total; shard++ {
			if loads[shard] < loads[best] {
				best = shard
			}
		}
		buckets[best] = append(buckets[best], item.name)
		loads[best] += item.weight
	}

	selected := buckets[index]
	slices.Sort(selected)
	return selected, nil
}

type xmlTestsuitesInput struct {
	XMLName  xml.Name       `xml:"testsuites"`
	Tests    int            `xml:"tests,attr"`
	Failures int            `xml:"failures,attr"`
	Errors   int            `xml:"errors,attr"`
	Time     float64        `xml:"time,attr"`
	Suites   []xmlSuiteNode `xml:"testsuite"`
}

type xmlTestsuitesOutput struct {
	XMLName  xml.Name       `xml:"testsuites"`
	Tests    int            `xml:"tests,attr"`
	Failures int            `xml:"failures,attr"`
	Errors   int            `xml:"errors,attr"`
	Time     string         `xml:"time,attr"`
	Suites   []xmlSuiteNode `xml:"testsuite"`
}

type xmlSuiteNode struct {
	Attrs []xml.Attr `xml:",any,attr"`
	Inner []byte     `xml:",innerxml"`
}

func suiteNameAttr(attrs []xml.Attr) string {
	for _, attr := range attrs {
		if attr.Name.Local == "name" {
			return attr.Value
		}
	}
	return ""
}

// MergeJUnit combines gotestsum JUnit XML files while summing aggregate totals.
func MergeJUnit(paths []string) ([]byte, error) {
	if len(paths) == 0 {
		return nil, errors.New("empty JUnit input")
	}
	var (
		totalTests    int
		totalFailures int
		totalErrors   int
		totalTime     float64
		suites        []xmlSuiteNode
	)
	for _, path := range paths {
		// #nosec G304 -- caller-selected JUnit XML shard artifacts.
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var doc xmlTestsuitesInput
		if err := xml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		totalTests += doc.Tests
		totalFailures += doc.Failures
		totalErrors += doc.Errors
		totalTime += doc.Time
		suites = append(suites, doc.Suites...)
	}

	slices.SortFunc(suites, func(a, b xmlSuiteNode) int {
		return cmp.Compare(suiteNameAttr(a.Attrs), suiteNameAttr(b.Attrs))
	})

	outDoc := xmlTestsuitesOutput{
		Tests:    totalTests,
		Failures: totalFailures,
		Errors:   totalErrors,
		Time:     fmt.Sprintf("%.6f", totalTime),
		Suites:   suites,
	}
	encoded, err := xml.MarshalIndent(outDoc, "", "\t")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.Write(encoded)
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func parseShardArtifactDir(name string) (shard, attempt int, isShard bool, err error) {
	rest, ok := strings.CutPrefix(name, shardArtifactPrefix)
	if !ok {
		return 0, 0, false, nil
	}
	shardPart, tail, ok := strings.Cut(rest, "-")
	if !ok {
		return 0, 0, true, fmt.Errorf("invalid shard artifact directory %q", name)
	}
	lastDash := strings.LastIndex(tail, "-")
	if lastDash <= 0 || lastDash == len(tail)-1 {
		return 0, 0, true, fmt.Errorf("invalid shard artifact directory %q", name)
	}
	shard, shardErr := strconv.Atoi(shardPart)
	attempt, attemptErr := strconv.Atoi(tail[lastDash+1:])
	if shardErr != nil || attemptErr != nil || shard < 0 || attempt < 1 {
		return 0, 0, true, fmt.Errorf("invalid shard artifact directory %q", name)
	}
	return shard, attempt, true, nil
}

func requireNonEmptyRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("artifact %s must be a non-empty regular file", path)
	}
	return nil
}

// CollectShardArtifacts resolves the latest rerun attempt for each shard 0..expectedShards-1.
func CollectShardArtifacts(rootDir string, expectedShards int) (covPaths, junitPaths []string, err error) {
	if expectedShards < 1 {
		return nil, nil, errors.New("expected shards must be positive")
	}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return nil, nil, err
	}

	type shardSelection struct {
		attempt int
		dir     string
	}
	selected := make(map[int]shardSelection, expectedShards)
	for _, entry := range entries {
		shard, attempt, isShard, parseErr := parseShardArtifactDir(entry.Name())
		if parseErr != nil {
			return nil, nil, parseErr
		}
		if !isShard {
			continue
		}
		if !entry.IsDir() {
			return nil, nil, fmt.Errorf("shard artifact %q must be a directory", entry.Name())
		}
		if shard >= expectedShards {
			return nil, nil, fmt.Errorf("unexpected shard index %d in %q (expected < %d)", shard, entry.Name(), expectedShards)
		}
		prev, exists := selected[shard]
		if !exists || attempt > prev.attempt {
			selected[shard] = shardSelection{attempt: attempt, dir: filepath.Join(rootDir, entry.Name())}
		}
	}

	covPaths = make([]string, expectedShards)
	junitPaths = make([]string, expectedShards)
	for shard := range expectedShards {
		chosen, ok := selected[shard]
		if !ok {
			return nil, nil, fmt.Errorf("missing artifacts for shard %d", shard)
		}
		covPath := filepath.Join(chosen.dir, shardCoverageFile)
		junitPath := filepath.Join(chosen.dir, shardJUnitFile)
		if err := errors.Join(requireNonEmptyRegularFile(covPath), requireNonEmptyRegularFile(junitPath)); err != nil {
			return nil, nil, err
		}
		covPaths[shard] = covPath
		junitPaths[shard] = junitPath
	}
	return covPaths, junitPaths, nil
}
