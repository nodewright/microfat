package coveragegate

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShardPackagesCoversUniverseDisjointly(t *testing.T) {
	t.Parallel()
	universe := []string{
		"github.com/nodewright/microfat",
		"github.com/nodewright/microfat/cmd/microfat",
		"github.com/nodewright/microfat/cmd/microfat-install",
		"github.com/nodewright/microfat/internal/pack",
		"github.com/nodewright/microfat/internal/releasecheck",
		"github.com/nodewright/microfat/benchmarks/runner",
		"github.com/nodewright/microfat/internal/releaseaudit",
		"github.com/nodewright/microfat/benchmarks/ci",
		"github.com/nodewright/microfat/internal/releasesbom",
		"github.com/nodewright/microfat/internal/cmd/runtimeinfo-examples",
		"github.com/nodewright/microfat/internal/p99investigation",
		"github.com/nodewright/microfat/internal/codec",
		"github.com/nodewright/microfat/internal/runtimequalify",
		"github.com/nodewright/microfat/internal/builder",
		"github.com/nodewright/microfat/internal/sbom",
		"github.com/nodewright/microfat/internal/runtimeinfocheck",
		"github.com/nodewright/microfat/internal/cigate",
		"github.com/nodewright/microfat/internal/format",
		"github.com/nodewright/microfat/internal/cache",
		"github.com/nodewright/microfat/internal/version",
		"github.com/nodewright/microfat/tests/e2e/testdata/mount_runner",
	}

	for _, total := range []int{1, 2, 3, 4} {
		seen := make(map[string]int, len(universe))
		var union []string
		heavyShards := make(map[string]int)
		for idx := range total {
			part, err := ShardPackages(universe, idx, total)
			require.NoError(t, err)
			require.True(t, slices.IsSorted(part))
			for _, pkg := range part {
				seen[pkg]++
				union = append(union, pkg)
				heavyShards[pkg] = idx
			}
		}
		if total == 3 {
			heavy := []string{
				"github.com/nodewright/microfat/benchmarks/runner",
				"github.com/nodewright/microfat/internal/pack",
				"github.com/nodewright/microfat/cmd/microfat",
			}
			distinct := make(map[int]string, len(heavy))
			for _, pkg := range heavy {
				shardIdx := heavyShards[pkg]
				require.NotContains(t, distinct, shardIdx,
					"heaviest packages must live on separate shards (%s collides with %s on shard %d)",
					pkg, distinct[shardIdx], shardIdx)
				distinct[shardIdx] = pkg
			}
		}
		slices.Sort(union)
		want := slices.Clone(universe)
		slices.Sort(want)
		require.Equal(t, want, union)
		for pkg, count := range seen {
			require.Equal(t, 1, count, "package %s appeared %d times", pkg, count)
		}
	}
}

func TestShardPackagesValidationErrors(t *testing.T) {
	t.Parallel()
	const samplePkg = "cmd/microfat"
	_, err := ShardPackages([]string{samplePkg}, 0, 0)
	require.Error(t, err)
	_, err = ShardPackages([]string{samplePkg}, 1, 1)
	require.Error(t, err)
	_, err = ShardPackages([]string{samplePkg}, -1, 1)
	require.Error(t, err)
	_, err = ShardPackages(nil, 0, 1)
	require.Error(t, err)
	_, err = ShardPackages([]string{""}, 0, 1)
	require.Error(t, err)
	_, err = ShardPackages([]string{samplePkg, samplePkg}, 0, 1)
	require.Error(t, err)
}

func TestMergeJUnit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	shard0 := filepath.Join(root, "s0.xml")
	shard1 := filepath.Join(root, "s1.xml")

	const xml0 = `<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="2" failures="0" errors="0" time="1.250000">
	<testsuite tests="2" failures="0" time="1.200000" name="pkg/b" timestamp="2026-12-14T00:00:00Z">
		<properties><property name="go.version" value="go1.27.5"></property></properties>
		<testcase classname="pkg/b" name="TestTwo" time="1.000000"></testcase>
	</testsuite>
</testsuites>`
	const xml1 = `<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="2" failures="1" errors="0" time="0.750000">
	<testsuite tests="1" failures="1" time="0.700000" name="pkg/a" timestamp="2026-12-14T00:00:01Z">
		<testcase classname="pkg/a" name="TestOne" time="0.700000"><failure message="boom">trace</failure></testcase>
	</testsuite>
	<testsuite tests="1" failures="0" time="0.050000"></testsuite>
</testsuites>`

	require.NoError(t, os.WriteFile(shard0, []byte(xml0), 0o600))
	require.NoError(t, os.WriteFile(shard1, []byte(xml1), 0o600))

	merged, err := MergeJUnit([]string{shard0, shard1})
	require.NoError(t, err)

	var decoded struct {
		XMLName  xml.Name `xml:"testsuites"`
		Tests    int      `xml:"tests,attr"`
		Failures int      `xml:"failures,attr"`
		Errors   int      `xml:"errors,attr"`
		Time     string   `xml:"time,attr"`
		Suites   []struct {
			Name     string `xml:"name,attr"`
			Testcase struct {
				Name    string `xml:"name,attr"`
				Failure struct {
					Message string `xml:"message,attr"`
				} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	require.NoError(t, xml.Unmarshal(merged, &decoded))
	require.Equal(t, 4, decoded.Tests)
	require.Equal(t, 1, decoded.Failures)
	require.Equal(t, 0, decoded.Errors)
	require.Equal(t, "2.000000", decoded.Time)
	require.Len(t, decoded.Suites, 3)
	require.Equal(t, "", decoded.Suites[0].Name)
	require.Equal(t, "pkg/a", decoded.Suites[1].Name)
	require.Equal(t, "boom", decoded.Suites[1].Testcase.Failure.Message)
	require.Equal(t, "pkg/b", decoded.Suites[2].Name)

	_, err = MergeJUnit(nil)
	require.Error(t, err)
	_, err = MergeJUnit([]string{filepath.Join(root, "missing.xml")})
	require.Error(t, err)
	badXML := filepath.Join(root, "bad.xml")
	require.NoError(t, os.WriteFile(badXML, []byte("<broken"), 0o600))
	_, err = MergeJUnit([]string{badXML})
	require.Error(t, err)
}

func TestCollectShardArtifacts(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeShard := func(dirName, cov, junit string) {
		dir := filepath.Join(root, dirName)
		require.NoError(t, os.MkdirAll(dir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, shardCoverageFile), []byte(cov), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, shardJUnitFile), []byte(junit), 0o600))
	}
	writeShard("unit-coverage-shard-0-123-1", "cov0", "xml0")
	writeShard("unit-coverage-shard-1-123-1", "cov1-old", "xml1-old")
	writeShard("unit-coverage-shard-1-123-2", "cov1-new", "xml1-new")
	writeShard("unit-coverage-shard-2-123-1", "cov2", "xml2")
	require.NoError(t, os.WriteFile(filepath.Join(root, "unrelated.txt"), []byte("ignore"), 0o600))

	covs, junits, err := CollectShardArtifacts(root, 3)
	require.NoError(t, err)
	require.Equal(t, []string{
		filepath.Join(root, "unit-coverage-shard-0-123-1", shardCoverageFile),
		filepath.Join(root, "unit-coverage-shard-1-123-2", shardCoverageFile),
		filepath.Join(root, "unit-coverage-shard-2-123-1", shardCoverageFile),
	}, covs)
	require.Equal(t, []string{
		filepath.Join(root, "unit-coverage-shard-0-123-1", shardJUnitFile),
		filepath.Join(root, "unit-coverage-shard-1-123-2", shardJUnitFile),
		filepath.Join(root, "unit-coverage-shard-2-123-1", shardJUnitFile),
	}, junits)

	_, _, err = CollectShardArtifacts(root, 0)
	require.Error(t, err)
	_, _, err = CollectShardArtifacts(root, 4)
	require.ErrorContains(t, err, "missing artifacts for shard 3")
	_, _, err = CollectShardArtifacts(root, 2)
	require.ErrorContains(t, err, "unexpected shard index 2")

	// Empty file check
	badRoot := t.TempDir()
	badDir := filepath.Join(badRoot, "unit-coverage-shard-0-local-1")
	require.NoError(t, os.MkdirAll(badDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(badDir, shardCoverageFile), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(badDir, shardJUnitFile), []byte("<testsuites/>"), 0o600))
	_, _, err = CollectShardArtifacts(badRoot, 1)
	require.ErrorContains(t, err, "non-empty regular file")

	// Invalid directory names and missing files/roots
	for _, badDirName := range []string{"unit-coverage-shard-x-1-1", "unit-coverage-shard-0", "unit-coverage-shard-0-1-"} {
		badNameRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badNameRoot, badDirName), 0o750))
		_, _, err = CollectShardArtifacts(badNameRoot, 1)
		require.ErrorContains(t, err, "invalid shard artifact directory")
	}

	missingFileRoot := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(missingFileRoot, "unit-coverage-shard-0-1-1"), 0o750))
	_, _, err = CollectShardArtifacts(missingFileRoot, 1)
	require.Error(t, err)

	_, _, err = CollectShardArtifacts(filepath.Join(root, "does-not-exist"), 1)
	require.Error(t, err)

	// Shard artifact entry is a file rather than a directory
	fileShardRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(fileShardRoot, "unit-coverage-shard-0-1-1"), []byte("notdir"), 0o600))
	_, _, err = CollectShardArtifacts(fileShardRoot, 1)
	require.ErrorContains(t, err, "must be a directory")
}
