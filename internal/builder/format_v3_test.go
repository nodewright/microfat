package builder

import (
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManifestFormatVersionParsingAndValidation(t *testing.T) {
	t.Parallel()

	mV3YAML, err := ParseManifest([]byte("name: app\nformat_version: 3\nvariants:\n  - level: v1\n"), ".yaml")
	require.NoError(t, err)
	assert.Equal(t, format.FormatVersion3, mV3YAML.FormatVersion)
	require.NoError(t, ValidateManifest(mV3YAML))

	mV1, err := ParseManifest([]byte("{\"format_version\": 1, \"variants\": [{\"level\": \"v1\"}]}"), ".json")
	require.NoError(t, err)
	err = ValidateManifest(mV1)
	require.ErrorIs(t, err, ErrInvalidManifest)
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)

	mInvalid, err := ParseManifest([]byte("format_version: 99\nvariants:\n  - level: v1\n"), ".yaml")
	require.NoError(t, err)
	err = ValidateManifest(mInvalid)
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)
}

func TestAssemblePackOptionsFormatVersionPrecedence(t *testing.T) {
	t.Parallel()

	m := &Manifest{TargetOS: testOSLinux, TargetArch: testArchAMD64, FormatVersion: format.FormatVersion3}
	compiled := map[string]string{"v1": filepath.Join(t.TempDir(), "v1")}

	// Omitted CLI FormatVersion honors manifest format_version: 3.
	packOpts := assemblePackOptions(m, "stub", "out", "app", compiled, BuildOptions{})
	assert.Equal(t, format.FormatVersion3, packOpts.FormatVersion)

	// Explicit CLI FormatVersion overrides manifest format_version.
	packOptsOverride := assemblePackOptions(m, "stub", "out", "app", compiled, BuildOptions{FormatVersion: format.FormatVersion2})
	assert.Equal(t, format.FormatVersion2, packOptsOverride.FormatVersion)

	// Valid BuildOptions check accepts both FormatVersion2 and FormatVersion3 cleanly.
	require.NoError(t, validateBuildOptions(m, BuildOptions{FormatVersion: format.FormatVersion3}))
	require.NoError(t, validateBuildOptions(m, BuildOptions{FormatVersion: format.FormatVersion2}))
	require.NoError(t, validateBuildOptions(m, BuildOptions{PruneRedundant: true}))
}

func TestManifestAndBuildOptionsPruneRedundant(t *testing.T) {
	t.Parallel()

	mValid, err := ParseManifest([]byte(
		"name: app\nformat_version: 3\nprune_redundant: true\nprune_min_unique_blocks: 2\nvariants:\n  - level: v1\n",
	), ".yaml")
	require.NoError(t, err)
	assert.True(t, mValid.PruneRedundant)
	assert.Equal(t, 2, mValid.PruneMinUniqueBlocks)
	require.NoError(t, ValidateManifest(mValid))

	cloned := cloneManifest(mValid)
	assert.Equal(t, mValid.PruneRedundant, cloned.PruneRedundant)
	assert.Equal(t, mValid.PruneMinUniqueBlocks, cloned.PruneMinUniqueBlocks)

	// Invalid manifest combinations.
	for _, yamlSrc := range []string{
		"format_version: 3\nprune_min_unique_blocks: -1\nvariants:\n  - level: v1\n",
		"format_version: 3\nprune_min_unique_blocks: 2\nvariants:\n  - level: v1\n",
		"format_version: 2\nprune_redundant: true\nvariants:\n  - level: v1\n",
	} {
		parsed, pErr := ParseManifest([]byte(yamlSrc), ".yaml")
		require.NoError(t, pErr)
		require.ErrorIs(t, ValidateManifest(parsed), ErrInvalidManifest)
	}

	// BuildOptions precedence and validation.
	compiled := map[string]string{"v1": filepath.Join(t.TempDir(), "v1")}
	mPlain := &Manifest{TargetOS: testOSLinux, TargetArch: testArchAMD64, FormatVersion: format.FormatVersion3}
	require.ErrorContains(t, validateBuildOptions(mPlain, BuildOptions{PruneMinUniqueBlocks: -1}), "must be >= 1")
	require.ErrorContains(t, validateBuildOptions(mPlain, BuildOptions{PruneMinUniqueBlocks: 2}), "requires --prune-redundant")
	require.ErrorContains(t, validateBuildOptions(mPlain, BuildOptions{
		FormatVersion: format.FormatVersion2, PruneRedundant: true,
	}), "only supported with Format v3")

	optsMerged := assemblePackOptions(mValid, "stub", "out", "app", compiled, BuildOptions{})
	assert.True(t, optsMerged.V3PruneRedundant)
	assert.Equal(t, 2, optsMerged.V3PruneMinUniqueBlocks)

	optsCLI := assemblePackOptions(mPlain, "stub", "out", "app", compiled, BuildOptions{
		PruneRedundant: true, PruneMinUniqueBlocks: 3,
	})
	assert.True(t, optsCLI.V3PruneRedundant)
	assert.Equal(t, 3, optsCLI.V3PruneMinUniqueBlocks)
}

func TestManifestAndBuildOptionsV3ChunkSize(t *testing.T) {
	t.Parallel()

	mValid, err := ParseManifest([]byte(
		"name: app\nformat_version: 3\nv3_chunk_size: 65536\nvariants:\n  - level: v1\n",
	), ".yaml")
	require.NoError(t, err)
	assert.Equal(t, 65536, mValid.V3ChunkSize)
	require.NoError(t, ValidateManifest(mValid))

	cloned := cloneManifest(mValid)
	assert.Equal(t, mValid.V3ChunkSize, cloned.V3ChunkSize)

	// JSON parsing and bounds validation.
	mMinJSON, err := ParseManifest([]byte(
		`{"format_version": 3, "v3_chunk_size": 16384, "variants": [{"level": "v1"}]}`,
	), ".json")
	require.NoError(t, err)
	require.NoError(t, ValidateManifest(mMinJSON))

	mMaxJSON, err := ParseManifest([]byte(
		`{"format_version": 3, "v3_chunk_size": 2097152, "variants": [{"level": "v1"}]}`,
	), ".json")
	require.NoError(t, err)
	require.NoError(t, ValidateManifest(mMaxJSON))

	for _, yamlSrc := range []string{
		"format_version: 3\nv3_chunk_size: -1\nvariants:\n  - level: v1\n",
		"format_version: 3\nv3_chunk_size: 16383\nvariants:\n  - level: v1\n",
		"format_version: 3\nv3_chunk_size: 2097153\nvariants:\n  - level: v1\n",
		"format_version: 2\nv3_chunk_size: 65536\nvariants:\n  - level: v1\n",
	} {
		parsed, pErr := ParseManifest([]byte(yamlSrc), ".yaml")
		require.NoError(t, pErr)
		require.ErrorIs(t, ValidateManifest(parsed), ErrInvalidManifest)
	}

	// BuildOptions validation and CLI > manifest precedence.
	compiled := map[string]string{"v1": filepath.Join(t.TempDir(), "v1")}
	mV3 := &Manifest{TargetOS: testOSLinux, TargetArch: testArchAMD64, FormatVersion: format.FormatVersion3, V3ChunkSize: 65536}
	mDefault := &Manifest{TargetOS: testOSLinux, TargetArch: testArchAMD64}

	require.ErrorContains(t, validateBuildOptions(mV3, BuildOptions{V3ChunkSize: 16383}), "must be between")
	require.ErrorContains(t, validateBuildOptions(mV3, BuildOptions{V3ChunkSize: 2097153}), "must be between")
	require.ErrorContains(t, validateBuildOptions(mV3, BuildOptions{V3ChunkSize: -1}), "must be between")
	require.ErrorContains(t, validateBuildOptions(mDefault, BuildOptions{V3ChunkSize: 65536}), "only supported with Format v3")
	require.ErrorContains(t, validateBuildOptions(mV3, BuildOptions{FormatVersion: format.FormatVersion2}), "only supported with Format v3")
	require.ErrorContains(t, validateBuildOptions(&Manifest{
		TargetOS: testOSLinux, TargetArch: testArchAMD64, FormatVersion: format.FormatVersion3, V3ChunkSize: 100,
	}, BuildOptions{}), "v3_chunk_size 100 must be between")
	require.NoError(t, validateBuildOptions(mDefault, BuildOptions{FormatVersion: format.FormatVersion3, V3ChunkSize: 32768}))

	optsManifest := assemblePackOptions(mV3, "stub", "out", "app", compiled, BuildOptions{})
	assert.Equal(t, 65536, optsManifest.V3AvgChunkSize)

	optsCLIOverride := assemblePackOptions(mV3, "stub", "out", "app", compiled, BuildOptions{V3ChunkSize: 32768})
	assert.Equal(t, 32768, optsCLIOverride.V3AvgChunkSize)

	optsDefaultUnset := assemblePackOptions(mDefault, "stub", "out", "app", compiled, BuildOptions{FormatVersion: format.FormatVersion3})
	assert.Equal(t, 0, optsDefaultUnset.V3AvgChunkSize)
}

func TestSortVariantsByMicroarchRankTieBreaker(t *testing.T) {
	t.Parallel()

	got := sortVariantsByMicroarchRank(testArchAMD64, []VariantConfig{{Level: "v2"}, {Level: "amd64_v2"}})
	require.Len(t, got, 2)
	assert.Equal(t, "amd64_v2", got[0].Level)
	assert.Equal(t, "v2", got[1].Level)
}
