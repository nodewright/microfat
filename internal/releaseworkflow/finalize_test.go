package releaseworkflow

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	apiCommand       = "api"
	editSubcommand   = "edit"
	draftFalseFlag   = "--draft=false"
	olderFixtureTag  = "v0.2.4"
	higherFixtureTag = "v0.3.0"
)

func releaseAssets() []Asset {
	names := []string{"checksums.txt", "checksums.txt.sig", "microfat_0.2.5_linux_amd64.tar.gz",
		"microfat_0.2.5_linux_amd64.tar.gz.spdx.json", "microfat_0.2.5_linux_amd64.tar.gz.cyclonedx.json",
		"microfat_0.2.5_linux_arm64.tar.gz", "microfat_0.2.5_linux_arm64.tar.gz.spdx.json",
		"microfat_0.2.5_linux_arm64.tar.gz.cyclonedx.json"}
	var assets []Asset
	for _, name := range names {
		assets = append(assets, Asset{Name: name, Size: 1})
	}
	return assets
}

func TestRequiredDraftAssets(t *testing.T) {
	t.Parallel()
	release := Release{Draft: true, TagName: fixtureTag, Assets: releaseAssets()}
	require.NoError(t, ValidateAssets(release))
	for index := range release.Assets {
		changed := release
		changed.Assets = slices.Delete(slices.Clone(release.Assets), index, index+1)
		require.Error(t, ValidateAssets(changed))
	}
	for _, change := range []func(*Release){func(r *Release) { r.Draft = false }, func(r *Release) { r.Immutable = true },
		func(r *Release) { r.TagName = "" },
		func(r *Release) { r.Assets[0].Size = 0 }, func(r *Release) { r.Assets[0].Name = "" },
		func(r *Release) { r.Assets = append(r.Assets, r.Assets[0]) }} {
		changed := release
		changed.Assets = slices.Clone(release.Assets)
		change(&changed)
		require.Error(t, ValidateAssets(changed))
	}
}

func TestInstallerAssetsRequiredForNewRelease(t *testing.T) {
	t.Parallel()
	release := Release{Draft: true, TagName: higherFixtureTag, Assets: releaseAssets()}
	for index := range release.Assets {
		release.Assets[index].Name = strings.ReplaceAll(release.Assets[index].Name, "0.2.5", "0.3.0")
	}
	require.Error(t, ValidateAssets(release), "two product archives alone cannot qualify v0.3.0")
	for _, arch := range []string{"amd64", "arm64"} {
		for _, suffix := range []string{"", ".spdx.json", ".cyclonedx.json"} {
			release.Assets = append(release.Assets, Asset{Name: "microfat-install_0.3.0_linux_" + arch + suffix, Size: 1})
		}
	}
	require.NoError(t, ValidateAssets(release))
	for index := range release.Assets {
		changed := release
		changed.Assets = slices.Delete(slices.Clone(release.Assets), index, index+1)
		require.Error(t, ValidateAssets(changed))
	}
}

func TestSLSAProvenanceRequiredForV050(t *testing.T) {
	t.Parallel()
	release := Release{Draft: true, TagName: "v0.5.0", Assets: releaseAssets()}
	for index := range release.Assets {
		release.Assets[index].Name = strings.ReplaceAll(release.Assets[index].Name, "0.2.5", "0.5.0")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, suffix := range []string{"", ".spdx.json", ".cyclonedx.json"} {
			release.Assets = append(release.Assets, Asset{Name: "microfat-install_0.5.0_linux_" + arch + suffix, Size: 1})
		}
	}
	require.ErrorContains(t, ValidateAssets(release), slsaProvenanceAsset)
	release.Assets = append(release.Assets, Asset{Name: slsaProvenanceAsset, Size: 1})
	require.ErrorContains(t, ValidateAssets(release), openVEXAsset("0.5.0"))
	release.Assets = append(release.Assets, Asset{Name: openVEXAsset("0.5.0"), Size: 1})
	require.NoError(t, ValidateAssets(release))
	for index := range release.Assets {
		changed := release
		changed.Assets = slices.Delete(slices.Clone(release.Assets), index, index+1)
		require.Error(t, ValidateAssets(changed))
	}
}

type publicationFixture struct {
	t                *testing.T
	root, archive    string
	env              map[string]string
	run              WorkflowRun
	release          Release
	existingReleases [][]releaseListItem
	calls            [][]string
	failAt           int
}

func newPublication(t *testing.T) *publicationFixture {
	t.Helper()
	f := &publicationFixture{t: t, root: t.TempDir(), run: successfulBuild(),
		release:          Release{Draft: true, TagName: fixtureTag, Assets: releaseAssets()},
		existingReleases: [][]releaseListItem{{{TagName: olderFixtureTag}}},
		env: map[string]string{"GH_REPO": fixtureRepo, "RELEASE_TAG": fixtureTag, "GITHUB_SHA": fixtureSHA,
			"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/" + fixtureTag}}
	f.archive = filepath.Join(f.root, "evidence.tar.gz")
	require.NoError(t, os.WriteFile(f.archive, []byte("fixture"), 0o600))
	digest, err := HashFile(f.archive)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.archive+".sha256", fmt.Appendf(nil, "%s  evidence.tar.gz\n", digest), 0o600))
	return f
}

func (f *publicationFixture) command(args ...string) ([]byte, error) {
	f.calls = append(f.calls, slices.Clone(args))
	if f.failAt == len(f.calls) {
		return nil, errors.New("GitHub operation failed")
	}
	if args[0] == apiCommand {
		switch {
		case strings.Contains(args[1], "/attempts/") || strings.Contains(args[1], "/commits/"):
			jobs := append(completeJobs(), Job{Name: VerificationJob, Conclusion: success})
			return recoveryCommand(f.t, measurementRun(), jobs, fixtureSHA)(args...)
		case strings.Contains(args[1], "/actions/"):
			return jsonBytes(f.t, map[string]any{"workflow_runs": []WorkflowRun{f.run}}), nil
		case strings.Contains(args[1], "/releases?"):
			page := 1
			if _, after, ok := strings.Cut(args[1], "&page="); ok {
				parsed, err := strconv.Atoi(after)
				require.NoError(f.t, err)
				page = parsed
			}
			if page >= 1 && page <= len(f.existingReleases) {
				return jsonBytes(f.t, f.existingReleases[page-1]), nil
			}
			return jsonBytes(f.t, []releaseListItem{}), nil
		default:
			return jsonBytes(f.t, f.release), nil
		}
	}
	if args[1] == "view" {
		return []byte("123\n"), nil
	}
	require.NotContains(f.t, args, "--clobber", "existing release assets must never be replaced")
	return nil, nil
}

func (f *publicationFixture) finalize() error {
	return Finalize(FinalizeOptions{Root: f.root}, lookup(f.env), f.command)
}
func (f *publicationFixture) publishCount() int {
	count := 0
	for _, args := range f.calls {
		if args[0] == releaseCommand && args[1] == editSubcommand {
			count++
		}
	}
	return count
}

func TestPublicationOrderAndRecovery(t *testing.T) {
	t.Parallel()
	f := newPublication(t)
	require.NoError(t, f.finalize())
	require.Len(t, f.calls, 7)
	require.Equal(t, []string{releaseCommand, "upload", fixtureTag, f.archive}, f.calls[3])
	require.Equal(t, []string{releaseCommand, "upload", fixtureTag, f.archive + ".sha256"}, f.calls[4])
	require.Equal(t, []string{apiCommand, "repos/" + fixtureRepo + "/releases?per_page=100&page=1"}, f.calls[5])
	require.Equal(t, []string{releaseCommand, editSubcommand, fixtureTag, draftFalseFlag, latestTrueFlag}, f.calls[6])
	f = newPublication(t)
	f.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
	f.env["GITHUB_REF"] = "refs/heads/main"
	require.NoError(t, Finalize(FinalizeOptions{Root: f.root, RecoveryRun: "1", RecoveryAttempt: "2"}, lookup(f.env), f.command))
	require.Equal(t, 1, f.publishCount())
	f = newPublication(t)
	require.Error(t, Finalize(FinalizeOptions{Root: f.root, RecoveryRun: "1", RecoveryAttempt: "2"}, lookup(f.env), f.command))
	require.Empty(t, f.calls, "recovery from a tag push must fail before any GitHub command")
}

func TestPublicationLatestPromotionSemverGuards(t *testing.T) {
	t.Parallel()

	t.Run("prerelease_tag_uses_latest_false", func(t *testing.T) {
		t.Parallel()
		f := newPublication(t)
		const preTag = "v0.2.5-rc.1"
		f.env["RELEASE_TAG"] = preTag
		f.env["GITHUB_REF"] = "refs/tags/" + preTag
		f.run.HeadBranch = preTag
		f.release.TagName = preTag
		for i := range f.release.Assets {
			f.release.Assets[i].Name = strings.ReplaceAll(f.release.Assets[i].Name, "0.2.5", "0.2.5-rc.1")
		}
		require.NoError(t, f.finalize())
		require.Equal(t, []string{releaseCommand, editSubcommand, preTag, draftFalseFlag, latestFalseFlag}, f.calls[len(f.calls)-1])
	})

	t.Run("build_metadata_tag_uses_latest_false", func(t *testing.T) {
		t.Parallel()
		f := newPublication(t)
		const metaTag = "v0.2.5+build.1"
		f.env["RELEASE_TAG"] = metaTag
		f.env["GITHUB_REF"] = "refs/tags/" + metaTag
		f.run.HeadBranch = metaTag
		f.release.TagName = metaTag
		for i := range f.release.Assets {
			f.release.Assets[i].Name = strings.ReplaceAll(f.release.Assets[i].Name, "0.2.5", "0.2.5+build.1")
		}
		require.NoError(t, f.finalize())
		require.Equal(t, []string{releaseCommand, editSubcommand, metaTag, draftFalseFlag, latestFalseFlag}, f.calls[len(f.calls)-1])
	})

	t.Run("older_maintenance_release_uses_latest_false", func(t *testing.T) {
		t.Parallel()
		f := newPublication(t)
		f.existingReleases = [][]releaseListItem{
			{
				{TagName: higherFixtureTag},
				{TagName: olderFixtureTag},
			},
		}
		require.NoError(t, f.finalize())
		require.Equal(t, []string{releaseCommand, editSubcommand, fixtureTag, draftFalseFlag, latestFalseFlag}, f.calls[len(f.calls)-1])
	})

	t.Run("paginated_releases_detect_higher_stable_on_page_2", func(t *testing.T) {
		t.Parallel()
		f := newPublication(t)
		page1 := make([]releaseListItem, releasesPageSize)
		for i := range page1 {
			page1[i] = releaseListItem{TagName: fmt.Sprintf("v0.1.%d", i)}
		}
		page2 := []releaseListItem{
			{TagName: higherFixtureTag},
		}
		f.existingReleases = [][]releaseListItem{page1, page2}
		require.NoError(t, f.finalize())
		require.Equal(t, []string{releaseCommand, editSubcommand, fixtureTag, draftFalseFlag, latestFalseFlag}, f.calls[len(f.calls)-1])
	})

	t.Run("highest_stable_ignores_drafts_prereleases_and_metadata_tags", func(t *testing.T) {
		t.Parallel()
		f := newPublication(t)
		page1 := make([]releaseListItem, releasesPageSize)
		for i := range page1 {
			page1[i] = releaseListItem{TagName: fmt.Sprintf("v0.1.%d", i)}
		}
		page2 := []releaseListItem{
			{TagName: olderFixtureTag},
			{TagName: "v0.9.0", Draft: true},
			{TagName: "v0.8.0", Prerelease: true},
			{TagName: "v0.9.0-rc.1"},
			{TagName: "v0.9.0+meta"},
		}
		f.existingReleases = [][]releaseListItem{page1, page2}
		require.NoError(t, f.finalize())
		require.Equal(t, []string{releaseCommand, editSubcommand, fixtureTag, draftFalseFlag, latestTrueFlag}, f.calls[len(f.calls)-1])
	})

	t.Run("parseStableSemver_and_compareReleaseSemver_edges", func(t *testing.T) {
		t.Parallel()
		_, ok := parseStableSemver("v99999999999999999999999999.0.0")
		require.False(t, ok)
		_, ok = parseStableSemver("v0.99999999999999999999999999.0")
		require.False(t, ok)
		_, ok = parseStableSemver("v0.0.99999999999999999999999999")
		require.False(t, ok)
		_, ok = parseStableSemver("v0.7.0-rc.1")
		require.False(t, ok)
		_, ok = parseStableSemver("v0.7.0+build.1")
		require.False(t, ok)
		v070, ok := parseStableSemver("v0.7.0")
		require.True(t, ok)
		v0100, ok := parseStableSemver("v0.10.0")
		require.True(t, ok)
		require.Equal(t, -1, compareReleaseSemver(v070, v0100))
		require.Equal(t, 1, compareReleaseSemver(v0100, v070))
		require.Equal(t, 0, compareReleaseSemver(v070, v070))
	})
}

func TestPublicationRejectsIncompleteInputs(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*publicationFixture){
		"repository": func(f *publicationFixture) { f.env["GH_REPO"] = "invalid" },
		"event":      func(f *publicationFixture) { f.env["GITHUB_EVENT_NAME"] = "pull_request" },
		"ref":        func(f *publicationFixture) { f.env["GITHUB_REF"] = "refs/heads/main" },
		"tag": func(f *publicationFixture) {
			f.env["RELEASE_TAG"] = invalidValue
			f.env["GITHUB_REF"] = "refs/tags/bad"
		},
		"source":             func(f *publicationFixture) { f.env["GITHUB_SHA"] = invalidValue },
		"failed build":       func(f *publicationFixture) { f.run.Conclusion = failedConclusion },
		"running build":      func(f *publicationFixture) { f.run.Status = "in_progress" },
		"wrong build source": func(f *publicationFixture) { f.run.HeadSHA = "wrong" },
		"wrong build tag":    func(f *publicationFixture) { f.run.HeadBranch = olderFixtureTag },
		"published":          func(f *publicationFixture) { f.release.Draft = false },
		"immutable":          func(f *publicationFixture) { f.release.Immutable = true },
		"wrong release tag":  func(f *publicationFixture) { f.release.TagName = olderFixtureTag },
		"missing SBOM":       func(f *publicationFixture) { f.release.Assets = f.release.Assets[:len(f.release.Assets)-1] },
		"empty signature":    func(f *publicationFixture) { f.release.Assets[1].Size = 0 },
		"changed archive":    func(f *publicationFixture) { require.NoError(f.t, os.WriteFile(f.archive, []byte("changed"), 0o600)) },
		"missing root":       func(f *publicationFixture) { f.root = filepath.Join(f.root, "missing") },
		"existing conflicting asset": func(f *publicationFixture) {
			f.release.Assets = append(f.release.Assets, Asset{Name: "evidence.tar.gz", Size: 1, Digest: "sha256:wrong"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPublication(t)
			change(f)
			require.Error(t, f.finalize())
			require.Zero(t, f.publishCount())
		})
	}
	for failAt := 1; failAt <= 7; failAt++ {
		t.Run(fmt.Sprintf("GitHub operation %d", failAt), func(t *testing.T) {
			t.Parallel()
			f := newPublication(t)
			f.failAt = failAt
			require.ErrorContains(t, f.finalize(), "GitHub operation failed")
			require.Len(t, f.calls, failAt, "failure must prevent all later side effects")
		})
	}
}

func TestExistingEvidenceRetry(t *testing.T) {
	t.Parallel()
	f := newPublication(t)
	for _, file := range []string{f.archive, f.archive + ".sha256"} {
		digest, err := HashFile(file)
		require.NoError(t, err)
		f.release.Assets = append(f.release.Assets, Asset{Name: filepath.Base(file), Size: 1, Digest: "sha256:" + digest})
	}
	require.NoError(t, f.finalize())
	for _, args := range f.calls {
		require.False(t, args[0] == releaseCommand && args[1] == "upload", "verified existing assets are retained")
	}
	require.Equal(t, 1, f.publishCount())
	require.Error(t, uploadEvidence(f.release, filepath.Join(t.TempDir(), "evidence.tar.gz"), nil))
}

func TestInvalidReleaseLookup(t *testing.T) {
	t.Parallel()
	for _, id := range []string{invalidValue, "0", "-1", "9223372036854775808"} {
		_, err := draftRelease(fixtureRepo, fixtureTag, func(...string) ([]byte, error) { return []byte(id), nil })
		require.Error(t, err)
	}
	f := newPublication(t)
	_, err := draftRelease(fixtureRepo, fixtureTag, func(args ...string) ([]byte, error) {
		if args[0] == apiCommand {
			return []byte("{"), nil
		}
		return f.command(args...)
	})
	require.Error(t, err)
}

func TestEvidenceInputFailures(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing root", "no archive", "two archives", "archive directory", "missing checksum", "bad checksum"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newPublication(t)
			switch mode {
			case "missing root":
				f.root = filepath.Join(f.root, "missing")
			case "no archive":
				require.NoError(t, os.Remove(f.archive))
			case "two archives":
				require.NoError(t, os.WriteFile(filepath.Join(f.root, "other.tar.gz"), nil, 0o600))
			case "archive directory":
				require.NoError(t, os.Remove(f.archive))
				require.NoError(t, os.Mkdir(f.archive, 0o700))
			case "missing checksum":
				require.NoError(t, os.Remove(f.archive+".sha256"))
			case "bad checksum":
				require.NoError(t, os.WriteFile(f.archive+".sha256", []byte(invalidValue), 0o600))
			}
			_, _, err := evidenceFiles(f.root)
			require.Error(t, err)
		})
	}
	f := newPublication(t)
	require.NoError(t, os.WriteFile(filepath.Join(f.root, "unrelated"), nil, 0o600))
	archive, checksum, err := evidenceFiles(f.root)
	require.NoError(t, err)
	require.Equal(t, f.archive, archive)
	require.Equal(t, f.archive+".sha256", checksum)
	_, err = HashFile(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
}
