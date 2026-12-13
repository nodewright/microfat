package toolpins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testJSONObjectKey   = "object"
	testJSONTypeKey     = "type"
	testJSONSHAKey      = "sha"
	testCargoDenyAMD64  = "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"
	testShellcheckVer   = "v0.12.0"
	testShellcheckAsset = "shellcheck-v0.12.0.linux.x86_64.tar.xz"
	testVerusReleaseTag = "release/0.2026.12.06.d8ac11a"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type fakeAsset struct {
	name      string
	body      []byte
	apiDigest string
}

type fakeRelease struct {
	tag        string
	draft      bool
	prerelease bool
	assets     []fakeAsset
}

type fakeUpstreamServer struct {
	server        *httptest.Server
	mu            sync.RWMutex
	releasesByTag map[string]fakeRelease
	latestByRepo  map[string]fakeRelease
	listByRepo    map[string][]fakeRelease
	tagCommit     map[string]string
	annotatedTag  map[string]string
	tarballs      map[string][]byte
	seenAuth      []string
}

func newFakeUpstreamServer(t *testing.T) *fakeUpstreamServer {
	t.Helper()
	f := &fakeUpstreamServer{
		releasesByTag: make(map[string]fakeRelease),
		latestByRepo:  make(map[string]fakeRelease),
		listByRepo:    make(map[string][]fakeRelease),
		tagCommit:     make(map[string]string),
		annotatedTag:  make(map[string]string),
		tarballs:      make(map[string][]byte),
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeUpstreamServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if auth := r.Header.Get("Authorization"); auth != "" {
		f.seenAuth = append(f.seenAuth, auth)
	}
	f.mu.Unlock()

	f.mu.RLock()
	defer f.mu.RUnlock()

	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/download/"):
		rest := strings.TrimPrefix(p, "/download/")
		for _, rel := range f.releasesByTag {
			for _, a := range rel.assets {
				if rest == rel.tag+"/"+a.name {
					_, _ = w.Write(a.body)
					return
				}
			}
		}
		for _, rel := range f.latestByRepo {
			for _, a := range rel.assets {
				if rest == rel.tag+"/"+a.name {
					_, _ = w.Write(a.body)
					return
				}
			}
		}
		http.NotFound(w, r)
	case strings.HasPrefix(p, "/repos/"):
		f.handleRepoAPI(w, r, strings.TrimPrefix(p, "/repos/"))
	case strings.HasSuffix(p, ".tar.gz"):
		if body, ok := f.tarballs[p]; ok {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeUpstreamServer) handleRepoAPI(w http.ResponseWriter, _ *http.Request, rest string) {
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 3 {
		http.NotFound(w, nil)
		return
	}
	repo := parts[0] + "/" + parts[1]
	tail := parts[2]

	switch {
	case tail == "releases/latest":
		rel, ok := f.latestByRepo[repo]
		if !ok {
			http.NotFound(w, nil)
			return
		}
		f.writeReleaseJSON(w, rel)
	case tail == "releases":
		rels := f.listByRepo[repo]
		out := make([]githubRelease, 0, len(rels))
		for _, rel := range rels {
			out = append(out, f.toGitHubRelease(rel))
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(tail, "releases/tags/"):
		tag := strings.TrimPrefix(tail, "releases/tags/")
		rel, ok := f.releasesByTag[repo+":"+tag]
		if !ok {
			http.NotFound(w, nil)
			return
		}
		f.writeReleaseJSON(w, rel)
	case strings.HasPrefix(tail, "git/ref/tags/"):
		tag := strings.TrimPrefix(tail, "git/ref/tags/")
		if tagSHA, ok := f.annotatedTag[repo+":"+tag]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: tagSHA},
			})
			return
		}
		if commitSHA, ok := f.tagCommit[repo+":"+tag]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "commit", testJSONSHAKey: commitSHA},
			})
			return
		}
		http.NotFound(w, nil)
	case strings.HasPrefix(tail, "git/tags/"):
		tagSHA := strings.TrimPrefix(tail, "git/tags/")
		if commitSHA, ok := f.tagCommit[repo+":tagobj:"+tagSHA]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "commit", testJSONSHAKey: commitSHA},
			})
			return
		}
		http.NotFound(w, nil)
	default:
		http.NotFound(w, nil)
	}
}

func (f *fakeUpstreamServer) toGitHubRelease(rel fakeRelease) githubRelease {
	assets := make([]githubAsset, 0, len(rel.assets))
	for _, a := range rel.assets {
		assets = append(assets, githubAsset{
			Name:               a.name,
			BrowserDownloadURL: fmt.Sprintf("%s/download/%s/%s", f.server.URL, rel.tag, a.name),
			Digest:             a.apiDigest,
		})
	}
	return githubRelease{
		TagName:    rel.tag,
		Draft:      rel.draft,
		Prerelease: rel.prerelease,
		Assets:     assets,
	}
}

func (f *fakeUpstreamServer) writeReleaseJSON(w http.ResponseWriter, rel fakeRelease) {
	_ = json.NewEncoder(w).Encode(f.toGitHubRelease(rel))
}

func populateFullFakeRepo(t *testing.T, f *fakeUpstreamServer) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))

	type assetContent struct {
		name string
		data []byte
	}
	register := func(repo, tag string, items ...assetContent) map[string]string {
		digests := make(map[string]string, len(items))
		assets := make([]fakeAsset, 0, len(items))
		for _, it := range items {
			d := sha256Hex(it.data)
			digests[it.name] = d
			assets = append(assets, fakeAsset{
				name:      it.name,
				body:      it.data,
				apiDigest: "sha256:" + d,
			})
		}
		rel := fakeRelease{tag: tag, assets: assets}
		f.releasesByTag[repo+":"+tag] = rel
		f.latestByRepo[repo] = rel
		return digests
	}

	z3 := register("Z3Prover/z3", "z3-5.4.2",
		assetContent{"z3-5.4.2-x64-glibc-2.39.zip", []byte("z3-239")},
		assetContent{"z3-5.4.2-x64-glibc-2.43.zip", []byte("z3-243")},
	)
	verus := register("verus-lang/verus", "release/0.2026.11.29.f823b28",
		assetContent{"verus-0.2026.11.29.f823b28-x86-linux.zip", []byte("verus-x86")},
		assetContent{"verus-0.2026.11.29.f823b28-arm64-linux.zip", []byte("verus-arm64")},
	)
	f.listByRepo["verus-lang/verus"] = []fakeRelease{
		{tag: "draft-tag", draft: true},
		f.releasesByTag["verus-lang/verus:release/0.2026.11.29.f823b28"],
	}
	audit := register("rustsec/rustsec", "cargo-audit/v0.23.0",
		assetContent{"cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz", []byte("audit-x86")},
		assetContent{"cargo-audit-aarch64-unknown-linux-gnu-v0.23.0.tgz", []byte("audit-arm64")},
	)
	f.listByRepo["rustsec/rustsec"] = []fakeRelease{
		{tag: "rustsec/v0.30.0"},
		f.releasesByTag["rustsec/rustsec:cargo-audit/v0.23.0"],
	}
	deny := register("EmbarkStudios/cargo-deny", "0.22.3",
		assetContent{testCargoDenyAMD64, []byte("deny-x86")},
		assetContent{"cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", []byte("deny-arm64")},
		assetContent{testCargoDenyAMD64 + ".sha256", []byte("fake-sidecar-file\n")},
	)
	sc := register("koalaman/shellcheck", testShellcheckVer,
		assetContent{testShellcheckAsset, []byte("shellcheck")},
	)
	kani := register("model-checking/kani", "kani-0.68.0",
		assetContent{"kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz", []byte("kani")},
	)
	elan := register("leanprover/elan", "v4.5.0",
		assetContent{"elan-x86_64-unknown-linux-gnu.tar.gz", []byte("elan")},
	)
	cov := register("taiki-e/cargo-llvm-cov", "v0.9.2",
		assetContent{"cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz", []byte("cov-x86")},
		assetContent{"cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz", []byte("cov-arm64")},
	)
	hugo := register("gohugoio/hugo", "v0.171.0",
		assetContent{"hugo_extended_0.171.0_linux-amd64.tar.gz", []byte("hugo-amd64")},
		assetContent{"hugo_extended_0.171.0_linux-arm64.tar.gz", []byte("hugo-arm64")},
	)
	gitleaks := register("gitleaks/gitleaks", "v8.30.1",
		assetContent{"gitleaks_8.30.1_linux_x64.tar.gz", []byte("gitleaks")},
	)
	cdx := register("cdxgen/cdxgen", "v13.9.0",
		assetContent{"cdx-convert-linux-amd64", []byte("cdx-amd64")},
		assetContent{"cdx-convert-linux-arm64", []byte("cdx-arm64")},
	)
	cosign := register("sigstore/cosign", "v3.1.6",
		assetContent{"cosign-linux-amd64", []byte("cosign-amd64")},
		assetContent{"cosign-linux-arm64", []byte("cosign-arm64")},
	)

	hextraCommit := "adf732f8d97cb8e149d4aba232a449d41cd9e38c"
	hextraTarball := []byte("hextra-tarball-bytes")
	hextraTarballSHA := sha256Hex(hextraTarball)
	f.latestByRepo["imfing/hextra"] = fakeRelease{tag: "v0.13.0"}
	f.annotatedTag["imfing/hextra:v0.13.0"] = "tagobjsha1111"
	f.tagCommit["imfing/hextra:tagobj:tagobjsha1111"] = hextraCommit
	f.tarballs["/imfing/hextra/archive/"+hextraCommit+".tar.gz"] = hextraTarball

	envContent := strings.Join([]string{
		"SHELLCHECK_LINUX_AMD64=v0.12.0@" + sc[testShellcheckAsset],
		"GITLEAKS_LINUX_AMD64=v8.30.1@" + gitleaks["gitleaks_8.30.1_linux_x64.tar.gz"],
		"CDXGEN_LINUX_AMD64=v13.9.0@" + cdx["cdx-convert-linux-amd64"],
		"CDXGEN_LINUX_ARM64=v13.9.0@" + cdx["cdx-convert-linux-arm64"],
		"COSIGN_LINUX_AMD64=v3.1.6@" + cosign["cosign-linux-amd64"],
		"COSIGN_LINUX_ARM64=v3.1.6@" + cosign["cosign-linux-arm64"],
		"Z3_LINUX_AMD64=z3-5.4.2@" + z3["z3-5.4.2-x64-glibc-2.43.zip"],
		"Z3_LINUX_AMD64_GLIBC=2.43",
		"KANI_LINUX_AMD64=kani-0.68.0@" + kani["kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz"],
		"ELAN_LINUX_AMD64=v4.5.0@" + elan["elan-x86_64-unknown-linux-gnu.tar.gz"],
		"VERUS_LINUX_AMD64=v0.2026.11.29.f823b28@" + verus["verus-0.2026.11.29.f823b28-x86-linux.zip"],
		"VERUS_LINUX_ARM64=v0.2026.11.29.f823b28@" + verus["verus-0.2026.11.29.f823b28-arm64-linux.zip"],
		"CARGO_LLVM_COV_LINUX_AMD64=v0.9.2@" + cov["cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"],
		"CARGO_LLVM_COV_LINUX_ARM64=v0.9.2@" + cov["cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz"],
		"CARGO_AUDIT_LINUX_AMD64=v0.23.0@" + audit["cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"],
		"CARGO_AUDIT_LINUX_ARM64=v0.23.0@" + audit["cargo-audit-aarch64-unknown-linux-gnu-v0.23.0.tgz"],
		"CARGO_DENY_LINUX_AMD64=0.22.3@" + deny[testCargoDenyAMD64],
		"CARGO_DENY_LINUX_ARM64=0.22.3@" + deny["cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz"],
		"HUGO_LINUX_AMD64=v0.171.0@" + hugo["hugo_extended_0.171.0_linux-amd64.tar.gz"],
		"HUGO_LINUX_ARM64=v0.171.0@" + hugo["hugo_extended_0.171.0_linux-arm64.tar.gz"],
		"HEXTRA_SOURCE=v0.13.0@" + hextraCommit,
		"HEXTRA_TARBALL_SHA256=" + hextraTarballSHA,
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, toolVersionsRelPath), []byte(envContent), 0o644))
	return dir
}

func TestVerifyUpstreamAndRefreshAllTools(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)

	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
		Token:         "test-secret-token",
	}

	results, err := VerifyUpstream(context.Background(), dir, opts)
	require.NoError(t, err)
	assert.Len(t, results, 21)

	f.mu.RLock()
	assert.NotEmpty(t, f.seenAuth)
	assert.Equal(t, "Bearer test-secret-token", f.seenAuth[0])
	f.mu.RUnlock()

	for _, tool := range SupportedToolNames() {
		t.Run("refresh_"+tool, func(t *testing.T) {
			t.Parallel()
			out, refreshErr := RefreshTool(context.Background(), dir, tool, "", opts)
			require.NoError(t, refreshErr)
			if slices.Contains(PairedDigestManagedTools, tool) {
				assert.Contains(t, out, "# managed-by: tool-pin-updates.yml")
			} else {
				assert.Contains(t, out, "# renovate:")
			}
			assert.NotContains(t, out, ".sha256")
		})
	}
}

func TestVerifyUpstreamRejectsSidecarDigestAndMismatches(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}

	sidecarBody := []byte("fake-sidecar-file\n")
	sidecarDigest := sha256Hex(sidecarBody)
	envPath := filepath.Join(dir, toolVersionsRelPath)
	raw, err := os.ReadFile(envPath)
	require.NoError(t, err)
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "CARGO_DENY_LINUX_AMD64=") {
			lines[i] = "CARGO_DENY_LINUX_AMD64=0.22.3@" + sidecarDigest
		}
	}
	require.NoError(t, os.WriteFile(envPath, []byte(strings.Join(lines, "\n")), 0o644))

	_, err = VerifyUpstream(context.Background(), dir, opts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matches sidecar asset")
	assert.Contains(t, err.Error(), "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz.sha256")
}

func TestIsSidecarAssetAndHelpers(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"foo.tar.gz.sha256",
		"foo.sha512",
		"foo.sigstore.json",
		"checksums.txt",
		"foo.asc",
		"foo.sig?token=123",
	} {
		assert.True(t, IsSidecarAsset(s), "expected sidecar for %s", s)
	}
	for _, s := range []string{
		"cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
		"z3-5.4.2-x64-glibc-2.43.zip",
		"cosign-linux-amd64",
	} {
		assert.False(t, IsSidecarAsset(s), "unexpected sidecar for %s", s)
	}

	assert.Positive(t, compareGlibc("2.43", "2.39"))
	assert.Negative(t, compareGlibc("2.39", "2.43"))
	assert.Equal(t, 0, compareGlibc("2.43", "2.43"))
}

func TestRefreshToolErrorsAndVersionOverride(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}

	_, err := RefreshTool(context.Background(), dir, "", "", opts)
	require.Error(t, err)

	_, err = RefreshTool(context.Background(), dir, "unknown-tool", "", opts)
	require.ErrorContains(t, err, "unsupported tool")

	out, err := RefreshTool(context.Background(), dir, "z3", "5.4.2", opts)
	require.NoError(t, err)
	assert.Contains(t, out, "Z3_LINUX_AMD64=z3-5.4.2@")
	assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")

	outHextra, err := RefreshTool(context.Background(), dir, "hextra", "0.13.0", opts)
	require.NoError(t, err)
	assert.Contains(t, outHextra, "HEXTRA_SOURCE=v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c")
}

func TestStreamSHA256RejectsOversizedAndHTTPError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", 128)))
		case "/err":
			http.Error(w, "boom", http.StatusBadGateway)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	t.Cleanup(srv.Close)

	client := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL})
	_, err := streamSHA256(context.Background(), client, srv.URL+"/big", 64, false)
	require.ErrorContains(t, err, "exceeded 64 byte limit")

	_, err = streamSHA256(context.Background(), client, srv.URL+"/err", 64, false)
	require.ErrorContains(t, err, "HTTP 502")
}

func TestUpstreamErrorPathsAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("missing_and_mismatched_pins", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{
			HTTPClient:    f.server.Client(),
			GitHubAPIBase: f.server.URL,
			GitHubBase:    f.server.URL,
		}

		// Corrupt HEXTRA_SOURCE commit and HEXTRA_TARBALL_SHA256.
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		bad := strings.Replace(string(raw), "HEXTRA_SOURCE=v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c",
			"HEXTRA_SOURCE=v0.13.0@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 1)
		// Also swap CARGO_DENY_LINUX_ARM64 version to trigger paired mismatch.
		bad = strings.Replace(bad, "CARGO_DENY_LINUX_ARM64=0.22.3@", "CARGO_DENY_LINUX_ARM64=0.22.1@", 1)
		// Also use wrong digest for Z3 (non-sidecar mismatch).
		bad = strings.Replace(bad, "Z3_LINUX_AMD64=z3-5.4.2@", "Z3_LINUX_AMD64=z3-5.4.2@"+strings.Repeat("a", 64)+"#", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(bad), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HEXTRA_SOURCE commit mismatch")
		assert.Contains(t, err.Error(), "version mismatch between CARGO_DENY_LINUX_AMD64")
		assert.Contains(t, err.Error(), "digest mismatch")
	})

	t.Run("hextra_lightweight_tag_and_tarball_mismatch", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		delete(f.annotatedTag, "imfing/hextra:v0.13.0")
		f.tagCommit["imfing/hextra:v0.13.0"] = "adf732f8d97cb8e149d4aba232a449d41cd9e38c"

		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		bad := strings.Replace(string(raw), "HEXTRA_TARBALL_SHA256=", "HEXTRA_TARBALL_SHA256="+strings.Repeat("b", 64)+"#", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(bad), 0o644))

		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HEXTRA_TARBALL_SHA256 mismatch")
	})

	t.Run("sidecar_via_api_digest_and_refresh_edge_cases", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// No preferred glibc -> selectZ3RefreshAssets picks highest (2.43).
		out, err := RefreshTool(context.Background(), "", "z3", "", opts)
		require.NoError(t, err)
		assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")

		// Missing z3 asset in release.
		f.releasesByTag["Z3Prover/z3:z3-5.4.2"] = fakeRelease{tag: "z3-5.4.2"}
		_, err = RefreshTool(context.Background(), dir, "z3", "5.4.2", opts)
		require.ErrorContains(t, err, "no z3-*-x64-glibc-*.zip asset found")

		// Prefixed release not found.
		f.listByRepo["verus-lang/verus"] = []fakeRelease{{tag: "other/1.0"}}
		_, err = RefreshTool(context.Background(), dir, "verus", "", opts)
		require.ErrorContains(t, err, "no published release found")

		// Bad release tag prefix on Verus / cargo-audit.
		f.releasesByTag["verus-lang/verus:release/bad"] = fakeRelease{tag: "badtag"}
		_, err = RefreshTool(context.Background(), dir, "verus", "bad", opts)
		require.ErrorContains(t, err, "unexpected Verus release tag")

		f.releasesByTag["rustsec/rustsec:cargo-audit/bad"] = fakeRelease{tag: "badtag"}
		_, err = RefreshTool(context.Background(), dir, "cargo-audit", "bad", opts)
		require.ErrorContains(t, err, "unexpected cargo-audit release tag")
	})

	t.Run("download_and_digest_errors_and_fetch_json_errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/huge":
				_, _ = w.Write([]byte(strings.Repeat("x", 1024)))
			case "/badjson":
				_, _ = w.Write([]byte("{bad"))
			case "/fail":
				http.Error(w, "nope", http.StatusInternalServerError)
			default:
				_, _ = w.Write([]byte("payload"))
			}
		}))
		t.Cleanup(srv.Close)

		client := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL, Token: "tok"})
		_, err := downloadAndDigestAsset(context.Background(), client, githubAsset{Name: "x"})
		require.ErrorContains(t, err, "empty browser_download_url")

		_, err = downloadAndDigestAsset(context.Background(), client, githubAsset{
			Name:               "x.sha256",
			BrowserDownloadURL: srv.URL + "/ok",
		})
		require.ErrorContains(t, err, "refusing sidecar asset")

		_, err = downloadAndDigestAsset(context.Background(), client, githubAsset{
			Name:               "x.tar.gz",
			BrowserDownloadURL: srv.URL + "/ok",
			Digest:             "sha256:" + strings.Repeat("0", sha256HexLen),
		})
		require.ErrorContains(t, err, "disagrees with API digest")

		var dst map[string]any
		err = fetchJSON(context.Background(), client, srv.URL+"/fail", &dst)
		require.ErrorContains(t, err, "HTTP 500")
		err = fetchJSON(context.Background(), client, srv.URL+"/badjson", &dst)
		require.Error(t, err)
	})

	t.Run("missing_assets_and_sidecar_via_api_digest", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Sidecar matched via API Digest without downloading sidecar body.
		sidecarSHA := strings.Repeat("c", sha256HexLen)
		f.releasesByTag["EmbarkStudios/cargo-deny:0.22.3"] = fakeRelease{
			tag: "0.22.3",
			assets: []fakeAsset{
				{name: testCargoDenyAMD64, body: []byte("real-amd64")},
				{name: "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", body: []byte("real-arm64")},
				{name: "cargo-deny-0.22.3.tar.gz.sha256", apiDigest: "sha256:" + sidecarSHA},
			},
		}
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		updated := strings.Replace(string(raw),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sha256Hex([]byte("deny-x86")),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sidecarSHA, 1)
		require.NoError(t, os.WriteFile(envPath, []byte(updated), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matches sidecar asset \"cargo-deny-0.22.3.tar.gz.sha256\"")

		// Missing assets in refresh.
		f.latestByRepo["koalaman/shellcheck"] = fakeRelease{tag: testShellcheckVer}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", opts)
		require.ErrorContains(t, err, "not found in release")

		f.latestByRepo["EmbarkStudios/cargo-deny"] = fakeRelease{tag: "0.22.3"}
		_, err = RefreshTool(context.Background(), dir, "cargo-deny", "", opts)
		require.ErrorContains(t, err, "not found in release")

		f.latestByRepo["EmbarkStudios/cargo-deny"] = fakeRelease{
			tag:    "0.22.3",
			assets: []fakeAsset{{name: testCargoDenyAMD64, body: []byte("ok")}},
		}
		_, err = RefreshTool(context.Background(), dir, "cargo-deny", "", opts)
		require.ErrorContains(t, err, "CARGO_DENY_LINUX_ARM64")

		// Missing asset during verifyReleaseTool.
		f.releasesByTag["koalaman/shellcheck:v0.12.0"] = fakeRelease{tag: testShellcheckVer}
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.ErrorContains(t, err, "SHELLCHECK_LINUX_AMD64: asset")
	})

	t.Run("hextra_errors_and_empty_env_helpers", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		_, err := verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{})
		require.ErrorContains(t, err, "missing HEXTRA_SOURCE")

		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE": {Value: "v0.13.0@abc"},
		})
		require.ErrorContains(t, err, "missing HEXTRA_TARBALL_SHA256")

		_, err = singleArchiveSpec(map[string]envEntry{}, "SHELLCHECK_LINUX_AMD64", func(s string) string { return s })
		require.ErrorContains(t, err, "missing SHELLCHECK_LINUX_AMD64")

		_, err = pairedArchiveSpecs(map[string]envEntry{}, "A", "B", func(s string) (string, string) { return s, s })
		require.ErrorContains(t, err, "missing A")

		_, err = pairedArchiveSpecs(map[string]envEntry{"A": {Value: "1@abc"}}, "A", "B", func(s string) (string, string) { return s, s })
		require.ErrorContains(t, err, "missing B")

		delete(f.latestByRepo, "imfing/hextra")
		_, err = RefreshTool(context.Background(), dir, "hextra", "", opts)
		require.ErrorContains(t, err, "HTTP 404")

		def := normalizeClientOptions(ClientOptions{})
		assert.Equal(t, defaultGitHubAPIBase, def.githubAPIBase)
		assert.Equal(t, defaultGitHubBase, def.githubBase)
		assert.NotNil(t, def.httpClient)

		assert.Equal(t, "", readPreferredZ3Glibc(filepath.Join(t.TempDir(), "missing")))
	})

	t.Run("sidecar_streaming_fallback_and_git_tag_errors", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Sidecar asset WITHOUT apiDigest -> forces findMatchingSidecar to stream the sidecar URL.
		sidecarBody := []byte("streamed-sidecar-bytes")
		sidecarSHA := sha256Hex(sidecarBody)
		f.releasesByTag["EmbarkStudios/cargo-deny:0.22.3"] = fakeRelease{
			tag: "0.22.3",
			assets: []fakeAsset{
				{name: testCargoDenyAMD64, body: []byte("real-amd64")},
				{name: "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", body: []byte("real-arm64")},
				{name: "checksums.txt", body: sidecarBody},
			},
		}
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		updated := strings.Replace(string(raw),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sha256Hex([]byte("deny-x86")),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sidecarSHA, 1)
		require.NoError(t, os.WriteFile(envPath, []byte(updated), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matches sidecar asset \"checksums.txt\"")

		// VerifyUpstream missing env file.
		_, err = VerifyUpstream(context.Background(), t.TempDir(), opts)
		require.Error(t, err)

		// Annotated tag pointing to non-commit & direct ref pointing to tree.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/git/ref/tags/tree"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tree", testJSONSHAKey: "1234"},
				})
			case strings.Contains(r.URL.Path, "/git/ref/tags/ann"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: "tag1"},
				})
			case strings.Contains(r.URL.Path, "/git/tags/tag1"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tree", testJSONSHAKey: "5678"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		rc := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL})
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "tree")
		require.ErrorContains(t, err, "unexpected object type \"tree\"")
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "ann")
		require.ErrorContains(t, err, "annotated tag ann resolved to unexpected object type \"tree\"")

		// Verify annotated tag object lookup HTTP error and fetchReleaseByTag error.
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "missing")
		require.ErrorContains(t, err, "HTTP 404")
		_, err = fetchReleaseByTag(context.Background(), rc, "imfing/hextra", "missing")
		require.ErrorContains(t, err, "HTTP 404")

		// streamSHA256 invalid URL error and fetchJSON invalid URL error.
		_, err = streamSHA256(context.Background(), rc, "://bad-url", maxAssetBytes, false)
		require.Error(t, err)
		var dummy any
		err = fetchJSON(context.Background(), rc, "://bad-url", &dummy)
		require.Error(t, err)

		// compareGlibc fallback branches and z3 missing pins.
		assert.Negative(t, compareGlibc("2.39", "invalid"))
		assert.Positive(t, compareGlibc("invalid", "2.39"))
		assert.Negative(t, compareGlibc("2.39", "2.40.1"))
		assert.Positive(t, compareGlibc("3.0", "2.43"))

		_, err = supportedTools[0].assetsForPin(map[string]envEntry{})
		require.ErrorContains(t, err, "missing Z3_LINUX_AMD64")
		_, err = supportedTools[0].assetsForPin(map[string]envEntry{"Z3_LINUX_AMD64": {Value: "z3-5.4.2@abc"}})
		require.ErrorContains(t, err, "missing Z3_LINUX_AMD64_GLIBC")

		// RefreshTool rejecting sidecar browser_download_url.
		f.latestByRepo["koalaman/shellcheck"] = fakeRelease{
			tag: testShellcheckVer,
			assets: []fakeAsset{
				{name: testShellcheckAsset, body: []byte("ok")},
			},
		}
		f.releasesByTag["koalaman/shellcheck:v0.12.0"] = fakeRelease{
			tag: testShellcheckVer,
			assets: []fakeAsset{
				{name: testShellcheckAsset, body: []byte("ok")},
			},
		}
		// Refresh with custom server returning a sidecar URL for an archive name.
		sidecarURLSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: testShellcheckVer,
				Assets: []githubAsset{
					{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "https://example.invalid/shellcheck.tar.xz.sha256",
					},
				},
			})
		}))
		t.Cleanup(sidecarURLSrv.Close)
		scOpts := ClientOptions{HTTPClient: sidecarURLSrv.Client(), GitHubAPIBase: sidecarURLSrv.URL, GitHubBase: sidecarURLSrv.URL}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", scOpts)
		require.ErrorContains(t, err, "refusing sidecar asset")
		_, err = verifyReleaseTool(context.Background(), normalizeClientOptions(scOpts), supportedTools[4], map[string]envEntry{
			"SHELLCHECK_LINUX_AMD64": {Value: "v0.12.0@" + strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "points to a sidecar asset")

		// VerifyUpstream invalid env syntax and refreshHextra tarball error.
		badDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badDir, ".config"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(badDir, toolVersionsRelPath), []byte("BROKEN\n"), 0o644))
		_, err = VerifyUpstream(context.Background(), badDir, opts)
		require.ErrorContains(t, err, "invalid assignment line")

		delete(f.tarballs, "/imfing/hextra/archive/adf732f8d97cb8e149d4aba232a449d41cd9e38c.tar.gz")
		_, err = RefreshTool(context.Background(), dir, "hextra", testShellcheckVer[:1]+"0.13.0", opts)
		require.ErrorContains(t, err, "HTTP 404")
	})
}

func TestSelectZ3RefreshAssetsHonorsPreferredGlibcRegardlessOfOrder(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	f.releasesByTag["Z3Prover/z3:z3-5.5.0"] = fakeRelease{
		tag: "z3-5.5.0",
		assets: []fakeAsset{
			{name: "z3-5.5.0-x64-glibc-2.43.zip", body: []byte("z3-243")},
			{name: "z3-5.5.0-x64-glibc-2.45.zip", body: []byte("z3-245")},
		},
	}
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}
	out, err := RefreshTool(context.Background(), dir, "z3", "5.5.0", opts)
	require.NoError(t, err)
	assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")
}

func TestUpstreamAdditionalEdgeAndTransportErrors(t *testing.T) {
	t.Parallel()

	t.Run("refresh_and_verify_transport_and_asset_failures", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Non-matching asset skipped by selectZ3RefreshAssets + compareGlibc non-numeric 2-part branch.
		f.releasesByTag["Z3Prover/z3:z3-5.6.0"] = fakeRelease{
			tag: "z3-5.6.0",
			assets: []fakeAsset{
				{name: "z3-5.6.0-x64-win.zip", body: []byte("win")},
				{name: "z3-5.6.0-x64-glibc-2.43.zip", body: []byte("z3-243")},
			},
		}
		out, err := RefreshTool(context.Background(), dir, "z3", "5.6.0", opts)
		require.NoError(t, err)
		assert.Contains(t, out, "Z3_LINUX_AMD64=z3-5.6.0@")
		assert.Greater(t, compareGlibc("2.x", "2.43"), 0)

		// readPreferredZ3Glibc returns empty on malformed env file.
		badRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badRoot, ".config"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(badRoot, toolVersionsRelPath), []byte("BROKEN\n"), 0o644))
		assert.Equal(t, "", readPreferredZ3Glibc(badRoot))

		// RefreshTool download failure when asset URL is unreachable / 404.
		brokenAssetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/releases/latest") {
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: testShellcheckVer,
					Assets: []githubAsset{{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "http://" + r.Host + "/missing-asset",
					}},
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(brokenAssetSrv.Close)
		brokenOpts := ClientOptions{
			HTTPClient:    brokenAssetSrv.Client(),
			GitHubAPIBase: brokenAssetSrv.URL,
			GitHubBase:    brokenAssetSrv.URL,
		}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", brokenOpts)
		require.ErrorContains(t, err, "HTTP 404")

		// verifyReleaseTool fetchReleaseByTag error, sidecar assetName guard, and download failure.
		delete(f.releasesByTag, "koalaman/shellcheck:v0.12.0")
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.ErrorContains(t, err, "HTTP 404")

		sidecarPinTool := toolDefinition{
			name:       "synthetic",
			repo:       "org/repo",
			releaseTag: identityTag,
			assetsForPin: func(_ map[string]envEntry) ([]assetSpec, error) {
				return []assetSpec{{key: "SYNTH", assetName: "foo.sha256", pinnedVal: strings.Repeat("a", sha256HexLen)}}, nil
			},
		}
		f.releasesByTag["org/repo:"] = fakeRelease{tag: "v1"}
		_, err = verifyReleaseTool(context.Background(), normalizeClientOptions(opts), sidecarPinTool, map[string]envEntry{})
		require.ErrorContains(t, err, "sidecar asset \"foo.sha256\" is forbidden")

		// Broken tagBrokenSrv for /releases/tags/... -> return release pointing to /missing-asset.
		tagBrokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/releases/tags/") {
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: testShellcheckVer,
					Assets: []githubAsset{{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "http://" + r.Host + "/missing-asset",
					}},
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(tagBrokenSrv.Close)
		_, err = verifyReleaseTool(
			context.Background(),
			normalizeClientOptions(ClientOptions{HTTPClient: tagBrokenSrv.Client(), GitHubAPIBase: tagBrokenSrv.URL, GitHubBase: tagBrokenSrv.URL}),
			supportedTools[4],
			map[string]envEntry{"SHELLCHECK_LINUX_AMD64": {Value: testShellcheckVer + "@" + strings.Repeat("a", sha256HexLen)}},
		)
		require.ErrorContains(t, err, "HTTP 404")

		// verifyHextra tag lookup failure and tarball download failure.
		delete(f.annotatedTag, "imfing/hextra:v0.13.0")
		delete(f.tagCommit, "imfing/hextra:v0.13.0")
		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE":         {Value: "v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c"},
			"HEXTRA_TARBALL_SHA256": {Value: strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "HTTP 404")
		_, err = RefreshTool(context.Background(), dir, "hextra", "0.13.0", opts)
		require.ErrorContains(t, err, "HTTP 404")

		f.tagCommit["imfing/hextra:v0.13.0"] = "adf732f8d97cb8e149d4aba232a449d41cd9e38c"
		delete(f.tarballs, "/imfing/hextra/archive/adf732f8d97cb8e149d4aba232a449d41cd9e38c.tar.gz")
		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE":         {Value: "v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c"},
			"HEXTRA_TARBALL_SHA256": {Value: strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "HEXTRA_TARBALL_SHA256: HTTP 404")

		// findMatchingSidecar skips sidecar without BrowserDownloadURL and Digest.
		assert.Equal(t, "", findMatchingSidecar(context.Background(), normalizeClientOptions(opts), []githubAsset{
			{Name: "empty.sha256"},
		}, strings.Repeat("a", sha256HexLen)))

		// fetchLatestPrefixedRelease HTTP error.
		_, err = fetchLatestPrefixedRelease(context.Background(), normalizeClientOptions(brokenOpts), "verus-lang/verus", "release/", nil)
		require.ErrorContains(t, err, "HTTP 404")
	})

	t.Run("annotated_tag_lookup_error_oversized_api_and_stream_failures", func(t *testing.T) {
		t.Parallel()
		var gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/imfing/hextra/git/ref/tags/v0.13.0":
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: "missing-tag-obj"},
				})
			case "/oversized-json":
				_, _ = w.Write(make([]byte, maxAPIBodyBytes+1))
			case "/broken-body":
				w.Header().Set("Content-Length", "100")
				_, _ = w.Write([]byte("short"))
			case "/auth-asset":
				gotAuth = r.Header.Get("Authorization")
				_, _ = w.Write([]byte("hello"))
			default:
				http.NotFound(w, r)
			}
		}))

		rc := normalizeClientOptions(ClientOptions{
			HTTPClient:    srv.Client(),
			GitHubAPIBase: srv.URL,
			GitHubBase:    srv.URL,
			Token:         "unit-test-token",
		})
		_, err := resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "v0.13.0")
		require.ErrorContains(t, err, "HTTP 404")

		var dst map[string]any
		err = fetchJSON(context.Background(), rc, srv.URL+"/oversized-json", &dst)
		require.ErrorContains(t, err, "exceeded")

		err = fetchJSON(context.Background(), rc, srv.URL+"/broken-body", &dst)
		require.Error(t, err)

		sha, err := streamSHA256(context.Background(), rc, srv.URL+"/auth-asset", maxAssetBytes, true)
		require.NoError(t, err)
		assert.Equal(t, sha256Hex([]byte("hello")), sha)
		assert.Equal(t, "Bearer unit-test-token", gotAuth)

		_, err = streamSHA256(context.Background(), rc, srv.URL+"/broken-body", maxAssetBytes, false)
		require.Error(t, err)

		// Close server to exercise Do(req) transport error paths in fetchJSON and streamSHA256.
		srv.Close()
		err = fetchJSON(context.Background(), rc, srv.URL+"/auth-asset", &dst)
		require.Error(t, err)
		_, err = streamSHA256(context.Background(), rc, srv.URL+"/auth-asset", maxAssetBytes, false)
		require.Error(t, err)
	})
}

func testClientOpts(f *fakeUpstreamServer) ClientOptions {
	return ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}
}

func copyRepoFileForTest(t *testing.T, dstRoot, rel string, perm os.FileMode) {
	t.Helper()
	srcPath := filepath.Join("..", "..", rel)
	data, err := os.ReadFile(srcPath)
	require.NoError(t, err)
	dstPath := filepath.Join(dstRoot, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(dstPath), dirPerm))
	require.NoError(t, os.WriteFile(dstPath, data, perm))
}

func populateCompleteFakeRepoForWrite(t *testing.T, f *fakeUpstreamServer) string {
	t.Helper()
	dir := populateFullFakeRepo(t, f)
	copyRepoFileForTest(t, dir, renovateRelPath, envFilePerm)
	copyRepoFileForTest(t, dir, installZ3RelPath, envFilePerm)

	// Merge fake upstream pin values into a complete template from the real .config/tool-versions.env
	// so all required non-upstream pins and # renovate: / # managed-by: headers remain intact.
	fakeRaw, err := os.ReadFile(filepath.Join(dir, toolVersionsRelPath))
	require.NoError(t, err)
	_, fakeMap, err := parseEnvEntries(string(fakeRaw))
	require.NoError(t, err)

	realRaw, err := os.ReadFile(filepath.Join("..", "..", toolVersionsRelPath))
	require.NoError(t, err)
	updates := make([]envUpdate, 0, len(fakeMap))
	for k, e := range fakeMap {
		updates = append(updates, envUpdate{key: k, value: e.Value})
	}
	mergedEnv, err := applyEnvUpdates(string(realRaw), updates)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, toolVersionsRelPath), []byte(mergedEnv), envFilePerm))

	bootRaw, err := os.ReadFile(filepath.Join("..", "..", installBootRelPath))
	require.NoError(t, err)
	bootStr := strings.Replace(
		string(bootRaw),
		findBootCosignPin(t, string(bootRaw), "cosign_amd64"),
		fakeMap["COSIGN_LINUX_AMD64"].Value,
		1,
	)
	bootStr = strings.Replace(
		bootStr,
		findBootCosignPin(t, string(bootRaw), "cosign_arm64"),
		fakeMap["COSIGN_LINUX_ARM64"].Value,
		1,
	)
	const bootPerm = 0o755
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), dirPerm))
	require.NoError(t, os.WriteFile(filepath.Join(dir, installBootRelPath), []byte(bootStr), bootPerm))
	return dir
}

func findBootCosignPin(t *testing.T, content, varName string) string {
	t.Helper()
	for line := range strings.Lines(content) {
		m := reBootCosignLine.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if len(m) == submatchPair && m[1] == varName {
			return m[2]
		}
	}
	t.Fatalf("missing %s pin in %s", varName, installBootRelPath)
	return ""
}

func TestFetchLatestPrefixedAndLatestReleaseFiltersDraftAndPrerelease(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	rc := normalizeClientOptions(testClientOpts(f))

	verusTool, err := findToolDefinition("verus")
	require.NoError(t, err)

	f.listByRepo["verus-lang/verus"] = []fakeRelease{
		{tag: "release/rolling/0.2026.12.10"},
		{tag: "release/0.2026.12.09.aaaaaaa", draft: true},
		{tag: "release/0.2026.12.08.bbbbbbb", prerelease: true},
		{tag: "other/1.0.0"},
		{tag: testVerusReleaseTag},
	}
	rel, err := fetchLatestPrefixedRelease(
		context.Background(),
		rc,
		verusTool.repo,
		verusTool.latestTagPrefix,
		verusTool.latestTagPattern,
	)
	require.NoError(t, err)
	assert.Equal(t, testVerusReleaseTag, rel.TagName)

	f.mu.Lock()
	f.listByRepo["verus-lang/verus"] = []fakeRelease{
		{tag: "release/rolling/0.2026.12.10"},
		{tag: "release/0.2026.12.09.aaaaaaa", draft: true},
	}
	f.latestByRepo["Z3Prover/z3"] = fakeRelease{tag: "z3-9.9.9", prerelease: true}
	f.mu.Unlock()

	_, err = fetchLatestPrefixedRelease(
		context.Background(),
		rc,
		verusTool.repo,
		verusTool.latestTagPrefix,
		verusTool.latestTagPattern,
	)
	require.ErrorContains(t, err, "no published release found")

	_, err = fetchLatestRelease(context.Background(), rc, "Z3Prover/z3")
	require.ErrorContains(t, err, "is draft or prerelease")
}

func TestRefreshToolWriteUpdatesAtomicallyAndPreservesOnFailure(t *testing.T) {
	t.Parallel()

	t.Run("updates_verus_and_cosign_with_install_script", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateCompleteFakeRepoForWrite(t, f)
		envPath := filepath.Join(dir, toolVersionsRelPath)
		require.NoError(t, CheckStatic(dir))

		newVerusAmd := []byte("new-verus-x86")
		newVerusArm := []byte("new-verus-arm64")
		newVerusTag := testVerusReleaseTag
		verusRel := fakeRelease{
			tag: newVerusTag,
			assets: []fakeAsset{
				{
					name:      "verus-0.2026.12.06.d8ac11a-x86-linux.zip",
					body:      newVerusAmd,
					apiDigest: "sha256:" + sha256Hex(newVerusAmd),
				},
				{
					name:      "verus-0.2026.12.06.d8ac11a-arm64-linux.zip",
					body:      newVerusArm,
					apiDigest: "sha256:" + sha256Hex(newVerusArm),
				},
			},
		}
		newCosignAmd := []byte("new-cosign-amd64")
		newCosignArm := []byte("new-cosign-arm64")
		cosignRel := fakeRelease{
			tag: "v3.2.0",
			assets: []fakeAsset{
				{
					name:      "cosign-linux-amd64",
					body:      newCosignAmd,
					apiDigest: "sha256:" + sha256Hex(newCosignAmd),
				},
				{
					name:      "cosign-linux-arm64",
					body:      newCosignArm,
					apiDigest: "sha256:" + sha256Hex(newCosignArm),
				},
			},
		}
		f.mu.Lock()
		f.releasesByTag["verus-lang/verus:"+newVerusTag] = verusRel
		f.releasesByTag["sigstore/cosign:v3.2.0"] = cosignRel
		f.latestByRepo["sigstore/cosign"] = cosignRel
		f.mu.Unlock()

		rendered, err := RefreshToolWrite(context.Background(), dir, "verus", "v0.2026.12.06.d8ac11a", testClientOpts(f))
		require.NoError(t, err)
		assert.Contains(t, rendered, "VERUS_LINUX_AMD64=v0.2026.12.06.d8ac11a@"+sha256Hex(newVerusAmd))

		rendered, err = RefreshToolWrite(context.Background(), dir, "cosign", "", testClientOpts(f))
		require.NoError(t, err)
		assert.Contains(t, rendered, "COSIGN_LINUX_AMD64=v3.2.0@"+sha256Hex(newCosignAmd))

		updatedEnv, err := os.ReadFile(envPath)
		require.NoError(t, err)
		assert.Contains(t, string(updatedEnv),
			"# renovate: datasource=custom.verus-linux depName=verus-lang/verus\nVERUS_LINUX_AMD64=v0.2026.12.06.d8ac11a@"+sha256Hex(newVerusAmd))
		assert.Contains(t, string(updatedEnv), "VERUS_LINUX_ARM64=v0.2026.12.06.d8ac11a@"+sha256Hex(newVerusArm))
		assert.Contains(t, string(updatedEnv), "COSIGN_LINUX_ARM64=v3.2.0@"+sha256Hex(newCosignArm))

		updatedBoot, err := os.ReadFile(filepath.Join(dir, installBootRelPath))
		require.NoError(t, err)
		assert.Contains(t, string(updatedBoot), "readonly cosign_amd64='v3.2.0@"+sha256Hex(newCosignAmd)+"'")
		assert.Contains(t, string(updatedBoot), "readonly cosign_arm64='v3.2.0@"+sha256Hex(newCosignArm)+"'")
		const bootPerm = 0o755
		bootInfo, err := os.Stat(filepath.Join(dir, installBootRelPath))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(bootPerm), bootInfo.Mode().Perm())
		require.NoError(t, CheckStatic(dir))
	})

	t.Run("preserves_original_on_missing_key_or_invalid_candidate", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateCompleteFakeRepoForWrite(t, f)
		envPath := filepath.Join(dir, toolVersionsRelPath)

		origBytes, err := os.ReadFile(envPath)
		require.NoError(t, err)
		brokenEnv := strings.Replace(string(origBytes), "HEXTRA_SOURCE=", "REMOVED_HEXTRA=", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(brokenEnv), envFilePerm))

		_, err = RefreshToolWrite(context.Background(), dir, "hextra", "", testClientOpts(f))
		require.ErrorContains(t, err, "HEXTRA_SOURCE")
		afterErr, err := os.ReadFile(envPath)
		require.NoError(t, err)
		assert.Equal(t, brokenEnv, string(afterErr))

		// Inject a # renovate: header above HEXTRA_SOURCE so validateCandidateEnvBytes rejects
		// an unauthorized Renovate annotation on a workflow-managed paired-digest pin.
		badHeaderEnv := strings.Replace(
			string(origBytes),
			"# managed-by: tool-pin-updates.yml (paired archive SHA-256; run: task refresh-tool-pin TOOL=hextra)\nHEXTRA_SOURCE=",
			"# renovate: datasource=github-tags depName=imfing/hextra\nHEXTRA_SOURCE=",
			1,
		)
		require.NotEqual(t, string(origBytes), badHeaderEnv)
		require.NoError(t, os.WriteFile(envPath, []byte(badHeaderEnv), envFilePerm))
		_, err = RefreshToolWrite(context.Background(), dir, "hugo", "", testClientOpts(f))
		require.ErrorContains(t, err, "must not carry a # renovate annotation")
		afterBad, err := os.ReadFile(envPath)
		require.NoError(t, err)
		assert.Equal(t, badHeaderEnv, string(afterBad))

		_, err = RefreshToolWrite(context.Background(), " ", "verus", "", testClientOpts(f))
		require.ErrorContains(t, err, "repository root is required")
	})
}

func TestVerifyUpstreamToolsAndChangedSelection(t *testing.T) {
	t.Parallel()

	t.Run("selective_tools", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)

		var hitPaths []string
		var hitMu sync.Mutex
		inner := f.server.Config.Handler
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitMu.Lock()
			hitPaths = append(hitPaths, r.URL.Path)
			hitMu.Unlock()
			inner.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		opts := ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL}

		none, err := VerifyUpstreamTools(context.Background(), dir, []string{"  "}, opts)
		require.NoError(t, err)
		assert.Empty(t, none)
		assert.Empty(t, hitPaths)

		_, err = VerifyUpstreamTools(context.Background(), dir, []string{"unknown"}, opts)
		require.ErrorContains(t, err, "unsupported tool")

		res, err := VerifyUpstreamTools(context.Background(), dir, []string{"VERUS", "hextra", "verus"}, opts)
		require.NoError(t, err)
		const verusPlusHextraResults = 4
		assert.Len(t, res, verusPlusHextraResults)
		for _, p := range hitPaths {
			assert.NotContains(t, p, "koalaman/shellcheck")
			assert.NotContains(t, p, "gohugoio/hugo")
		}
	})

	t.Run("changed_from_verification_and_guardrails", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		curPath := filepath.Join(dir, toolVersionsRelPath)
		curBytes, err := os.ReadFile(curPath)
		require.NoError(t, err)

		prevPath := filepath.Join(t.TempDir(), "prev.env")
		require.NoError(t, os.WriteFile(prevPath, curBytes, envFilePerm))

		// No pin changed and includeCosign=false -> zero upstream verification results.
		res, err := VerifyUpstreamChanged(context.Background(), dir, prevPath, false, testClientOpts(f))
		require.NoError(t, err)
		assert.Empty(t, res)

		// includeCosign=true verifies both cosign architectures even when env files match.
		res, err = VerifyUpstreamChanged(context.Background(), dir, prevPath, true, testClientOpts(f))
		require.NoError(t, err)
		assert.Len(t, res, 2)
		for _, r := range res {
			assert.Equal(t, "cosign", r.Tool)
		}

		// Changing only VERUS_LINUX_AMD64 still catches a stale VERUS_LINUX_ARM64 digest.
		prevModified := strings.Replace(
			string(curBytes),
			"VERUS_LINUX_AMD64=v0.2026.11.29.f823b28@",
			"VERUS_LINUX_AMD64=v0.2026.11.28.0000000@",
			1,
		)
		require.NoError(t, os.WriteFile(prevPath, []byte(prevModified), envFilePerm))
		_, entryMap, err := parseEnvEntries(string(curBytes))
		require.NoError(t, err)
		staleArmEnv := strings.Replace(
			string(curBytes),
			entryMap["VERUS_LINUX_ARM64"].Value,
			"v0.2026.11.29.f823b28@"+strings.Repeat("0", sha256HexLen),
			1,
		)
		require.NoError(t, os.WriteFile(curPath, []byte(staleArmEnv), envFilePerm))
		_, err = VerifyUpstreamChanged(context.Background(), dir, prevPath, false, testClientOpts(f))
		require.ErrorContains(t, err, "VERUS_LINUX_ARM64")

		// Restore valid current env and confirm Z3_LINUX_AMD64_GLIBC change triggers Z3 check.
		require.NoError(t, os.WriteFile(curPath, curBytes, envFilePerm))
		prevZ3Glibc := strings.Replace(string(curBytes), "Z3_LINUX_AMD64_GLIBC=2.43", "Z3_LINUX_AMD64_GLIBC=2.39", 1)
		require.NoError(t, os.WriteFile(prevPath, []byte(prevZ3Glibc), envFilePerm))
		res, err = VerifyUpstreamChanged(context.Background(), dir, prevPath, false, testClientOpts(f))
		require.NoError(t, err)
		require.Len(t, res, 1)
		assert.Equal(t, "z3", res[0].Tool)

		// Validation error paths.
		_, err = VerifyUpstreamChanged(context.Background(), dir, " ", false, testClientOpts(f))
		require.ErrorContains(t, err, "previous env path is required")

		_, err = VerifyUpstreamChanged(context.Background(), dir, filepath.Join(dir, "missing.env"), false, testClientOpts(f))
		require.ErrorContains(t, err, "stating previous env")

		hugePath := filepath.Join(t.TempDir(), "huge.env")
		require.NoError(t, os.WriteFile(hugePath, make([]byte, maxConfigFileBytes+1), envFilePerm))
		_, err = VerifyUpstreamChanged(context.Background(), dir, hugePath, false, testClientOpts(f))
		require.ErrorContains(t, err, "exceeds")
	})
}

func TestCheckManagedUpdates(t *testing.T) {
	t.Parallel()

	t.Run("all_up_to_date", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		outDir := filepath.Join(t.TempDir(), "out")

		hasUpdates, err := CheckManagedUpdates(context.Background(), dir, outDir, "", testClientOpts(f))
		require.NoError(t, err)
		assert.False(t, hasUpdates)

		reportBytes, err := os.ReadFile(filepath.Join(outDir, "updates.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(reportBytes), "hextra: up to date")
		_, statErr := os.Stat(filepath.Join(outDir, "tool-versions.env.candidate"))
		assert.True(t, os.IsNotExist(statErr))

		verusOut := filepath.Join(t.TempDir(), "verus-out")
		hasVerusUpdates, err := CheckManagedUpdates(context.Background(), dir, verusOut, "verus", testClientOpts(f))
		require.NoError(t, err)
		assert.False(t, hasVerusUpdates)
		verusReport, err := os.ReadFile(filepath.Join(verusOut, "updates.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(verusReport), "verus: up to date")
	})

	t.Run("detects_updates_and_writes_validated_candidate", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateCompleteFakeRepoForWrite(t, f)

		// Bump verus (with rolling + prerelease decoys), z3 (matching preferred glibc 2.43), and hextra.
		newVerusAmd := []byte("verus-new-x86")
		newVerusArm := []byte("verus-new-arm64")
		newVerusTag := testVerusReleaseTag
		newVerusRel := fakeRelease{
			tag: newVerusTag,
			assets: []fakeAsset{
				{
					name:      "verus-0.2026.12.06.d8ac11a-x86-linux.zip",
					body:      newVerusAmd,
					apiDigest: "sha256:" + sha256Hex(newVerusAmd),
				},
				{
					name:      "verus-0.2026.12.06.d8ac11a-arm64-linux.zip",
					body:      newVerusArm,
					apiDigest: "sha256:" + sha256Hex(newVerusArm),
				},
			},
		}
		newZ3Body := []byte("z3-5.5.0-243")
		newZ3Other := []byte("z3-5.5.0-239")
		newZ3Rel := fakeRelease{
			tag: "z3-5.5.0",
			assets: []fakeAsset{
				{
					name:      "z3-5.5.0-x64-glibc-2.39.zip",
					body:      newZ3Other,
					apiDigest: "sha256:" + sha256Hex(newZ3Other),
				},
				{
					name:      "z3-5.5.0-x64-glibc-2.43.zip",
					body:      newZ3Body,
					apiDigest: "sha256:" + sha256Hex(newZ3Body),
				},
			},
		}
		newHextraCommit := strings.Repeat("b", gitSHALen)
		newHextraTar := []byte("hextra-0.14.0")

		f.mu.Lock()
		f.releasesByTag["verus-lang/verus:"+newVerusTag] = newVerusRel
		f.listByRepo["verus-lang/verus"] = []fakeRelease{
			{tag: "release/rolling/0.2026.12.07"},
			{tag: "release/0.2026.12.07.fffffff", prerelease: true},
			newVerusRel,
		}
		f.releasesByTag["Z3Prover/z3:z3-5.5.0"] = newZ3Rel
		f.latestByRepo["Z3Prover/z3"] = newZ3Rel
		f.latestByRepo["imfing/hextra"] = fakeRelease{tag: "v0.14.0"}
		f.tagCommit["imfing/hextra:v0.14.0"] = newHextraCommit
		f.tarballs["/imfing/hextra/archive/"+newHextraCommit+".tar.gz"] = newHextraTar
		f.mu.Unlock()

		// Default unfiltered check targets PairedDigestManagedTools (hextra).
		outDir := filepath.Join(t.TempDir(), "hextra-updates")
		hasUpdates, err := CheckManagedUpdates(context.Background(), dir, outDir, "", testClientOpts(f))
		require.NoError(t, err)
		assert.True(t, hasUpdates)

		reportBytes, err := os.ReadFile(filepath.Join(outDir, "updates.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(reportBytes), "hextra: update available (v0.13.0 -> v0.14.0)")

		candBytes, err := os.ReadFile(filepath.Join(outDir, "tool-versions.env.candidate"))
		require.NoError(t, err)
		entries, entryMap, err := parseEnvEntries(string(candBytes))
		require.NoError(t, err)
		assert.Empty(t, validatePinSpecs(entries, entryMap))
		assert.Equal(t, "v0.14.0@"+newHextraCommit, entryMap["HEXTRA_SOURCE"].Value)
		assert.Equal(t, sha256Hex(newHextraTar), entryMap["HEXTRA_TARBALL_SHA256"].Value)
		assert.Equal(t, "v0.2026.11.29.f823b28", strings.Split(entryMap["VERUS_LINUX_AMD64"].Value, "@")[0])

		// Explicit tool filters work for custom-datasource tools (verus, z3).
		verusOnlyDir := filepath.Join(t.TempDir(), "verus-only")
		hasUpdates, err = CheckManagedUpdates(context.Background(), dir, verusOnlyDir, "verus", testClientOpts(f))
		require.NoError(t, err)
		assert.True(t, hasUpdates)
		verusReport, err := os.ReadFile(filepath.Join(verusOnlyDir, "updates.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(verusReport), "verus: update available (v0.2026.11.29.f823b28 -> v0.2026.12.06.d8ac11a)")
		verusCand, err := os.ReadFile(filepath.Join(verusOnlyDir, "tool-versions.env.candidate"))
		require.NoError(t, err)
		_, verusMap, err := parseEnvEntries(string(verusCand))
		require.NoError(t, err)
		assert.Equal(t, "v0.2026.12.06.d8ac11a@"+sha256Hex(newVerusAmd), verusMap["VERUS_LINUX_AMD64"].Value)
		assert.Equal(t, "z3-5.4.2", strings.Split(verusMap["Z3_LINUX_AMD64"].Value, "@")[0])

		z3OnlyDir := filepath.Join(t.TempDir(), "z3-only")
		hasUpdates, err = CheckManagedUpdates(context.Background(), dir, z3OnlyDir, "z3", testClientOpts(f))
		require.NoError(t, err)
		assert.True(t, hasUpdates)
		z3Cand, err := os.ReadFile(filepath.Join(z3OnlyDir, "tool-versions.env.candidate"))
		require.NoError(t, err)
		_, z3Map, err := parseEnvEntries(string(z3Cand))
		require.NoError(t, err)
		assert.Equal(t, "z3-5.5.0@"+sha256Hex(newZ3Body), z3Map["Z3_LINUX_AMD64"].Value)

		_, err = CheckManagedUpdates(context.Background(), dir, "", "verus", testClientOpts(f))
		require.ErrorContains(t, err, "output directory is required")
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), "unknown-tool", testClientOpts(f))
		require.ErrorContains(t, err, "unsupported tool")
	})
}

func TestManagedUpdateAndWriteEdgeErrors(t *testing.T) {
	t.Parallel()

	t.Run("refresh_write_missing_env_unsupported_and_cosign_absent_or_broken_boot", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		opts := testClientOpts(f)

		_, err := RefreshToolWrite(context.Background(), t.TempDir(), "verus", "", opts)
		require.ErrorContains(t, err, "reading "+toolVersionsRelPath)

		dir := populateCompleteFakeRepoForWrite(t, f)
		_, err = RefreshToolWrite(context.Background(), dir, "does-not-exist", "", opts)
		require.ErrorContains(t, err, "unsupported tool")

		// Remove scripts/install.sh so maybeUpdateBootstrapCosign takes os.IsNotExist and
		// validateCandidateEnvBytes hits the missing-boot fallback cleanly.
		bootPath := filepath.Join(dir, installBootRelPath)
		require.NoError(t, os.Remove(bootPath))
		newCosignAmd := []byte("cosign-no-boot-amd")
		newCosignArm := []byte("cosign-no-boot-arm")
		cosignRel := fakeRelease{
			tag: "v3.3.0",
			assets: []fakeAsset{
				{name: "cosign-linux-amd64", body: newCosignAmd, apiDigest: "sha256:" + sha256Hex(newCosignAmd)},
				{name: "cosign-linux-arm64", body: newCosignArm, apiDigest: "sha256:" + sha256Hex(newCosignArm)},
			},
		}
		f.mu.Lock()
		f.releasesByTag["sigstore/cosign:v3.3.0"] = cosignRel
		f.latestByRepo["sigstore/cosign"] = cosignRel
		f.mu.Unlock()

		_, err = RefreshToolWrite(context.Background(), dir, "cosign", "", opts)
		require.NoError(t, err)

		// Replacing scripts/install.sh with a non-empty directory breaks readRepoFile in maybeUpdateBootstrapCosign.
		require.NoError(t, os.MkdirAll(bootPath, dirPerm))
		_, err = RefreshToolWrite(context.Background(), dir, "cosign", "", opts)
		require.Error(t, err)

		// Replacing scripts/ with a regular file triggers non-IsNotExist os.Stat error (ENOTDIR).
		scriptsDir := filepath.Join(dir, "scripts")
		require.NoError(t, os.RemoveAll(scriptsDir))
		require.NoError(t, os.WriteFile(scriptsDir, []byte("not-a-dir"), envFilePerm))
		_, err = RefreshToolWrite(context.Background(), dir, "cosign", "", opts)
		require.Error(t, err)
	})

	t.Run("verify_changed_and_managed_updates_error_branches", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		opts := testClientOpts(f)

		// VerifyUpstreamChanged on directory prevEnvPath, bad prevEnv syntax, missing/bad cur env.
		curDir := populateFullFakeRepo(t, f)
		_, err := VerifyUpstreamChanged(context.Background(), curDir, t.TempDir(), false, opts)
		require.ErrorContains(t, err, "reading previous env")

		badPrev := filepath.Join(t.TempDir(), "bad.env")
		require.NoError(t, os.WriteFile(badPrev, []byte("BAD_LINE_WITHOUT_EQ\n"), envFilePerm))
		_, err = VerifyUpstreamChanged(context.Background(), curDir, badPrev, false, opts)
		require.ErrorContains(t, err, "parsing previous env")

		goodPrev := filepath.Join(t.TempDir(), "good.env")
		curRaw, err := os.ReadFile(filepath.Join(curDir, toolVersionsRelPath))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(goodPrev, curRaw, envFilePerm))

		_, err = VerifyUpstreamChanged(context.Background(), t.TempDir(), goodPrev, false, opts)
		require.ErrorContains(t, err, "reading "+toolVersionsRelPath)

		require.NoError(t, os.WriteFile(filepath.Join(curDir, toolVersionsRelPath), []byte("BROKEN\n"), envFilePerm))
		_, err = VerifyUpstreamChanged(context.Background(), curDir, goodPrev, false, opts)
		require.ErrorContains(t, err, "invalid assignment line")

		// CheckManagedUpdates repo/env/outDir/upstream error paths.
		_, err = CheckManagedUpdates(context.Background(), t.TempDir(), t.TempDir(), "verus", opts)
		require.ErrorContains(t, err, "reading "+toolVersionsRelPath)

		badRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badRoot, ".config"), dirPerm))
		require.NoError(t, os.WriteFile(filepath.Join(badRoot, toolVersionsRelPath), []byte("BAD\n"), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), badRoot, t.TempDir(), "verus", opts)
		require.ErrorContains(t, err, "invalid assignment line")

		dir := populateCompleteFakeRepoForWrite(t, f)
		fileBlockingOut := filepath.Join(t.TempDir(), "blocked-out")
		require.NoError(t, os.WriteFile(fileBlockingOut, []byte("file"), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, fileBlockingOut, "verus", opts)
		require.ErrorContains(t, err, "creating output directory")

		// Z3 with different Z3_LINUX_AMD64_GLIBC triggers update even on same Z3 version.
		envPath := filepath.Join(dir, toolVersionsRelPath)
		validEnv, err := os.ReadFile(envPath)
		require.NoError(t, err)
		staleGlibcEnv := strings.Replace(string(validEnv), "Z3_LINUX_AMD64_GLIBC=2.43", "Z3_LINUX_AMD64_GLIBC=2.39", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(staleGlibcEnv), envFilePerm))
		f.mu.Lock()
		f.releasesByTag["Z3Prover/z3:z3-5.4.2"] = fakeRelease{
			tag: "z3-5.4.2",
			assets: []fakeAsset{
				{
					name:      "z3-5.4.2-x64-glibc-2.99.zip",
					body:      []byte("z3-299"),
					apiDigest: "sha256:" + sha256Hex([]byte("z3-299")),
				},
			},
		}
		f.latestByRepo["Z3Prover/z3"] = f.releasesByTag["Z3Prover/z3:z3-5.4.2"]
		f.mu.Unlock()
		z3UpdDir := filepath.Join(t.TempDir(), "z3-glibc")
		hasUpdates, err := CheckManagedUpdates(context.Background(), dir, z3UpdDir, "z3", opts)
		require.NoError(t, err)
		assert.True(t, hasUpdates)

		// Blocking updates.txt or tool-versions.env.candidate with non-empty directories exercises writeFileAtomic errors.
		blockedReportOut := filepath.Join(t.TempDir(), "blocked-report")
		require.NoError(t, os.MkdirAll(filepath.Join(blockedReportOut, "updates.txt"), dirPerm))
		require.NoError(t, os.WriteFile(filepath.Join(blockedReportOut, "updates.txt", "keep"), []byte("1"), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, blockedReportOut, "z3", opts)
		require.ErrorContains(t, err, "writing")

		blockedCandOut := filepath.Join(t.TempDir(), "blocked-cand")
		require.NoError(t, os.MkdirAll(filepath.Join(blockedCandOut, "tool-versions.env.candidate"), dirPerm))
		require.NoError(t, os.WriteFile(filepath.Join(blockedCandOut, "tool-versions.env.candidate", "keep"), []byte("1"), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, blockedCandOut, "z3", opts)
		require.ErrorContains(t, err, "writing")

		// Corrupt install-z3.sh causes validateCandidateEnvBytes failure in CheckManagedUpdates.
		require.NoError(t, os.WriteFile(filepath.Join(dir, installZ3RelPath), []byte("glibc-2.39\n"), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, filepath.Join(t.TempDir(), "invalid-cand"), "z3", opts)
		require.ErrorContains(t, err, "validating candidate env")

		// checkOneManagedTool missing key / upstream error branches for hextra and verus.
		noHextra := strings.Replace(string(validEnv), "HEXTRA_SOURCE=", "OTHER_SRC=", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(noHextra), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), toolNameHextra, opts)
		require.ErrorContains(t, err, "missing HEXTRA_SOURCE")

		noVerus := strings.Replace(string(validEnv), "VERUS_LINUX_AMD64=", "OTHER_VERUS=", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(noVerus), envFilePerm))
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), "verus", opts)
		require.ErrorContains(t, err, "missing VERUS_LINUX_AMD64")

		require.NoError(t, os.WriteFile(envPath, validEnv, envFilePerm))
		f.mu.Lock()
		delete(f.tagCommit, "imfing/hextra:v0.13.0")
		delete(f.annotatedTag, "imfing/hextra:v0.13.0")
		f.latestByRepo["verus-lang/verus"] = fakeRelease{tag: testVerusReleaseTag}
		f.listByRepo["verus-lang/verus"] = []fakeRelease{{tag: testVerusReleaseTag}} // missing zip assets
		f.mu.Unlock()
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), toolNameHextra, opts)
		require.Error(t, err)
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), "verus", opts)
		require.ErrorContains(t, err, "not found in release")

		f.mu.Lock()
		delete(f.latestByRepo, "imfing/hextra")
		delete(f.listByRepo, "verus-lang/verus")
		f.mu.Unlock()
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), toolNameHextra, opts)
		require.Error(t, err)
		_, err = CheckManagedUpdates(context.Background(), dir, t.TempDir(), "verus", opts)
		require.Error(t, err)
	})

	t.Run("atomic_write_apply_env_and_read_preferred_glibc_edges", func(t *testing.T) {
		t.Parallel()
		err := writeFileAtomic(filepath.Join(t.TempDir(), "missing-parent", "out.env"), []byte("x"), envFilePerm)
		require.Error(t, err)

		nonEmptyTarget := filepath.Join(t.TempDir(), "dir-target")
		require.NoError(t, os.MkdirAll(nonEmptyTarget, dirPerm))
		require.NoError(t, os.WriteFile(filepath.Join(nonEmptyTarget, "keep"), []byte("1"), envFilePerm))
		err = writeFileAtomic(nonEmptyTarget, []byte("x"), envFilePerm)
		require.Error(t, err)

		out, err := applyEnvUpdates("line_without_equals\nFOO=old\n", []envUpdate{{key: "FOO", value: "new"}})
		require.NoError(t, err)
		assert.Equal(t, "line_without_equals\nFOO=new\n", out)

		assert.Equal(t, "", readPreferredZ3Glibc(" "))
		assert.Equal(t, "", readPreferredZ3Glibc(t.TempDir()))
		badGlibcRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badGlibcRoot, ".config"), dirPerm))
		require.NoError(t, os.WriteFile(filepath.Join(badGlibcRoot, toolVersionsRelPath), []byte("INVALID\n"), envFilePerm))
		assert.Equal(t, "", readPreferredZ3Glibc(badGlibcRoot))
	})
}
