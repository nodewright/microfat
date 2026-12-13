package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/toolpins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flagRoot           = "--root"
	flagRefresh        = "--refresh"
	flagTool           = "--tool"
	flagVerifyUpstream = "--verify-upstream"
	toolVerus          = "verus"
)

func TestRunStaticSuccessAndFailures(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := run([]string{flagRoot, filepath.Join("..", "..", "..")}, &stdout, &stderr)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "tool-pin-check: OK")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{flagRoot, filepath.Join(t.TempDir(), "missing")}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check failed")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"extra-arg"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "usage: tool-pin-check")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{flagVerifyUpstream, flagRefresh, "z3"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "cannot be combined")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--unknown-flag"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
}

func TestRunWithOptionsRefreshAndVerifyUpstreamError(t *testing.T) {
	t.Parallel()

	archive := []byte("cargo-deny-test-archive")
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/EmbarkStudios/cargo-deny/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "0.22.3",
				"assets": []map[string]any{
					{
						"name":                 "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
						"browser_download_url": "http://" + r.Host + "/amd64.tar.gz",
						"digest":               "sha256:" + digest,
					},
					{
						"name":                 "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz",
						"browser_download_url": "http://" + r.Host + "/arm64.tar.gz",
						"digest":               "sha256:" + digest,
					},
				},
			})
		case "/amd64.tar.gz", "/arm64.tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	opts := toolpins.ClientOptions{
		HTTPClient:    srv.Client(),
		GitHubAPIBase: srv.URL,
		GitHubBase:    srv.URL,
	}

	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{flagRefresh, "cargo-deny"}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "CARGO_DENY_LINUX_AMD64=0.22.3@"+digest)
	assert.Contains(t, stdout.String(), "CARGO_DENY_LINUX_ARM64=0.22.3@"+digest)

	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRefresh, "bad-tool"}, &stdout, &stderr, opts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check refresh error")

	stdout.Reset()
	stderr.Reset()
	root := filepath.Join("..", "..", "..")
	code = runWithOptions([]string{flagRoot, root, flagVerifyUpstream}, &stdout, &stderr, opts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check upstream verification failed")
}

func setupVerifiedFakeToolRepo(t *testing.T) (dir string, srv *httptest.Server, pins map[string]string, hexDigest string) {
	t.Helper()
	repoRoot := filepath.Join("..", "..", "..")
	dir = t.TempDir()
	const dirMode = 0o750
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), dirMode))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), dirMode))

	for _, rel := range []string{"renovate.json5", "scripts/install-z3.sh", "scripts/install.sh"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), data, 0o644))
	}

	payload := []byte("universal-payload")
	sum := sha256.Sum256(payload)
	hexDigest = hex.EncodeToString(sum[:])

	envData, err := os.ReadFile(filepath.Join(repoRoot, ".config", "tool-versions.env"))
	require.NoError(t, err)
	pins = make(map[string]string)
	lines := strings.Split(string(envData), "\n")
	const digestLen = 64
	for i, line := range lines {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		pins[k] = v
		if k == "HEXTRA_TARBALL_SHA256" {
			lines[i] = k + "=" + hexDigest
			continue
		}
		if k == "GOBRA_LINUX_AMD64" || k == "HOMEBREW_SOURCE" || k == "HEXTRA_SOURCE" {
			continue
		}
		if prefix, oldDigest, hasAt := strings.Cut(v, "@"); hasAt && len(oldDigest) == digestLen {
			lines[i] = k + "=" + prefix + "@" + hexDigest
		}
	}

	pinVersion := func(key string) string {
		val, ok := pins[key]
		require.True(t, ok, "missing key %s in .config/tool-versions.env", key)
		ver, _, _ := strings.Cut(val, "@")
		return ver
	}
	_, hextraCommit, hasCommit := strings.Cut(pins["HEXTRA_SOURCE"], "@")
	require.True(t, hasCommit, "expected HEXTRA_SOURCE version@commit")

	// Sync scripts/install.sh cosign pins with updated COSIGN_LINUX_*.
	bootPath := filepath.Join(dir, "scripts", "install.sh")
	bootData, err := os.ReadFile(bootPath)
	require.NoError(t, err)
	bootStr := regexp.MustCompile(`(readonly cosign_amd64=')[^']+(')`).
		ReplaceAllString(string(bootData), "${1}"+pinVersion("COSIGN_LINUX_AMD64")+"@"+hexDigest+"${2}")
	bootStr = regexp.MustCompile(`(readonly cosign_arm64=')[^']+(')`).
		ReplaceAllString(bootStr, "${1}"+pinVersion("COSIGN_LINUX_ARM64")+"@"+hexDigest+"${2}")
	require.NoError(t, os.WriteFile(bootPath, []byte(bootStr), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".config", "tool-versions.env"), []byte(strings.Join(lines, "\n")), 0o644))

	z3Ver := strings.TrimPrefix(pinVersion("Z3_LINUX_AMD64"), "z3-")
	z3Glibc := pins["Z3_LINUX_AMD64_GLIBC"]
	require.NotEmpty(t, z3Glibc)
	verusVer := strings.TrimPrefix(pinVersion("VERUS_LINUX_AMD64"), "v")
	auditVer := pinVersion("CARGO_AUDIT_LINUX_AMD64")
	denyVer := strings.TrimPrefix(pinVersion("CARGO_DENY_LINUX_AMD64"), "v")
	scVer := pinVersion("SHELLCHECK_LINUX_AMD64")
	kaniVer := strings.TrimPrefix(pinVersion("KANI_LINUX_AMD64"), "kani-")
	hugoVer := strings.TrimPrefix(pinVersion("HUGO_LINUX_AMD64"), "v")
	gitleaksVer := strings.TrimPrefix(pinVersion("GITLEAKS_LINUX_AMD64"), "v")

	assetNames := []string{
		fmt.Sprintf("z3-%s-x64-glibc-%s.zip", z3Ver, z3Glibc),
		fmt.Sprintf("verus-%s-x86-linux.zip", verusVer),
		fmt.Sprintf("verus-%s-arm64-linux.zip", verusVer),
		fmt.Sprintf("cargo-audit-x86_64-unknown-linux-musl-%s.tgz", auditVer),
		fmt.Sprintf("cargo-audit-aarch64-unknown-linux-gnu-%s.tgz", auditVer),
		fmt.Sprintf("cargo-deny-%s-x86_64-unknown-linux-musl.tar.gz", denyVer),
		fmt.Sprintf("cargo-deny-%s-aarch64-unknown-linux-musl.tar.gz", denyVer),
		fmt.Sprintf("shellcheck-%s.linux.x86_64.tar.xz", scVer),
		fmt.Sprintf("kani-%s-x86_64-unknown-linux-gnu.tar.gz", kaniVer),
		"elan-x86_64-unknown-linux-gnu.tar.gz",
		"cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz",
		"cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz",
		fmt.Sprintf("hugo_extended_%s_linux-amd64.tar.gz", hugoVer),
		fmt.Sprintf("hugo_extended_%s_linux-arm64.tar.gz", hugoVer),
		fmt.Sprintf("gitleaks_%s_linux_x64.tar.gz", gitleaksVer),
		"cdx-convert-linux-amd64",
		"cdx-convert-linux-arm64",
		"cosign-linux-amd64",
		"cosign-linux-arm64",
	}

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/git/ref/tags/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"type": "commit", "sha": hextraCommit},
			})
		case strings.HasSuffix(p, ".tar.gz") && strings.Contains(p, "/archive/"):
			_, _ = w.Write(payload)
		case strings.HasPrefix(p, "/asset/"):
			_, _ = w.Write(payload)
		case strings.Contains(p, "/releases/tags/"):
			_, tag, _ := strings.Cut(p, "/releases/tags/")
			assets := make([]map[string]any, 0, len(assetNames))
			for _, name := range assetNames {
				assets = append(assets, map[string]any{
					"name":                 name,
					"browser_download_url": "http://" + r.Host + "/asset/" + name,
					"digest":               "sha256:" + hexDigest,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": tag,
				"assets":   assets,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return dir, srv, pins, hexDigest
}

func TestRunVerifyUpstreamSuccess(t *testing.T) {
	t.Parallel()
	dir, srv, _, _ := setupVerifiedFakeToolRepo(t)

	opts := toolpins.ClientOptions{
		HTTPClient:    srv.Client(),
		GitHubAPIBase: srv.URL,
		GitHubBase:    srv.URL,
	}
	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{flagRoot, dir, flagVerifyUpstream}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "21 upstream release pins verified")
}

func TestFlagCombinationValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "write_without_refresh",
			args:    []string{"--write"},
			wantErr: "--write requires --refresh",
		},
		{
			name:    "changed_from_without_verify",
			args:    []string{"--changed-from", "prev.env"},
			wantErr: "--changed-from and --include-cosign require --verify-upstream",
		},
		{
			name:    "include_cosign_without_verify",
			args:    []string{"--include-cosign"},
			wantErr: "--changed-from and --include-cosign require --verify-upstream",
		},
		{
			name:    "tool_without_mode",
			args:    []string{flagTool, toolVerus},
			wantErr: "--tool requires --verify-upstream or --check-updates",
		},
		{
			name:    "tool_with_changed_from",
			args:    []string{flagVerifyUpstream, "--changed-from", "prev.env", flagTool, toolVerus},
			wantErr: "--tool cannot be combined with --changed-from",
		},
		{
			name:    "multiple_modes",
			args:    []string{flagVerifyUpstream, flagRefresh, toolVerus},
			wantErr: "--verify-upstream, --refresh, and --check-updates cannot be combined",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := runWithOptions(tc.args, &stdout, &stderr, toolpins.ClientOptions{})
			assert.Equal(t, 1, code)
			assert.Contains(t, stderr.String(), tc.wantErr)
		})
	}
}

func TestCLIRefreshWriteChangedAndCheckUpdates(t *testing.T) {
	t.Parallel()
	dir, srv, pins, hexDigest := setupVerifiedFakeToolRepo(t)
	opts := toolpins.ClientOptions{
		HTTPClient:    srv.Client(),
		GitHubAPIBase: srv.URL,
		GitHubBase:    srv.URL,
	}

	envPath := filepath.Join(dir, ".config", "tool-versions.env")
	origEnv, err := os.ReadFile(envPath)
	require.NoError(t, err)
	prevPath := filepath.Join(t.TempDir(), "prev.env")
	require.NoError(t, os.WriteFile(prevPath, origEnv, 0o644))

	// --changed-from with no diff succeeds with 0 changed pins.
	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{flagRoot, dir, flagVerifyUpstream, "--changed-from", prevPath}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "0 changed upstream release pins verified")

	// --include-cosign verifies both cosign architectures cleanly.
	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{
		flagRoot, dir, flagVerifyUpstream, "--changed-from", prevPath, "--include-cosign",
	}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "2 changed upstream release pins verified")

	// --tool filters upstream verification.
	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRoot, dir, flagVerifyUpstream, flagTool, "hextra"}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "2 upstream release pins verified")

	// --refresh --write atomically rewrites the targeted pin in place.
	hugoVer, _, _ := strings.Cut(pins["HUGO_LINUX_AMD64"], "@")
	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRoot, dir, flagRefresh, "hugo", "--version", hugoVer, "--write"}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "HUGO_LINUX_AMD64="+hugoVer+"@"+hexDigest)

	// --check-updates exits 0 when up to date and exits 1 when an update exists.
	curVerusVer, _, _ := strings.Cut(pins["VERUS_LINUX_AMD64"], "@")
	outDirUpToDate := filepath.Join(t.TempDir(), "up-to-date")
	latestSrv := makeLatestManagedFakeServer(t, curVerusVer)
	latestOpts := toolpins.ClientOptions{
		HTTPClient:    latestSrv.Client(),
		GitHubAPIBase: latestSrv.URL,
		GitHubBase:    latestSrv.URL,
	}
	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRoot, dir, "--check-updates", outDirUpToDate, flagTool, toolVerus}, &stdout, &stderr, latestOpts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "all managed paired-digest pins are up to date")

	outDirAvailable := filepath.Join(t.TempDir(), "updates-available")
	newerSrv := makeLatestManagedFakeServer(t, "v0.2099.01.01.abcdef1")
	newerOpts := toolpins.ClientOptions{
		HTTPClient:    newerSrv.Client(),
		GitHubAPIBase: newerSrv.URL,
		GitHubBase:    newerSrv.URL,
	}
	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRoot, dir, "--check-updates", outDirAvailable, flagTool, toolVerus}, &stdout, &stderr, newerOpts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "managed paired-digest updates available")

	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{flagRoot, filepath.Join(t.TempDir(), "missing"), "--check-updates", outDirAvailable},
		&stdout, &stderr, newerOpts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check update check error")
}

func makeLatestManagedFakeServer(t *testing.T, verusPinVer string) *httptest.Server {
	t.Helper()
	shortVer := strings.TrimPrefix(verusPinVer, "v")
	relTag := "release/" + shortVer
	assetNames := []string{
		"verus-" + shortVer + "-x86-linux.zip",
		"verus-" + shortVer + "-arm64-linux.zip",
	}
	payload := []byte("deterministic-test-payload")
	sum := sha256.Sum256(payload)
	hexDigest := fmt.Sprintf("%x", sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		assets := make([]map[string]any, 0, len(assetNames))
		for _, name := range assetNames {
			assets = append(assets, map[string]any{
				"name":                 name,
				"browser_download_url": "http://" + r.Host + "/asset/" + name,
				"digest":               "sha256:" + hexDigest,
			})
		}
		switch {
		case strings.HasPrefix(p, "/asset/"):
			_, _ = w.Write(payload)
		case strings.Contains(p, "/releases/tags/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": relTag, "assets": assets})
		case strings.Contains(p, "/releases"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"tag_name": relTag, "assets": assets}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}
