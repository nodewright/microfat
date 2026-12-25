package pack

import (
	"bytes"
	"context"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rustBenchCrateName         = "microfat-rust-bench"
	rustBenchDictSize          = 32 * 1024
	rustBenchEpoch       int64 = 1735000000
	rustBenchFileMode          = 0o600
	rustBenchPercent           = 100.0
	rustBenchMinVariants       = 2
	rustBenchWorkerCap         = 2
)

type rustBenchFixture struct {
	targetArch string
	targetTri  string
	stubPath   string
	stubSize   int64
	levels     []string
	variants   map[string]string
	rawByLevel map[string][]byte
	rawBytes   int64
}

type rustBenchCase struct {
	name          string
	formatVersion int
	profile       string
	compression   string
	enableDict    bool
	dictSize      int
	disableFilter bool
	pruneRedund   bool
	streamPacker  bool
}

type rustBenchMeasurement struct {
	name          string
	formatVersion int
	archiveBytes  int64
	payloadBytes  int64
	dictBytes     int64
	ratio         float64
	savingsPct    float64
	diag          format.V3Diagnostics
	dedupRatio    float64
	aliasedCount  int
}

func rustBenchCases() []rustBenchCase {
	return []rustBenchCase{
		{
			name:          "v2/none",
			formatVersion: format.FormatVersion2,
			compression:   codec.AlgorithmNone,
		},
		{
			name:          "v2/zstd",
			formatVersion: format.FormatVersion2,
			profile:       codec.ProfileBalanced,
			compression:   codec.AlgorithmZstd,
		},
		{
			name:          "v2/zstd+dict",
			formatVersion: format.FormatVersion2,
			profile:       codec.ProfileBalanced,
			compression:   codec.AlgorithmZstd,
			enableDict:    true,
			dictSize:      rustBenchDictSize,
		},
		{
			name:          "v3/elffilter",
			formatVersion: format.FormatVersion3,
			profile:       codec.ProfileBalanced,
			compression:   codec.AlgorithmZstd,
		},
		{
			name:          "v3/elffilter-stream",
			formatVersion: format.FormatVersion3,
			profile:       codec.ProfileBalanced,
			compression:   codec.AlgorithmZstd,
			streamPacker:  true,
		},
		{
			name:          "v3/prune-redundant",
			formatVersion: format.FormatVersion3,
			profile:       codec.ProfileBalanced,
			compression:   codec.AlgorithmZstd,
			pruneRedund:   true,
		},
	}
}

func resolveRustBenchToolchain(tb testing.TB) (cargoBin, toolchain, targetArch, triple string, tiers []string, elfMachine uint16) {
	tb.Helper()

	cargoBin = os.Getenv("CARGO")
	if cargoBin == "" {
		var err error
		cargoBin, err = exec.LookPath("cargo")
		if err != nil {
			tb.Skip("cargo toolchain not available")
		}
	}

	rustcBin := os.Getenv("RUSTC")
	if rustcBin == "" {
		var err error
		rustcBin, err = exec.LookPath("rustc")
		if err != nil {
			tb.Skip("rustc compiler not available")
		}
	}

	var candidates []string
	switch runtime.GOARCH {
	case microarch.ArchAMD64:
		targetArch = microarch.ArchAMD64
		tiers = []string{microarch.AMD64v1, microarch.AMD64v3}
		candidates = []string{"x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"}
		elfMachine = uint16(elf.EM_X86_64)
	case microarch.ArchARM64:
		targetArch = microarch.ArchARM64
		tiers = []string{microarch.ARM64v8_0, microarch.ARM64v8_2}
		candidates = []string{"aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"}
		elfMachine = uint16(elf.EM_AARCH64)
	default:
		tb.Skipf("unsupported host architecture %s for Rust ELF benchmark", runtime.GOARCH)
	}

	var toolchainCandidates []string
	if envTC := strings.TrimSpace(os.Getenv("RUSTUP_TOOLCHAIN")); envTC != "" {
		toolchainCandidates = []string{envTC}
	} else {
		if pinned := strings.TrimSpace(microfat.ToolPin("RUST_VERSION")); pinned != "" {
			toolchainCandidates = append(toolchainCandidates, pinned)
		}
		toolchainCandidates = append(toolchainCandidates, "")
	}

	for _, tc := range toolchainCandidates {
		for _, cand := range candidates {
			// #nosec G204 -- controlled rustc target probe in test fixture
			cmd := exec.CommandContext(context.Background(), rustcBin, "--print", "target-libdir", "--target", cand)
			if tc != "" {
				cmd.Env = append(filteredRustBenchEnv(os.Environ(), tc), "RUSTUP_TOOLCHAIN="+tc)
			}
			out, err := cmd.Output()
			if err != nil {
				continue
			}
			libDir := strings.TrimSpace(string(out))
			if libDir == "" {
				continue
			}
			if st, statErr := os.Stat(libDir); statErr == nil && st.IsDir() {
				toolchain = tc
				triple = cand
				break
			}
		}
		if triple != "" {
			break
		}
	}
	if triple == "" {
		tb.Skipf("no installed Rust target stdlib found for %s (checked %v)", runtime.GOARCH, candidates)
	}

	return cargoBin, toolchain, targetArch, triple, tiers, elfMachine
}

func buildOfflineRustBenchFixture(tb testing.TB) rustBenchFixture {
	tb.Helper()

	cargoBin, toolchain, targetArch, triple, tiers, elfMachine := resolveRustBenchToolchain(tb)
	workDir := tb.TempDir()
	crateDir := filepath.Join(workDir, "crate")
	srcDir := filepath.Join(crateDir, "src")
	require.NoError(tb, os.MkdirAll(srcDir, defaultFileMode))

	cargoToml := "[package]\nname = \"" + rustBenchCrateName + "\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
	require.NoError(tb, os.WriteFile(filepath.Join(crateDir, "Cargo.toml"), []byte(cargoToml), rustBenchFileMode))
	require.NoError(tb, os.WriteFile(filepath.Join(srcDir, "main.rs"), []byte(rustBenchMainRS), rustBenchFileMode))

	baseEnv := filteredRustBenchEnv(os.Environ(), toolchain)
	if toolchain != "" {
		baseEnv = append(baseEnv, "RUSTUP_TOOLCHAIN="+toolchain)
	}

	// #nosec G204 -- controlled offline Cargo lockfile generation in temp dir
	lockCmd := exec.CommandContext(context.Background(), cargoBin, "generate-lockfile", "--offline")
	lockCmd.Dir = crateDir
	lockCmd.Env = append([]string(nil), baseEnv...)
	lockOut, lockErr := lockCmd.CombinedOutput()
	require.NoErrorf(tb, lockErr, "cargo generate-lockfile --offline failed: %s", string(lockOut))

	stubBytes := buildSyntheticELF(tb, syntheticELFOpts{machine: elfMachine})
	stubPath := filepath.Join(workDir, "dummy-stub.elf")
	require.NoError(tb, os.WriteFile(stubPath, stubBytes, defaultFileMode))

	variants := make(map[string]string, len(tiers))
	rawByLevel := make(map[string][]byte, len(tiers))
	var rawTotal int64

	for _, tier := range tiers {
		flags, err := microarch.CanonicalRustflagsForTier(targetArch, tier)
		require.NoError(tb, err)

		targetDir := filepath.Join(workDir, "target-"+tier)
		// #nosec G204 -- controlled offline Cargo release build in temp dir
		buildCmd := exec.CommandContext(
			context.Background(),
			cargoBin,
			"build",
			"--release",
			"--offline",
			"--locked",
			"--target", triple,
			"--target-dir", targetDir,
		)
		buildCmd.Dir = crateDir
		buildCmd.Env = append(append([]string(nil), baseEnv...), "CARGO_ENCODED_RUSTFLAGS="+strings.Join(flags, "\x1f"))
		out, buildErr := buildCmd.CombinedOutput()
		require.NoErrorf(tb, buildErr, "cargo build (%s %s) failed: %s", triple, tier, string(out))

		binPath := filepath.Join(targetDir, triple, "release", rustBenchCrateName)
		rawBytes, readErr := os.ReadFile(binPath)
		require.NoError(tb, readErr)
		require.NotEmpty(tb, rawBytes)

		variants[tier] = binPath
		rawByLevel[tier] = rawBytes
		rawTotal += int64(len(rawBytes))
	}

	return rustBenchFixture{
		targetArch: targetArch,
		targetTri:  triple,
		stubPath:   stubPath,
		stubSize:   int64(len(stubBytes)),
		levels:     tiers,
		variants:   variants,
		rawByLevel: rawByLevel,
		rawBytes:   rawTotal,
	}
}

func filteredRustBenchEnv(ambient []string, toolchain string) []string {
	out := make([]string, 0, len(ambient)+1)
	for _, kv := range ambient {
		key, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if key == "RUSTFLAGS" || key == "CARGO_ENCODED_RUSTFLAGS" || key == "CARGO_BUILD_RUSTFLAGS" ||
			(toolchain != "" && key == "RUSTUP_TOOLCHAIN") ||
			(strings.HasPrefix(key, "CARGO_TARGET_") && strings.HasSuffix(key, "_RUSTFLAGS")) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func runRustBenchCase(tb testing.TB, fx rustBenchFixture, tc rustBenchCase, outPath string) (*format.Index, rustBenchMeasurement) {
	tb.Helper()

	epoch := rustBenchEpoch
	var pruneReport *V3PruneReport
	opts := DefaultOptions()
	opts.StubPath = fx.stubPath
	opts.OutputPath = outPath
	opts.AppName = rustBenchCrateName
	opts.TargetOS = testOSLinux
	opts.TargetArch = fx.targetArch
	opts.Variants = fx.variants
	opts.FormatVersion = tc.formatVersion
	opts.Profile = tc.profile
	opts.Compression = tc.compression
	opts.EnableDict = tc.enableDict
	opts.DictSize = tc.dictSize
	opts.V3DisableELFFilter = tc.disableFilter
	opts.V3PruneRedundant = tc.pruneRedund
	opts.VariantWorkerLimit = rustBenchWorkerCap
	opts.CreatedUnix = &epoch
	opts.SkipELFValidation = true
	if tc.pruneRedund {
		opts.V3PruneReportCallback = func(rep *V3PruneReport) { pruneReport = rep }
	}

	var (
		idx *format.Index
		err error
	)
	if tc.streamPacker {
		sp, spErr := NewV3StreamPacker(opts)
		require.NoError(tb, spErr)
		defer func() { _ = sp.Close() }()
		for _, lvl := range fx.levels {
			require.NoError(tb, sp.AddVariant(context.Background(), lvl, fx.variants[lvl]))
		}
		idx, err = sp.Finish(context.Background())
	} else {
		idx, err = Pack(opts)
	}
	require.NoError(tb, err)
	require.NotNil(tb, idx)

	st, statErr := os.Stat(outPath)
	require.NoError(tb, statErr)

	var payloadBytes, dictBytes int64
	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		for _, blk := range idx.V3.Blocks {
			payloadBytes += int64(blk.CompressedSize)
		}
		dictBytes = int64(idx.V3.DictSize)
	} else {
		for _, v := range idx.Variants {
			payloadBytes += v.CompressedSize
		}
		dictBytes = idx.DictionarySize
	}
	payloadWithDict := payloadBytes + dictBytes
	diag := idx.Diagnostics()
	var dedupRatio float64
	if diag.TotalBlockCount > 0 {
		dedupRatio = float64(diag.DeduplicatedBlockCount) / float64(diag.TotalBlockCount)
	}
	aliased := 0
	if pruneReport != nil {
		aliased = len(pruneReport.Aliased)
	}

	ratio := float64(payloadWithDict) / float64(fx.rawBytes)
	meas := rustBenchMeasurement{
		name:          tc.name,
		formatVersion: tc.formatVersion,
		archiveBytes:  st.Size() - fx.stubSize,
		payloadBytes:  payloadWithDict,
		dictBytes:     dictBytes,
		ratio:         ratio,
		savingsPct:    (1.0 - ratio) * rustBenchPercent,
		diag:          diag,
		dedupRatio:    dedupRatio,
		aliasedCount:  aliased,
	}
	return idx, meas
}

func TestRustFormatV2V3CompressionAndDedupRatios(t *testing.T) {
	t.Parallel()

	fx := buildOfflineRustBenchFixture(t)
	t.Logf(
		"Rust fixture target=%s arch=%s tiers=%v raw_total=%d bytes stub=%d bytes",
		fx.targetTri, fx.targetArch, fx.levels, fx.rawBytes, fx.stubSize,
	)

	workDir := t.TempDir()
	measurements := make(map[string]rustBenchMeasurement, len(rustBenchCases()))

	for _, tc := range rustBenchCases() {
		t.Run(tc.name, func(t *testing.T) {
			outName := strings.ReplaceAll(tc.name, "/", "_") + ".fat"
			outPath := filepath.Join(workDir, outName)
			idx, meas := runRustBenchCase(t, fx, tc, outPath)
			measurements[tc.name] = meas

			f, openErr := os.Open(outPath)
			require.NoError(t, openErr)
			defer func() { _ = f.Close() }()

			st, statErr := f.Stat()
			require.NoError(t, statErr)

			verifiedIdx, results, verifyErr := VerifyBinary(f, st.Size())
			require.NoError(t, verifyErr)
			assert.Equal(t, tc.formatVersion, verifiedIdx.Version)
			require.Len(t, results, rustBenchMinVariants)
			for _, res := range results {
				assert.True(t, res.Valid)
				assert.NoError(t, res.Error)
			}

			if tc.formatVersion == format.FormatVersion3 {
				require.NotNil(t, verifiedIdx.V3)
				assert.Equal(t, "v3", meas.diag.ContainerFormat)
				assert.Equal(t, format.V3ElfFilterVersion, meas.diag.ElfFilterVersion)
				assert.Greater(t, meas.diag.TotalBlockCount, meas.diag.UniqueBlockCount)
				assert.Equal(t, meas.diag.TotalBlockCount-meas.diag.UniqueBlockCount, meas.diag.DeduplicatedBlockCount)

				for _, lvl := range fx.levels {
					var reconstructed bytes.Buffer
					require.NoError(t, format.ReconstructV3Variant(f, verifiedIdx.V3, lvl, &reconstructed, nil, 0))
					assert.Equal(t, fx.rawByLevel[lvl], reconstructed.Bytes(), "byte-exact v3 reconstruction failed for %s", lvl)
				}
			}

			if tc.enableDict {
				assert.Positive(t, idx.DictionarySize)
			}

			t.Logf(
				"mode=%-20s payload=%7d archive=%7d dict=%5d ratio=%.4f savings=%5.2f%% blocks=%d/%d dedup=%.2f%% aliased=%d",
				meas.name, meas.payloadBytes, meas.archiveBytes, meas.dictBytes,
				meas.ratio, meas.savingsPct, meas.diag.UniqueBlockCount, meas.diag.TotalBlockCount,
				meas.dedupRatio*rustBenchPercent, meas.aliasedCount,
			)
		})
	}

	noneMeas := measurements["v2/none"]
	zstdMeas := measurements["v2/zstd"]
	dictMeas := measurements["v2/zstd+dict"]
	v3Meas := measurements["v3/elffilter"]
	v3StreamMeas := measurements["v3/elffilter-stream"]
	v3PruneMeas := measurements["v3/prune-redundant"]

	assert.Equal(t, fx.rawBytes, noneMeas.payloadBytes)
	assert.Less(t, zstdMeas.archiveBytes, noneMeas.archiveBytes)
	assert.Less(t, dictMeas.archiveBytes, noneMeas.archiveBytes)
	assert.Less(t, v3Meas.archiveBytes, noneMeas.archiveBytes)
	assert.Less(t, v3StreamMeas.archiveBytes, noneMeas.archiveBytes)
	assert.Less(t, v3PruneMeas.archiveBytes, noneMeas.archiveBytes)

	assert.Less(t, v3Meas.archiveBytes, zstdMeas.archiveBytes, "Format v3 deduplication + elffilter should beat independent v2 zstd")
	assert.Equal(t, v3Meas.payloadBytes, v3StreamMeas.payloadBytes, "Pack and NewV3StreamPacker should produce identical v3 payloads")
	assert.Equal(t, v3Meas.diag.UniqueBlockCount, v3StreamMeas.diag.UniqueBlockCount)
	assert.Equal(t, v3Meas.diag.DeduplicatedBlockCount, v3StreamMeas.diag.DeduplicatedBlockCount)
}

func BenchmarkRustFormatV2V3Compression(b *testing.B) {
	fx := buildOfflineRustBenchFixture(b)

	for _, tc := range rustBenchCases() {
		b.Run(tc.name, func(b *testing.B) {
			outPath := filepath.Join(b.TempDir(), "rust-bench.fat")
			var last rustBenchMeasurement

			b.SetBytes(fx.rawBytes)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_, last = runRustBenchCase(b, fx, tc, outPath)
			}
			b.StopTimer()

			b.ReportMetric(last.ratio, "ratio")
			b.ReportMetric(float64(last.payloadBytes), "compressed-bytes")
			b.ReportMetric(float64(last.archiveBytes), "archive-bytes")
			b.ReportMetric(float64(fx.rawBytes), "raw-bytes")
			if tc.formatVersion == format.FormatVersion3 {
				b.ReportMetric(last.dedupRatio, "dedup-ratio")
				b.ReportMetric(float64(last.diag.UniqueBlockCount), "unique-blocks")
				b.ReportMetric(float64(last.diag.DeduplicatedBlockCount), "dedup-blocks")
			}
		})
	}
}

const rustBenchMainRS = `use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt::Write as _;

#[inline(never)]
fn transform_u64_lane(data: &mut [u64], salt: u64) -> u64 {
    let mut acc = 0x9e37_79b9_7f4a_7c15_u64 ^ salt;
    for (idx, item) in data.iter_mut().enumerate() {
        let mixed = (*item).wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left((idx as u32) & 31);
        *item = mixed ^ acc.wrapping_add(idx as u64);
        acc = acc.wrapping_add(*item).rotate_left(13);
    }
    acc
}

#[inline(never)]
fn dot_f64_windows(lhs: &[f64], rhs: &[f64]) -> f64 {
    let mut sum0 = 0.0_f64;
    let mut sum1 = 0.0_f64;
    let mut sum2 = 0.0_f64;
    let mut sum3 = 0.0_f64;
    let chunks = lhs.len().min(rhs.len()) / 4;
    for i in 0..chunks {
        let base = i * 4;
        sum0 += lhs[base] * rhs[base];
        sum1 += lhs[base + 1] * rhs[base + 1];
        sum2 += lhs[base + 2] * rhs[base + 2];
        sum3 += lhs[base + 3] * rhs[base + 3];
    }
    let tail_start = chunks * 4;
    let mut tail = 0.0_f64;
    for (a, b) in lhs[tail_start..].iter().zip(rhs[tail_start..].iter()) {
        tail += a * b;
    }
    (sum0 + sum1) + (sum2 + sum3) + tail
}

#[inline(never)]
fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5_u32;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[inline(never)]
fn summarize_tokens(inputs: &[String]) -> (String, u64) {
    let mut counts: HashMap<String, usize> = HashMap::with_capacity(inputs.len() * 2);
    let mut ordered: BTreeMap<u32, String> = BTreeMap::new();

    for (idx, raw) in inputs.iter().enumerate() {
        let norm = raw.trim().to_ascii_lowercase();
        *counts.entry(norm.clone()).or_insert(0) += idx + 1;
        ordered.insert(fnv1a_32(norm.as_bytes()) ^ (idx as u32), norm);
    }

    let mut report = String::with_capacity(256);
    let mut checksum = 0_u64;
    for (digest, token) in &ordered {
        let count = counts.get(token).copied().unwrap_or(0);
        let _ = writeln!(report, "{digest:08x}:{token}={count}");
        checksum = checksum.wrapping_add(u64::from(*digest)).wrapping_mul(33) ^ (count as u64);
    }
    (report, checksum)
}

fn main() {
    let mut args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        args.extend([
            "alpha".to_string(),
            "beta-gamma".to_string(),
            "delta_epsilon".to_string(),
            "zeta-theta".to_string(),
        ]);
    }

    let mut lanes: Vec<u64> = (0..128_u64).map(|i| i.wrapping_mul(17).wrapping_add(3)).collect();
    let lane_sum = transform_u64_lane(&mut lanes, args.len() as u64);

    let lhs: Vec<f64> = (0..128).map(|i| (i as f64) * 0.125 + 1.0).collect();
    let rhs: Vec<f64> = (0..128).map(|i| (i as f64) * 0.25 + 0.5).collect();
    let dot = dot_f64_windows(&lhs, &rhs);

    let (report, map_sum) = summarize_tokens(&args);
    println!("lane={lane_sum:016x} dot={dot:.3} map={map_sum:016x} bytes={}", report.len());
}
`
