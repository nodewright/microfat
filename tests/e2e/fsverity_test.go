//go:build linux

package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	fsVerityVersion            uint32 = 1
	fsVerityHashAlgSHA256      uint32 = 1
	fsVerityBlockSize          uint32 = 4096
	fsVerityDigestMaxBytes            = 64
	fsVerityDigestLen          uint16 = 32
	fsVerityReservedWords             = 11
	fsVerityIoctlEnable        uint   = 0x40806685
	fsVerityIoctlMeasure       uint   = 0xC0046686
	fsVerityHexLen                    = 64
	fsVerityTmpfsMagic                = 0x01021994
	fsVerityProbeSize                 = 8192
	fsVerityCorruptOffset      int64  = 8
	fsVerityBitFlip            byte   = 0xff
	fsVerityPrivatePerm               = os.FileMode(0o700)
	fsVerityReadOnlyPerm              = os.FileMode(0o500)
	fsVerityFlag                      = "--fs-verity"
	fsVerityPruneFlag                 = "--prune-redundant"
	fsVerityPruneMinBlocksFlag        = "--prune-min-unique-blocks"
	fsVerityPruneMinBlocksVal         = "1000000"
	fsVerityEnvTestDir                = "MICROFAT_TEST_VERITY_DIR"
	fsVerityMetaPrewarmAll            = "--microfat:prewarm=all,json"
	fsVerityMetaVerifyAll             = "--microfat:prewarm=all,verify,json"
	fsVerityMetaVerify                = "--verify"
	fsVerityJSONFlag                  = "--json"
	fsVerityPinnedEpoch               = "1700004321"
	fsVerityContainerV3               = "v3"
	fsVerityReqFormatErr              = "--fs-verity requires --format-version 3"
)

type fsVerityEnableArg struct {
	Version       uint32
	HashAlgorithm uint32
	BlockSize     uint32
	SaltSize      uint32
	SaltPtr       uint64
	SigSize       uint32
	Reserved1     uint32
	SigPtr        uint64
	Reserved2     [fsVerityReservedWords]uint64
}

type fsVerityDigest struct {
	DigestAlgorithm uint16
	DigestSize      uint16
	Digest          [fsVerityDigestMaxBytes]byte
}

func fsVerityFullStubPath() string {
	if p := strings.TrimSpace(os.Getenv(envRustFullStubPath)); p != "" {
		return p
	}
	return stubPath
}

func fsVerityMinimalStubPath() string {
	if p := strings.TrimSpace(os.Getenv(envRustStubPath)); p != "" {
		return p
	}
	return minimalStubPath
}

func fsVerityAliasLevel() string {
	if currentHostArch == archARM64 {
		return rustStubTier2ARM64
	}
	return "v2"
}

func runCLICommand(t *testing.T, args ...string) (string, string, int, error) {
	t.Helper()
	cmd := exec.Command(cliPath, args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	exitCode := defaultExitCode
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = exitCodeUnknownError
		}
	}
	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

func packFsVerityBinary(t *testing.T, stub, dir, name string, formatVersion int, extraFlags []string, variants map[string]string) string {
	t.Helper()
	out := filepath.Join(dir, name)
	args := []string{
		inputPackCommand,
		mountArchFlag, currentHostArch,
		inputStubFlag, stub,
		creationEpochNameFlag, name,
		"-o", out,
	}
	if formatVersion > 0 {
		args = append(args, telemetryFormatFlag, strconv.Itoa(formatVersion))
	}
	args = append(args, extraFlags...)
	for level, binPath := range variants {
		args = append(args, "-v", level+"="+binPath)
	}
	stdout, stderr, code, err := runCLICommand(t, args...)
	require.NoError(t, err, "pack failed (code=%d): stdout=%s\nstderr=%s", code, stdout, stderr)
	return out
}

func inspectBinaryJSON(t *testing.T, binPath string) format.Index {
	t.Helper()
	stdout, stderr, code, err := runCLICommand(t, "inspect", binPath, fsVerityJSONFlag)
	require.NoError(t, err, "inspect failed (code=%d): stderr=%s", code, stderr)
	var idx format.Index
	require.NoError(t, json.Unmarshal([]byte(stdout), &idx), "decode inspect json:\n%s", stdout)
	return idx
}

func ioctlEnableFsVerity(fd int) error {
	arg := fsVerityEnableArg{
		Version:       fsVerityVersion,
		HashAlgorithm: fsVerityHashAlgSHA256,
		BlockSize:     fsVerityBlockSize,
	}
	for {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(fsVerityIoctlEnable), uintptr(unsafe.Pointer(&arg)))
		if errno == 0 {
			return nil
		}
		if errno == unix.EINTR {
			continue
		}
		return errno
	}
}

func ioctlMeasureFsVerity(fd int) (alg, size uint16, digest [format.HashLen]byte, err error) {
	var buf fsVerityDigest
	buf.DigestSize = fsVerityDigestMaxBytes
	for {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(fsVerityIoctlMeasure), uintptr(unsafe.Pointer(&buf)))
		if errno == 0 {
			copy(digest[:], buf.Digest[:format.HashLen])
			return buf.DigestAlgorithm, buf.DigestSize, digest, nil
		}
		if errno == unix.EINTR {
			continue
		}
		return 0, 0, digest, errno
	}
}

func enableFsVerityOnPath(t *testing.T, path string) error {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err, "open %s for fs-verity enable", path)
	defer func() { _ = unix.Close(fd) }()
	return ioctlEnableFsVerity(fd)
}

func measureFsVerityOnPath(t *testing.T, path string) (uint16, uint16, [format.HashLen]byte, error) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err, "open %s for fs-verity measure", path)
	defer func() { _ = unix.Close(fd) }()
	return ioctlMeasureFsVerity(fd)
}

func probeVerityDirectory(root string) (string, bool) {
	if root == "" {
		return "", false
	}
	sub, err := os.MkdirTemp(root, "microfat-e2e-verity-*")
	if err != nil {
		return "", false
	}
	if err := os.Chmod(sub, fsVerityPrivatePerm); err != nil {
		_ = os.RemoveAll(sub)
		return "", false
	}
	probeFile := filepath.Join(sub, "probe.bin")
	payload := bytes.Repeat([]byte("microfat-verity-probe"), fsVerityProbeSize/len("microfat-verity-probe")+1)
	if err := os.WriteFile(probeFile, payload, fsVerityPrivatePerm); err != nil {
		_ = os.RemoveAll(sub)
		return "", false
	}
	fd, err := unix.Open(probeFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = os.RemoveAll(sub)
		return "", false
	}
	enErr := ioctlEnableFsVerity(fd)
	var measErr error
	if enErr == nil {
		_, _, _, measErr = ioctlMeasureFsVerity(fd)
	}
	_ = unix.Close(fd)
	_ = os.Remove(probeFile)
	if enErr != nil || measErr != nil {
		_ = os.RemoveAll(sub)
		return "", false
	}
	return sub, true
}

func probeVerityCapableDir(t *testing.T) (string, bool) {
	t.Helper()
	candidates := make([]string, 0, 4)
	if envDir := strings.TrimSpace(os.Getenv(fsVerityEnvTestDir)); envDir != "" {
		candidates = append(candidates, envDir)
	}
	candidates = append(candidates, t.TempDir())
	workDir := filepath.Join(e2eRepoRoot, ".work")
	if fi, err := os.Stat(workDir); err == nil && fi.IsDir() {
		candidates = append(candidates, workDir)
	}
	candidates = append(candidates, "/var/tmp")

	for _, candidate := range candidates {
		if dir, ok := probeVerityDirectory(candidate); ok {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir, true
		}
	}
	return "", false
}

func probeNonVerityTmpfsDir(t *testing.T) (string, bool, bool) {
	t.Helper()
	candidates := []string{t.TempDir(), "/tmp"}
	for _, root := range candidates {
		sub, err := os.MkdirTemp(root, "microfat-e2e-nonverity-*")
		if err != nil {
			continue
		}
		if err := os.Chmod(sub, fsVerityPrivatePerm); err != nil {
			_ = os.RemoveAll(sub)
			continue
		}
		probeFile := filepath.Join(sub, "probe.bin")
		if err := os.WriteFile(probeFile, []byte("probe"), fsVerityPrivatePerm); err != nil {
			_ = os.RemoveAll(sub)
			continue
		}
		fd, openErr := unix.Open(probeFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			_ = os.RemoveAll(sub)
			continue
		}
		enErr := ioctlEnableFsVerity(fd)
		var st unix.Statfs_t
		isTmpfs := unix.Fstatfs(fd, &st) == nil && uint64(st.Type) == fsVerityTmpfsMagic
		_ = unix.Close(fd)
		_ = os.Remove(probeFile)

		if errors.Is(enErr, unix.ENOTTY) || errors.Is(enErr, unix.EOPNOTSUPP) {
			t.Cleanup(func() { _ = os.RemoveAll(sub) })
			return sub, isTmpfs, true
		}
		_ = os.RemoveAll(sub)
	}
	return "", false, false
}

func resignV3WithCorruptedFsVerity(t *testing.T, srcFat, dstFat string) {
	t.Helper()
	copyFile(t, srcFat, dstFat)
	bt, _ := readTrailerAndIndex(t, dstFat)
	v3Idx := readV3TrailerAndIndex(t, dstFat)
	require.NotEmpty(t, v3Idx.Variants)
	require.True(t, v3Idx.Variants[0].HasFsVerity)

	v3Idx.Variants[0].FsVeritySHA256[0] ^= fsVerityBitFlip

	f, err := os.OpenFile(dstFat, os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	require.NoError(t, f.Truncate(bt.IndexOffset))
	_, err = f.Seek(bt.IndexOffset, 0)
	require.NoError(t, err)
	_, err = format.WriteV3IndexAndTrailer(f, v3Idx, bt.IndexOffset)
	require.NoError(t, err)
	require.NoError(t, f.Sync())
}

func TestFsVerityCLIPackInspectVerifyTrimAndManifest(t *testing.T) {
	t.Parallel()
	fullStub := fsVerityFullStubPath()
	baseLevel := baselineHostLevel()
	aliasLevel := fsVerityAliasLevel()
	baseBin := goldenVariantBins[baseLevel]
	rawBaseBytes, err := os.ReadFile(baseBin)
	require.NoError(t, err)
	wantVerity := format.ComputeFsVeritySHA256(rawBaseBytes)
	wantVerityHex := hex.EncodeToString(wantVerity[:])

	t.Run("PackWithPruneRedundantInspectVerifyAndTrim", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		variants := map[string]string{
			baseLevel:  baseBin,
			aliasLevel: goldenVariantBins[aliasLevel],
		}
		verityFat := packFsVerityBinary(
			t, fullStub, dir, "verity-pruned.fat", format.FormatVersion3,
			[]string{fsVerityFlag, fsVerityPruneFlag, fsVerityPruneMinBlocksFlag, fsVerityPruneMinBlocksVal}, variants,
		)

		idx := inspectBinaryJSON(t, verityFat)
		require.Equal(t, format.FormatVersion3, idx.Version)
		require.Len(t, idx.Variants, 2)
		for _, v := range idx.Variants {
			require.Len(t, v.FsVeritySHA256, fsVerityHexLen)
			require.Equal(t, wantVerityHex, v.FsVeritySHA256)
		}

		// Plain Format v3 without --fs-verity must omit fsverity_sha256 from inspect --json.
		plainFat := packFsVerityBinary(t, fullStub, dir, "plain-v3.fat", format.FormatVersion3, nil, variants)
		plainJSON, plainErr, plainCode, err := runCLICommand(t, "inspect", plainFat, fsVerityJSONFlag)
		require.NoError(t, err, "inspect plain failed (code=%d): %s", plainCode, plainErr)
		require.NotContains(t, plainJSON, "fsverity_sha256")

		// Verify passes on valid binary.
		_, verErr, verCode, err := runCLICommand(t, "verify", verityFat)
		require.NoError(t, err, "verify valid failed (code=%d): %s", verCode, verErr)

		// Corrupting payload block fails verify.
		corruptPayloadFat := filepath.Join(dir, "corrupt-payload.fat")
		copyFile(t, verityFat, corruptPayloadFat)
		v3Idx := readV3TrailerAndIndex(t, corruptPayloadFat)
		require.NotEmpty(t, v3Idx.Blocks)
		mutateFileBytes(t, corruptPayloadFat, int64(v3Idx.Blocks[0].Offset)+fsVerityCorruptOffset, []byte{fsVerityBitFlip})
		_, badPayErr, badPayCode, payExecErr := runCLICommand(t, "verify", corruptPayloadFat)
		require.Error(t, payExecErr, "expected verify to fail on corrupted payload: %s", badPayErr)
		require.NotEqual(t, defaultExitCode, badPayCode)

		// Corrupting FsVeritySHA256 in re-signed index fails verify.
		corruptVerityFat := filepath.Join(dir, "corrupt-fsverity.fat")
		resignV3WithCorruptedFsVerity(t, verityFat, corruptVerityFat)
		_, badVerErr, badVerCode, verExecErr := runCLICommand(t, "verify", corruptVerityFat)
		require.Error(t, verExecErr, "expected verify to fail on corrupted FsVeritySHA256: %s", badVerErr)
		require.NotEqual(t, defaultExitCode, badVerCode)

		// Trim preserves fsverity_sha256 and produces verifiable output.
		trimmedFat := filepath.Join(dir, "trimmed-verity.fat")
		_, trimErr, trimCode, err := runCLICommand(t, "trim", verityFat, "-o", trimmedFat, "--level", baseLevel)
		require.NoError(t, err, "trim failed (code=%d): %s", trimCode, trimErr)
		_, trimVerErr, trimVerCode, err := runCLICommand(t, "verify", trimmedFat)
		require.NoError(t, err, "verify trimmed failed (code=%d): %s", trimVerCode, trimVerErr)

		trimmedIdx := inspectBinaryJSON(t, trimmedFat)
		require.Len(t, trimmedIdx.Variants, 1)
		require.Equal(t, baseLevel, trimmedIdx.Variants[0].Level)
		require.Equal(t, wantVerityHex, trimmedIdx.Variants[0].FsVeritySHA256)
	})

	t.Run("RejectsInvalidFormatVersionCombinations", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		// Direct pack: --fs-verity with --format-version 2 or omitted fails closed.
		for _, tc := range []struct {
			name string
			args []string
		}{
			{
				name: "explicit-v2",
				args: []string{
					inputPackCommand, mountArchFlag, currentHostArch,
					inputStubFlag, fullStub, telemetryFormatFlag, "2", fsVerityFlag,
					"-o", filepath.Join(dir, "bad-v2.fat"), "-v", baseLevel + "=" + baseBin,
				},
			},
			{
				name: "omitted-version",
				args: []string{
					inputPackCommand, mountArchFlag, currentHostArch,
					inputStubFlag, fullStub, fsVerityFlag,
					"-o", filepath.Join(dir, "bad-default.fat"), "-v", baseLevel + "=" + baseBin,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, stderr, code, execErr := runCLICommand(t, tc.args...)
				require.Error(t, execErr)
				require.NotEqual(t, defaultExitCode, code)
				require.Contains(t, stderr, fsVerityReqFormatErr)
			})
		}

		// Manifest + pgo-pack error cases: format_version: 2 + fs_verity / --fs-verity fails closed.
		pkgDir := filepath.Join(dir, "pkg")
		require.NoError(t, os.MkdirAll(pkgDir, defaultFilePerm))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
			[]byte("module fsveritye2e\ngo "+microfat.GoVersion()+"\n"), 0o644))

		v2Manifest := filepath.Join(dir, "v2-manifest.yaml")
		v2YAML := "name: verity-v2\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: " + currentHostArch +
			"\nformat_version: 2\nfs_verity: true\nstub: " + fullStub + "\noutput: " + filepath.Join(dir, "m-v2.fat") +
			"\nvariants:\n  - level: " + baseLevel + "\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(v2Manifest, []byte(v2YAML), 0o644))
		_, mErr, mCode, mExecErr := runCLICommand(t, inputPGOPackCommand, "--manifest", v2Manifest)
		require.Error(t, mExecErr)
		require.NotEqual(t, defaultExitCode, mCode)
		require.Contains(t, mErr, "fs_verity is only supported with format_version 3")

		v2FlagManifest := filepath.Join(dir, "v2-flag-manifest.yaml")
		v2FlagYAML := "name: verity-v2-flag\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: " + currentHostArch +
			"\nformat_version: 2\nstub: " + fullStub + "\noutput: " + filepath.Join(dir, "m-v2-flag.fat") +
			"\nvariants:\n  - level: " + baseLevel + "\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(v2FlagManifest, []byte(v2FlagYAML), 0o644))
		_, fErr, fCode, fExecErr := runCLICommand(t, inputPGOPackCommand, "--manifest", v2FlagManifest, fsVerityFlag)
		require.Error(t, fExecErr)
		require.NotEqual(t, defaultExitCode, fCode)
		require.Contains(t, fErr, fsVerityReqFormatErr)
	})
}

func TestFsVerityFullStubMetaCommands(t *testing.T) {
	t.Parallel()
	fullStub := fsVerityFullStubPath()
	dir := t.TempDir()
	variants := map[string]string{
		baselineHostLevel(): goldenVariantBins[baselineHostLevel()],
		currentHostLevel:    goldenVariantBins[currentHostLevel],
	}
	verityFat := packFsVerityBinary(t, fullStub, dir, "stub-verity-v3.fat", format.FormatVersion3, []string{fsVerityFlag}, variants)
	plainFat := packFsVerityBinary(t, fullStub, dir, "stub-plain-v3.fat", format.FormatVersion3, nil, variants)
	cliIdx := inspectBinaryJSON(t, verityFat)

	// --microfat:info --json reports fsverity_sha256 matching CLI inspect.
	infoOut, infoErr, infoCode, err := executeFatBinary(
		t, verityFat, stubInfoProcessEnvironment(t.TempDir()), rustStubInfoFlag, fsVerityJSONFlag,
	)
	require.NoError(t, err, "info failed (code=%d): %s", infoCode, infoErr)
	info := unmarshalBinaryInfoJSON(t, infoOut)
	require.Equal(t, fsVerityContainerV3, info.ContainerFormat)
	require.Equal(t, len(cliIdx.Variants), len(info.Variants))
	for i, v := range info.Variants {
		require.Equal(t, cliIdx.Variants[i].FsVeritySHA256, v.FsVeritySHA256)
		require.Len(t, v.FsVeritySHA256, fsVerityHexLen)
	}

	plainInfoOut, plainInfoErr, _, err := executeFatBinary(
		t, plainFat, stubInfoProcessEnvironment(t.TempDir()), stubInfoJSONFlag,
	)
	require.NoError(t, err, plainInfoErr)
	require.NotContains(t, plainInfoOut, "fsverity_sha256")

	// --microfat:prewarm and --microfat:prewarm --verify --json.
	cacheDir := filepath.Join(dir, "meta-cache")
	warmEnv := stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_CACHE_DIR="+cacheDir)
	pwOut, pwErr, pwCode, err := executeFatBinary(t, verityFat, warmEnv, fsVerityMetaPrewarmAll)
	require.NoError(t, err, "prewarm failed (code=%d): %s", pwCode, pwErr)
	pwTelem := unmarshalPrewarmJSON(t, pwOut)
	require.Len(t, pwTelem.Results, len(variants))
	for _, r := range pwTelem.Results {
		require.True(t, r.Valid)
		require.FileExists(t, r.CachedPath)
	}

	verOut, verErr, verCode, err := executeFatBinary(t, verityFat, warmEnv, fsVerityMetaVerifyAll)
	require.NoError(t, err, "prewarm verify failed (code=%d): %s", verCode, verErr)
	verTelem := unmarshalPrewarmJSON(t, verOut)
	for _, r := range verTelem.Results {
		require.True(t, r.Valid)
		require.Equal(t, format.PrewarmStatusValid, r.Status)
	}

	// --microfat:trim preserves fsverity_sha256 and executes cleanly.
	trimmedCopy := filepath.Join(dir, "stub-inplace-trim.fat")
	copyFile(t, verityFat, trimmedCopy)
	trimEnv := stubInfoProcessEnvironment(t.TempDir(), rustFullEnvEpoch+"="+fsVerityPinnedEpoch)
	_, trimErr, trimCode, err := executeFatBinary(t, trimmedCopy, trimEnv, rustStubTrimFlag)
	require.NoError(t, err, "stub trim failed (code=%d): %s", trimCode, trimErr)

	trimInfoOut, trimInfoErr, _, err := executeFatBinary(t, trimmedCopy, trimEnv, stubInfoJSONFlag)
	require.NoError(t, err, trimInfoErr)
	trimInfo := unmarshalBinaryInfoJSON(t, trimInfoOut)
	require.Len(t, trimInfo.Variants, 1)
	require.Equal(t, currentHostLevel, trimInfo.Variants[0].Level)

	rawHost, err := os.ReadFile(goldenVariantBins[currentHostLevel])
	require.NoError(t, err)
	wantHostVerity := format.ComputeFsVeritySHA256(rawHost)
	require.Equal(t, hex.EncodeToString(wantHostVerity[:]), trimInfo.Variants[0].FsVeritySHA256)

	_, cliVerErr, cliVerCode, err := runCLICommand(t, "verify", trimmedCopy)
	require.NoError(t, err, "verify stub-trimmed binary failed (code=%d): %s", cliVerCode, cliVerErr)

	execOut, execErr, execCode, err := executeFatBinary(
		t, trimmedCopy, stubInfoProcessEnvironment(t.TempDir(), rustStubExecModeMemfdEnv, envDebugTrue),
	)
	require.NoError(t, err, "trimmed exec failed (code=%d): %s", execCode, execErr)
	assertSelectedMatchesExecuted(t, execOut, execErr, currentHostLevel)
}

func TestFsVerityRealKernelBtrfsSecurityAndUpgrade(t *testing.T) {
	verityRoot, ok := probeVerityCapableDir(t)
	if !ok {
		t.Skipf("no fs-verity-capable directory available on this host (set %s to a btrfs/ext4-verity directory)", fsVerityEnvTestDir)
	}

	rawHost, err := os.ReadFile(goldenVariantBins[currentHostLevel])
	require.NoError(t, err)
	wantOrig := sha256.Sum256(rawHost)
	wantOrigHex := hex.EncodeToString(wantOrig[:])
	wantVerity := format.ComputeFsVeritySHA256(rawHost)

	variants := map[string]string{
		baselineHostLevel(): goldenVariantBins[baselineHostLevel()],
		currentHostLevel:    goldenVariantBins[currentHostLevel],
	}

	for _, profile := range []struct {
		name   string
		stub   string
		isFull bool
	}{
		{name: launcherMinimalProfile, stub: fsVerityMinimalStubPath(), isFull: false},
		{name: launcherFullProfile, stub: fsVerityFullStubPath(), isFull: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fatBin := packFsVerityBinary(
				t, profile.stub, t.TempDir(), "verity-"+profile.name+".fat",
				format.FormatVersion3, []string{fsVerityFlag}, variants,
			)

			t.Run("ColdMaterializeVerityImmutabilityAndWarmO1Hit", func(t *testing.T) {
				cacheDir := filepath.Join(verityRoot, "cold-warm-"+profile.name)
				env := stubInfoProcessEnvironment(cacheDir, envDebugTrue)

				if profile.isFull {
					pwOut, pwErr, pwCode, err := executeFatBinary(t, fatBin, env, rustStubPrewarmFlag, fsVerityJSONFlag)
					require.NoError(t, err, "prewarm failed (code=%d): %s", pwCode, pwErr)
					pwTelem := unmarshalPrewarmJSON(t, pwOut)
					require.Len(t, pwTelem.Results, 1)
					require.True(t, pwTelem.Results[0].Valid)
				} else {
					out, errOut, code, err := executeFatBinary(t, fatBin, append(env, envExecCache))
					require.NoError(t, err, "cold cache exec failed (code=%d): %s", code, errOut)
					assertSelectedMatchesExecuted(t, out, errOut, currentHostLevel)
				}

				entryPath := filepath.Join(cacheDir, wantOrigHex)
				alg, size, measured, measErr := measureFsVerityOnPath(t, entryPath)
				require.NoError(t, measErr, "FS_IOC_MEASURE_VERITY failed on %s", entryPath)
				require.Equal(t, uint16(fsVerityHashAlgSHA256), alg)
				require.Equal(t, fsVerityDigestLen, size)
				require.Equal(t, wantVerity, measured)

				// Kernel fs-verity must deny O_WRONLY opens with EPERM.
				wrFD, wrErr := unix.Open(entryPath, unix.O_WRONLY, 0)
				if wrErr == nil {
					_ = unix.Close(wrFD)
				}
				require.ErrorIs(t, wrErr, unix.EPERM, "verity-enabled cache entry must reject O_WRONLY")

				// Warm auto execution succeeds from read-only cache dir via O(1) verity hit.
				require.NoError(t, os.Chmod(entryPath, fsVerityReadOnlyPerm))
				require.NoError(t, os.Chmod(cacheDir, fsVerityReadOnlyPerm))
				t.Cleanup(func() { _ = os.Chmod(cacheDir, fsVerityPrivatePerm) })

				warmOut, warmErr, warmCode, err := executeFatBinary(t, fatBin, env)
				require.NoError(t, err, "warm auto failed (code=%d): %s", warmCode, warmErr)
				assertSelectedMatchesExecuted(t, warmOut, warmErr, currentHostLevel)
				require.Contains(t, warmErr, "exec_mode="+execModeCache)
			})

			t.Run("SameUIDAttackerVeritySubstitutionRejected", func(t *testing.T) {
				cacheDir := filepath.Join(verityRoot, "attacker-"+profile.name)
				require.NoError(t, os.MkdirAll(cacheDir, fsVerityPrivatePerm))
				entryPath := filepath.Join(cacheDir, wantOrigHex)

				// Attacker creates a same-size tampered payload, enables fs-verity on it, and renames over entryPath.
				evilBytes := bytes.Clone(rawHost)
				evilBytes[len(evilBytes)-1] ^= fsVerityBitFlip
				evilTmp := filepath.Join(cacheDir, ".attacker-verity.tmp")
				require.NoError(t, os.WriteFile(evilTmp, evilBytes, fsVerityPrivatePerm))
				require.NoError(t, enableFsVerityOnPath(t, evilTmp))
				require.NoError(t, os.Rename(evilTmp, entryPath))

				evilStatBefore, err := os.Stat(entryPath)
				require.NoError(t, err)

				// MICROFAT_EXEC_MODE=auto must reject the attacker verity entry, fall back to sealed memfd,
				// execute the real payload, and leave the tampered cache entry untouched.
				env := stubInfoProcessEnvironment(cacheDir, envDebugTrue)
				autoOut, autoErr, autoCode, err := executeFatBinary(t, fatBin, env)
				require.NoError(t, err, "auto fallback failed (code=%d): %s", autoCode, autoErr)
				assertSelectedMatchesExecuted(t, autoOut, autoErr, currentHostLevel)
				require.Contains(t, autoErr, "exec_mode="+execModeMemfd)

				evilStatAfter, err := os.Stat(entryPath)
				require.NoError(t, err)
				require.True(t, os.SameFile(evilStatBefore, evilStatAfter), "auto mode must not mutate tampered entry")

				if profile.isFull {
					verOut, verErr, verCode, verExecErr := executeFatBinary(
						t, fatBin, env, rustStubPrewarmFlag, fsVerityMetaVerify, fsVerityJSONFlag,
					)
					require.Error(t, verExecErr, "prewarm --verify must fail on attacker verity entry: %s", verErr)
					require.NotEqual(t, defaultExitCode, verCode)
					verTelem := unmarshalPrewarmJSON(t, verOut)
					require.Len(t, verTelem.Results, 1)
					require.False(t, verTelem.Results[0].Valid)
					require.Equal(t, format.PrewarmStatusCorrupted, verTelem.Results[0].Status)
				}

				// MICROFAT_EXEC_MODE=cache repairs the tampered entry with verified verity-enabled payload.
				cacheOut, cacheErr, cacheCode, err := executeFatBinary(t, fatBin, append(env, envExecCache))
				require.NoError(t, err, "cache repair failed (code=%d): %s", cacheCode, cacheErr)
				assertSelectedMatchesExecuted(t, cacheOut, cacheErr, currentHostLevel)
				require.Contains(t, cacheErr, "exec_mode="+execModeCache)

				alg, size, repairedMeasured, measErr := measureFsVerityOnPath(t, entryPath)
				require.NoError(t, measErr)
				require.Equal(t, uint16(fsVerityHashAlgSHA256), alg)
				require.Equal(t, fsVerityDigestLen, size)
				require.Equal(t, wantVerity, repairedMeasured)
			})

			t.Run("NonVerityValidEntryVerifyPreservesAndPrewarmUpgrades", func(t *testing.T) {
				cacheDir := filepath.Join(verityRoot, "upgrade-"+profile.name)
				require.NoError(t, os.MkdirAll(cacheDir, fsVerityPrivatePerm))
				entryPath := filepath.Join(cacheDir, wantOrigHex)

				// Plant a valid non-verity regular cache file (ENODATA on FS_IOC_MEASURE_VERITY).
				require.NoError(t, os.WriteFile(entryPath, rawHost, fsVerityPrivatePerm))
				_, _, _, initMeasErr := measureFsVerityOnPath(t, entryPath)
				require.ErrorIs(t, initMeasErr, unix.ENODATA)
				plantedStat, err := os.Stat(entryPath)
				require.NoError(t, err)

				// Go CLI prewarm --verify must report valid without mutating or upgrading.
				cliVerOut, cliVerErr, cliVerCode, err := runCLICommand(
					t, "prewarm", fatBin, "--cache-dir", cacheDir, fsVerityMetaVerify, fsVerityJSONFlag,
				)
				require.NoError(t, err, "cli prewarm --verify failed (code=%d): %s", cliVerCode, cliVerErr)
				cliVerTelem := unmarshalPrewarmJSON(t, cliVerOut)
				require.Len(t, cliVerTelem.Results, 1)
				require.True(t, cliVerTelem.Results[0].Valid)
				require.Equal(t, format.PrewarmStatusValid, cliVerTelem.Results[0].Status)

				afterCLIVerStat, err := os.Stat(entryPath)
				require.NoError(t, err)
				require.True(t, os.SameFile(plantedStat, afterCLIVerStat), "cli verify must not replace non-verity inode")
				_, _, _, stillMissingErr := measureFsVerityOnPath(t, entryPath)
				require.ErrorIs(t, stillMissingErr, unix.ENODATA)

				env := stubInfoProcessEnvironment(cacheDir)
				if profile.isFull {
					// Full stub --microfat:prewarm --verify reports valid without mutating.
					stubVerOut, stubVerErr, stubVerCode, err := executeFatBinary(
						t, fatBin, env, rustStubPrewarmFlag, fsVerityMetaVerify, fsVerityJSONFlag,
					)
					require.NoError(t, err, "stub prewarm --verify failed (code=%d): %s", stubVerCode, stubVerErr)
					stubVerTelem := unmarshalPrewarmJSON(t, stubVerOut)
					require.Len(t, stubVerTelem.Results, 1)
					require.True(t, stubVerTelem.Results[0].Valid)
					require.Equal(t, format.PrewarmStatusValid, stubVerTelem.Results[0].Status)
					_, _, _, stubMissingErr := measureFsVerityOnPath(t, entryPath)
					require.ErrorIs(t, stubMissingErr, unix.ENODATA)

					// Full stub --microfat:prewarm upgrades the ENODATA entry to fs-verity enabled.
					upOut, upErr, upCode, err := executeFatBinary(t, fatBin, env, rustStubPrewarmFlag, fsVerityJSONFlag)
					require.NoError(t, err, "stub prewarm upgrade failed (code=%d): %s", upCode, upErr)
					upTelem := unmarshalPrewarmJSON(t, upOut)
					require.Len(t, upTelem.Results, 1)
					require.True(t, upTelem.Results[0].Valid)
					require.Equal(t, format.PrewarmStatusExtracted, upTelem.Results[0].Status)
				} else {
					// Go CLI prewarm upgrades the ENODATA entry to fs-verity enabled.
					upOut, upErr, upCode, err := runCLICommand(
						t, "prewarm", fatBin, "--cache-dir", cacheDir, fsVerityJSONFlag,
					)
					require.NoError(t, err, "cli prewarm upgrade failed (code=%d): %s", upCode, upErr)
					upTelem := unmarshalPrewarmJSON(t, upOut)
					require.Len(t, upTelem.Results, 1)
					require.True(t, upTelem.Results[0].Valid)
					require.Equal(t, format.PrewarmStatusExtracted, upTelem.Results[0].Status)
				}

				alg, size, upMeasured, upMeasErr := measureFsVerityOnPath(t, entryPath)
				require.NoError(t, upMeasErr, "upgraded entry must have fs-verity enabled")
				require.Equal(t, uint16(fsVerityHashAlgSHA256), alg)
				require.Equal(t, fsVerityDigestLen, size)
				require.Equal(t, wantVerity, upMeasured)

				wrFD, wrErr := unix.Open(entryPath, unix.O_WRONLY, 0)
				if wrErr == nil {
					_ = unix.Close(wrFD)
				}
				require.ErrorIs(t, wrErr, unix.EPERM)
			})
		})
	}
}

func TestFsVerityTmpfsFallback(t *testing.T) {
	t.Parallel()
	nonVerityRoot, isTmpfs, ok := probeNonVerityTmpfsDir(t)
	if !ok {
		t.Skip("no tmpfs or non-verity fallback directory available on this host")
	}
	t.Logf("using non-verity directory %s (tmpfs=%v)", nonVerityRoot, isTmpfs)

	rawHost, err := os.ReadFile(goldenVariantBins[currentHostLevel])
	require.NoError(t, err)
	wantOrig := sha256.Sum256(rawHost)
	wantOrigHex := hex.EncodeToString(wantOrig[:])

	variants := map[string]string{
		baselineHostLevel(): goldenVariantBins[baselineHostLevel()],
		currentHostLevel:    goldenVariantBins[currentHostLevel],
	}

	for _, profile := range []struct {
		name   string
		stub   string
		isFull bool
	}{
		{name: launcherMinimalProfile, stub: fsVerityMinimalStubPath(), isFull: false},
		{name: launcherFullProfile, stub: fsVerityFullStubPath(), isFull: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			t.Parallel()
			fatBin := packFsVerityBinary(
				t, profile.stub, t.TempDir(), "tmpfs-verity-"+profile.name+".fat",
				format.FormatVersion3, []string{fsVerityFlag}, variants,
			)
			cacheDir := filepath.Join(nonVerityRoot, "fallback-"+profile.name)
			env := stubInfoProcessEnvironment(cacheDir, envDebugTrue)

			if profile.isFull {
				pwOut, pwErr, pwCode, err := executeFatBinary(t, fatBin, env, rustStubPrewarmFlag, fsVerityJSONFlag)
				require.NoError(t, err, "tmpfs prewarm failed (code=%d): %s", pwCode, pwErr)
				pwTelem := unmarshalPrewarmJSON(t, pwOut)
				require.Len(t, pwTelem.Results, 1)
				require.True(t, pwTelem.Results[0].Valid)
			} else {
				out, errOut, code, err := executeFatBinary(t, fatBin, append(env, envExecCache))
				require.NoError(t, err, "tmpfs cache exec failed (code=%d): %s", code, errOut)
				assertSelectedMatchesExecuted(t, out, errOut, currentHostLevel)
			}

			entryPath := filepath.Join(cacheDir, wantOrigHex)
			_, _, _, measErr := measureFsVerityOnPath(t, entryPath)
			require.Error(t, measErr)
			require.True(t,
				errors.Is(measErr, unix.ENOTTY) || errors.Is(measErr, unix.EOPNOTSUPP) || errors.Is(measErr, unix.ENODATA),
				"unexpected measure errno on non-verity mount: %v", measErr,
			)

			// Warm auto and cache modes fall back cleanly to linear SHA-256 verification.
			for _, modeEnv := range [][]string{env, append(env, envExecCache)} {
				out, errOut, code, err := executeFatBinary(t, fatBin, modeEnv)
				require.NoError(t, err, "tmpfs warm exec failed (code=%d): %s", code, errOut)
				assertSelectedMatchesExecuted(t, out, errOut, currentHostLevel)
				require.Contains(t, errOut, "exec_mode="+execModeCache)
			}

			if profile.isFull {
				verOut, verErr, verCode, err := executeFatBinary(
					t, fatBin, env, rustStubPrewarmFlag, fsVerityMetaVerify, fsVerityJSONFlag,
				)
				require.NoError(t, err, "tmpfs prewarm verify failed (code=%d): %s", verCode, verErr)
				verTelem := unmarshalPrewarmJSON(t, verOut)
				require.Len(t, verTelem.Results, 1)
				require.True(t, verTelem.Results[0].Valid)
				require.Equal(t, format.PrewarmStatusValid, verTelem.Results[0].Status)
			}

			// Verify linear fallback still catches corruption on tmpfs.
			mutateFileBytes(t, entryPath, fsVerityCorruptOffset, []byte{fsVerityBitFlip})
			autoOut, autoErr, autoCode, err := executeFatBinary(t, fatBin, env)
			require.NoError(t, err, "tmpfs auto corrupt fallback failed (code=%d): %s", autoCode, autoErr)
			assertSelectedMatchesExecuted(t, autoOut, autoErr, currentHostLevel)
			require.Contains(t, autoErr, "exec_mode="+execModeMemfd)

			repairOut, repairErr, repairCode, err := executeFatBinary(t, fatBin, append(env, envExecCache))
			require.NoError(t, err, "tmpfs cache repair failed (code=%d): %s", repairCode, repairErr)
			assertSelectedMatchesExecuted(t, repairOut, repairErr, currentHostLevel)
			require.Contains(t, repairErr, "exec_mode="+execModeCache)
		})
	}
}
