package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testVersion   = "0.6.0"
	testEpoch     = int64(1787884200)
	testFatMarker = "MICROFAT-TRAILER-BYTES"
)

func buildTestReleaseArchive(t *testing.T, includeAll bool, extraEntry string) (archive []byte, sumHex string, cliBytes []byte) {
	t.Helper()
	cliBytes = append([]byte("\x7fELF-cli-payload-"), []byte(testFatMarker)...)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	addFile := func(name string, data []byte, typ byte) {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: typ,
			Mode:     executableMode,
			Size:     int64(len(data)),
		}
		if typ == tar.TypeSymlink {
			hdr.Size = 0
			hdr.Linkname = "microfat"
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if hdr.Size > 0 {
			_, err := tw.Write(data)
			require.NoError(t, err)
		}
	}

	addFile("README.md", []byte("doc"), tar.TypeReg)
	addFile("microfat", cliBytes, tar.TypeReg)
	addFile("microfat-stub", []byte("\x7fELF-stub-full"), tar.TypeReg)
	if includeAll {
		addFile("microfat-stub-minimal", []byte("\x7fELF-stub-min"), tar.TypeReg)
	}
	if extraEntry != "" {
		switch extraEntry {
		case "dup":
			addFile("./microfat", cliBytes, tar.TypeReg)
		case "symlink":
			addFile("microfat-stub-minimal", nil, tar.TypeSymlink)
		default:
			addFile(extraEntry, []byte("bad"), tar.TypeReg)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	archive = buf.Bytes()
	return archive, sha256Hex(archive), cliBytes
}

func TestLoadSpecFromChecksumsAndValidate(t *testing.T) {
	t.Parallel()
	_, amdSum, _ := buildTestReleaseArchive(t, true, "")
	armSum := strings.Repeat("a", 64)
	sums := amdSum + "  " + ArchiveName(testVersion, archAMD64) + "\n" +
		armSum + " *" + ArchiveName(testVersion, archARM64) + "\n\n" +
		strings.Repeat("b", 64) + "  other.txt\n"

	spec, err := LoadSpecFromChecksums("", "v"+testVersion, []byte(sums), testEpoch)
	require.NoError(t, err)
	assert.Equal(t, DefaultRepository, spec.Repository)
	assert.Equal(t, testVersion, spec.Version)
	assert.Equal(t, DefaultMaintainer, spec.Maintainer)
	assert.Equal(t, amdSum, spec.AMD64SHA256)
	assert.Equal(t, armSum, spec.ARM64SHA256)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"malformed", "onlyonefield\n"},
		{"dup_amd64", sums + amdSum + "  " + ArchiveName(testVersion, archAMD64) + "\n"},
		{"dup_arm64", sums + armSum + "  " + ArchiveName(testVersion, archARM64) + "\n"},
		{"missing_arm64", amdSum + "  " + ArchiveName(testVersion, archAMD64) + "\n"},
	} {
		_, err := LoadSpecFromChecksums("", testVersion, []byte(tc.raw), testEpoch)
		require.Error(t, err, tc.name)
	}

	// Validate error branches.
	badSpecs := []ReleaseSpec{
		{Version: "bad", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: "0.2.3", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: testVersion, Repository: "evil/repo", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: testVersion, AMD64SHA256: "short", ARM64SHA256: armSum},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: "short"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: -1},
	}
	for _, s := range badSpecs {
		_, err := Validate(s)
		require.Error(t, err)
	}
	_, err = digestForArch(spec, "mips64")
	require.Error(t, err)
	_, err = hexToSRI("bad")
	require.Error(t, err)
}

func TestExtractVerifiedBinaries_ErrorsAndIntegrity(t *testing.T) {
	t.Parallel()
	good, goodSum, cliBytes := buildTestReleaseArchive(t, true, "")
	files, err := ExtractVerifiedBinaries(good, goodSum)
	require.NoError(t, err)
	require.Len(t, files, 3)
	assert.Equal(t, "microfat", files[0].Name)
	assert.Equal(t, cliBytes, files[0].Data)

	_, err = ExtractVerifiedBinaries(good, "nothex")
	require.Error(t, err)
	_, err = ExtractVerifiedBinaries(good, strings.Repeat("0", 64))
	require.ErrorContains(t, err, "mismatch")
	notGz := []byte("not-gzip")
	_, err = ExtractVerifiedBinaries(notGz, sha256Hex(notGz))
	require.ErrorContains(t, err, "gzip")

	missing, missSum, _ := buildTestReleaseArchive(t, false, "")
	_, err = ExtractVerifiedBinaries(missing, missSum)
	require.ErrorContains(t, err, "missing required binary")

	dup, dupSum, _ := buildTestReleaseArchive(t, true, "dup")
	_, err = ExtractVerifiedBinaries(dup, dupSum)
	require.ErrorContains(t, err, "duplicate")

	sym, symSum, _ := buildTestReleaseArchive(t, false, "symlink")
	_, err = ExtractVerifiedBinaries(sym, symSum)
	require.ErrorContains(t, err, "regular file")

	trav, travSum, _ := buildTestReleaseArchive(t, true, "../escape")
	_, err = ExtractVerifiedBinaries(trav, travSum)
	require.ErrorContains(t, err, "unsafe archive entry")

	// Truncated tar entry inside valid gzip stream (header EOF and body EOF).
	var truncBuf bytes.Buffer
	gzTrunc := gzip.NewWriter(&truncBuf)
	_, err = gzTrunc.Write([]byte("not-a-valid-tar-header"))
	require.NoError(t, err)
	require.NoError(t, gzTrunc.Close())
	_, err = ExtractVerifiedBinaries(truncBuf.Bytes(), sha256Hex(truncBuf.Bytes()))
	require.ErrorContains(t, err, "reading tar entry")

	var shortBodyBuf bytes.Buffer
	gzShort := gzip.NewWriter(&shortBodyBuf)
	twShort := tar.NewWriter(gzShort)
	require.NoError(t, twShort.WriteHeader(&tar.Header{
		Name:     "microfat",
		Typeflag: tar.TypeReg,
		Mode:     executableMode,
		Size:     100,
	}))
	_, err = twShort.Write([]byte("tiny"))
	require.NoError(t, err)
	require.NoError(t, gzShort.Close())
	_, err = ExtractVerifiedBinaries(shortBodyBuf.Bytes(), sha256Hex(shortBodyBuf.Bytes()))
	require.ErrorContains(t, err, "reading archive binary")

	for _, badName := range []string{"", "/abs/microfat", `sub\microfat`, ".."} {
		_, ok := cleanArchiveEntryName(badName)
		assert.False(t, ok, badName)
	}
}

func TestRenderNixAURAndRPMSpec(t *testing.T) {
	t.Parallel()
	_, amdSum, _ := buildTestReleaseArchive(t, true, "")
	spec := ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: amdSum, CreatedUnix: testEpoch}

	flake, err := RenderNixFlake(spec)
	require.NoError(t, err)
	assert.Contains(t, string(flake), "dontStrip = true;")
	assert.Contains(t, string(flake), "dontPatchELF = true;")
	assert.Contains(t, string(flake), "sha256-")

	pkgbuild, err := RenderAURPKGBUILD(spec)
	require.NoError(t, err)
	assert.Contains(t, string(pkgbuild), "options=('!strip' '!debug')")
	assert.Contains(t, string(pkgbuild), amdSum)

	srcinfo, err := RenderAURSRCINFO(spec)
	require.NoError(t, err)
	assert.Contains(t, string(srcinfo), "options = !strip")

	rpmSpec, err := RenderRPMSpec(spec)
	require.NoError(t, err)
	assert.Contains(t, string(rpmSpec), "%global __strip /bin/true")
	assert.Contains(t, string(rpmSpec), amdSum)

	badSpec := ReleaseSpec{Version: "bad"}
	_, err = RenderNixFlake(badSpec)
	require.Error(t, err)
	_, err = RenderAURPKGBUILD(badSpec)
	require.Error(t, err)
	_, err = RenderAURSRCINFO(badSpec)
	require.Error(t, err)
	_, err = RenderRPMSpec(badSpec)
	require.Error(t, err)
}

func TestBuildDebAndRPM_DeterminismAndRoundTrip(t *testing.T) {
	t.Parallel()
	archBytes, sumHex, cliBytes := buildTestReleaseArchive(t, true, "")
	spec := ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch}

	// Deterministic .deb build + full ar/tar.gz round-trip check preserving trailer bytes.
	deb1, err := BuildDeb(spec, archAMD64, archBytes)
	require.NoError(t, err)
	deb2, err := BuildDeb(spec, archAMD64, archBytes)
	require.NoError(t, err)
	assert.Equal(t, deb1, deb2)
	assert.True(t, bytes.HasPrefix(deb1, []byte(arMagic)))

	pos := len(arMagic)
	members := make(map[string][]byte)
	for pos < len(deb1) {
		hdr := deb1[pos : pos+60]
		pos += 60
		name := strings.TrimSpace(string(hdr[0:16]))
		sz, parseErr := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		require.NoError(t, parseErr)
		members[name] = deb1[pos : pos+sz]
		pos += sz
		if sz%2 == 1 {
			pos++
		}
	}
	assert.Equal(t, []byte(debBinaryContent), members["debian-binary"])
	gz, err := gzip.NewReader(bytes.NewReader(members["data.tar.gz"]))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	var extractedCLI []byte
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		require.NoError(t, nextErr)
		if hdr.Name == "./usr/bin/microfat" {
			extractedCLI, err = io.ReadAll(tr)
			require.NoError(t, err)
		}
	}
	require.NoError(t, gz.Close())
	assert.Equal(t, cliBytes, extractedCLI)

	// Deterministic .rpm build + lead, header SHA-256, and gzipped CPIO round-trip.
	rpm1, err := BuildRPM(spec, archARM64, archBytes)
	require.NoError(t, err)
	rpm2, err := BuildRPM(spec, archARM64, archBytes)
	require.NoError(t, err)
	assert.Equal(t, rpm1, rpm2)
	assert.Equal(t, rpmLeadMagic, rpm1[0:4])
	assert.Equal(t, uint16(rpmArchNumAArch64), binary.BigEndian.Uint16(rpm1[8:10]))

	sigBase := rpmLeadSize
	assert.Equal(t, rpmHeaderMagic, rpm1[sigBase:sigBase+8])
	sigIdxCount := int(binary.BigEndian.Uint32(rpm1[sigBase+8 : sigBase+12]))
	sigDataLen := int(binary.BigEndian.Uint32(rpm1[sigBase+12 : sigBase+16]))
	sigEnd := sigBase + 16 + sigIdxCount*16 + sigDataLen
	if rem := sigEnd % rpmHeaderAlign; rem != 0 {
		sigEnd += rpmHeaderAlign - rem
	}
	assert.Equal(t, rpmHeaderMagic, rpm1[sigEnd:sigEnd+8])
	mainIdxCount := int(binary.BigEndian.Uint32(rpm1[sigEnd+8 : sigEnd+12]))
	mainDataLen := int(binary.BigEndian.Uint32(rpm1[sigEnd+12 : sigEnd+16]))
	mainEnd := sigEnd + 16 + mainIdxCount*16 + mainDataLen
	mainHeader := rpm1[sigEnd:mainEnd]

	// First sorted signature tag is RPMSIGTAG_SHA256 (273).
	sigTagOff := sigBase + 16
	assert.Equal(t, rpmSigTagSHA256, binary.BigEndian.Uint32(rpm1[sigTagOff:sigTagOff+4]))
	storeStart := sigBase + 16 + sigIdxCount*16
	shaOff := storeStart + int(binary.BigEndian.Uint32(rpm1[sigTagOff+8:sigTagOff+12]))
	gotMainSHA := string(rpm1[shaOff : shaOff+64])
	assert.Equal(t, sha256Hex(mainHeader), gotMainSHA)

	// Gzipped CPIO payload preserves unmodified binary bytes.
	cpioGZ, err := gzip.NewReader(bytes.NewReader(rpm1[mainEnd:]))
	require.NoError(t, err)
	cpioBytes, err := io.ReadAll(cpioGZ)
	require.NoError(t, err)
	require.NoError(t, cpioGZ.Close())
	assert.Contains(t, string(cpioBytes), "./usr/bin/microfat")
	assert.Contains(t, string(cpioBytes), testFatMarker)
	assert.Contains(t, string(cpioBytes), "TRAILER!!!")

	// Error checks for BuildDeb / BuildRPM.
	badSpec := ReleaseSpec{Version: "bad"}
	_, err = BuildDeb(badSpec, archAMD64, archBytes)
	require.Error(t, err)
	_, err = BuildDeb(spec, "mips64", archBytes)
	require.Error(t, err)
	_, err = BuildDeb(spec, archAMD64, []byte("corrupt"))
	require.Error(t, err)
	_, err = BuildRPM(badSpec, archAMD64, archBytes)
	require.Error(t, err)
	_, err = BuildRPM(spec, "mips64", archBytes)
	require.Error(t, err)
	_, err = BuildRPM(spec, archAMD64, []byte("corrupt"))
	require.Error(t, err)
	badTimeSpec := spec
	badTimeSpec.CreatedUnix = 1 << 40
	_, err = BuildDeb(badTimeSpec, archAMD64, archBytes)
	require.ErrorContains(t, err, "control.tar.gz")
	_, err = BuildRPM(badTimeSpec, archAMD64, archBytes)
	require.ErrorContains(t, err, "uint32")

	// Lead truncation for long NEVRA and unsorted tag sorting in RPM header.
	longLead := buildRPMLead(strings.Repeat("x", rpmLeadNameBytes+10), rpmArchNumX86_64)
	assert.Equal(t, rpmLeadSize, len(longLead))
	hdr := buildRPMHeader([]rpmTagEntry{
		uint32Tag(rpmTagSize, 10),
		stringTag(rpmTagName, rpmTypeString, "microfat"),
		uint32Tag(rpmTagSize, 10),
	}, false)
	assert.True(t, bytes.HasPrefix(hdr, rpmHeaderMagic))

	// Writer and populate error propagation for tar/gzip helpers.
	modTime := time.Unix(testEpoch, 0).UTC()
	errBoom := errors.New("boom")
	incompressible := make([]byte, 128*1024)
	x := uint32(0x12345678)
	for i := range incompressible {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		incompressible[i] = byte(x)
	}
	require.ErrorIs(t, buildDeterministicTarGzTo(io.Discard, modTime, func(*tar.Writer) error {
		return errBoom
	}), errBoom)
	require.ErrorIs(t, buildDeterministicTarGzTo(&failingWriter{failAt: 1, err: errBoom}, modTime, func(tw *tar.Writer) error {
		return writeTarReg(tw, "microfat", []byte("ok"), executableMode, modTime)
	}), errBoom)
	require.ErrorContains(t, buildDeterministicTarGzTo(io.Discard, modTime, func(tw *tar.Writer) error {
		return writeTarReg(tw, strings.Repeat("a", 120), []byte("ok"), executableMode, modTime)
	}), "USTAR cannot encode Name")
	require.ErrorIs(t, buildDeterministicTarGzTo(&failingWriter{failAt: 2, err: errBoom}, modTime, func(tw *tar.Writer) error {
		return writeTarReg(tw, "microfat", incompressible, executableMode, modTime)
	}), errBoom)
	require.Error(t, buildDeterministicTarGzTo(io.Discard, modTime, func(tw *tar.Writer) error {
		if err := tw.WriteHeader(&tar.Header{
			Name:     "short",
			Typeflag: tar.TypeReg,
			Mode:     executableMode,
			Size:     10,
			ModTime:  modTime,
			Format:   tar.FormatUSTAR,
		}); err != nil {
			return err
		}
		_, err := tw.Write([]byte("short"))
		return err
	}))
	require.ErrorIs(t, gzipDeterministicTo(&failingWriter{failAt: 1, err: errBoom}, incompressible, modTime), errBoom)
	require.ErrorIs(t, gzipDeterministicTo(&failingWriter{failAt: 2, err: errBoom}, bytes.Repeat([]byte("x"), 1024), modTime), errBoom)
}

type failingWriter struct {
	calls  int
	failAt int
	err    error
}

func (f *failingWriter) Write(p []byte) (int, error) {
	f.calls++
	if f.calls >= f.failAt {
		return 0, f.err
	}
	return len(p), nil
}

func TestGenerateAll_WritesSortedChecksums(t *testing.T) {
	t.Parallel()
	archBytes, sumHex, _ := buildTestReleaseArchive(t, true, "")
	outDir := filepath.Join(t.TempDir(), "distpkg")
	res, err := GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir:       outDir,
		AMD64Archive: archBytes,
		ARM64Archive: archBytes,
	})
	require.NoError(t, err)
	require.Len(t, res.Artifacts, 8)
	sumsRaw, err := os.ReadFile(filepath.Join(outDir, "SHA256SUMS"))
	require.NoError(t, err)
	assert.Contains(t, string(sumsRaw), "deb/microfat_"+testVersion+"_amd64.deb")
	assert.Contains(t, string(sumsRaw), "rpm/microfat-"+testVersion+"-1.aarch64.rpm")
	assert.Contains(t, string(sumsRaw), "nix/flake.nix")
	assert.Contains(t, string(sumsRaw), "aur/PKGBUILD")
	assert.Contains(t, string(sumsRaw), "aur/.SRCINFO")

	_, err = GenerateAll(GenerateOptions{Spec: ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex}})
	require.ErrorContains(t, err, "output directory")
	_, err = GenerateAll(GenerateOptions{Spec: ReleaseSpec{Version: "bad"}, OutDir: outDir})
	require.Error(t, err)

	// No optional binary archives: writes only metadata files.
	metaDir := filepath.Join(t.TempDir(), "meta-only")
	metaRes, err := GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir: metaDir,
	})
	require.NoError(t, err)
	require.Len(t, metaRes.Artifacts, 4)

	// Invalid archive bytes and uint32-overflow RPM timestamp.
	_, err = GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir:       filepath.Join(t.TempDir(), "bad-deb"),
		AMD64Archive: []byte("corrupt"),
	})
	require.ErrorContains(t, err, ".deb")
	_, err = GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: math.MaxUint32 + 1},
		OutDir:       filepath.Join(t.TempDir(), "bad-rpm"),
		AMD64Archive: archBytes,
	})
	require.ErrorContains(t, err, ".rpm")

	// Filesystem write error paths (OutDir is a file; target file and SHA256SUMS are directories).
	blockerFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blockerFile, []byte("x"), 0o600))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir: blockerFile,
	})
	require.ErrorContains(t, err, "creating directory")

	dirFileBlock := filepath.Join(t.TempDir(), "dir-file-block")
	require.NoError(t, os.MkdirAll(filepath.Join(dirFileBlock, "nix", "flake.nix"), 0o750))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir: dirFileBlock,
	})
	require.ErrorContains(t, err, "writing nix/flake.nix")

	dirSumsBlock := filepath.Join(t.TempDir(), "dir-sums-block")
	require.NoError(t, os.MkdirAll(filepath.Join(dirSumsBlock, "SHA256SUMS"), 0o750))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: sumHex, ARM64SHA256: sumHex, CreatedUnix: testEpoch},
		OutDir: dirSumsBlock,
	})
	require.ErrorContains(t, err, "writing SHA256SUMS")
}
