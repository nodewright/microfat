package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	testLicense   = "Apache License Version 2.0\n"

	cpioNewcMagic         = "070701"
	cpioNewcHeaderLen     = 110
	cpioHexBase           = 16
	cpioHexBits32         = 32
	cpioInoStart          = 6
	cpioInoEnd            = 14
	cpioModeStart         = 14
	cpioModeEnd           = 22
	cpioNlinkStart        = 38
	cpioNlinkEnd          = 46
	cpioSizeStart         = 54
	cpioSizeEnd           = 62
	cpioNameSizeStart     = 94
	cpioNameSizeEnd       = 102
	testCPIOModeDir       = uint32(0o040755)
	testCPIODirNlink      = uint32(2)
	rpmHeaderHdrBytes     = 16
	rpmHeaderNidxOff      = 8
	rpmHeaderHsizeOff     = 12
	rpmTagEntrySize       = 16
	rpmDirPermText        = "drwxr-xr-x"
	rpmDirModeOctal       = "40755"
	rpmLicenseParent      = "/usr/share/licenses/"
	rpmLicenseDirPath     = "/usr/share/licenses/microfat"
	testRPMLicenseDirName = "microfat"
	rpmDirMetaFields      = 7
	rpmHeaderSections     = 2
	rpmHexFieldWidth      = 4
	rpmDecimalBase        = 10
	rpmEvalFlagArgs       = 2
	rpmEvalBaseMacroArgs  = 12
	rpmDefineFlag         = "--define"
)

func buildSyntheticELF64(machine elf.Machine, tail []byte) []byte {
	out := make([]byte, elfHeaderBytes+len(tail))
	copy(out[:4], elf.ELFMAG)
	out[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	out[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	out[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(out[elfTypeOffset:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(out[elfMachineOffset:], uint16(machine))
	binary.LittleEndian.PutUint32(out[elfVersionOffset:], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(out[elfEhsizeOffset:], elfHeaderBytes)
	copy(out[elfHeaderBytes:], tail)
	return out
}

type testArchiveOpts struct {
	arch           string
	omitMinimal    bool
	omitLicense    bool
	nonExecCLI     bool
	zeroSizeCLI    bool
	symlinkLicense bool
	extraEntry     string
	trailingBytes  []byte
}

func buildTestReleaseArchiveOpts(t *testing.T, opts testArchiveOpts) (archive []byte, sumHex string, cliBytes []byte) {
	t.Helper()
	machine := elf.EM_X86_64
	if opts.arch == archARM64 {
		machine = elf.EM_AARCH64
	}
	cliBytes = buildSyntheticELF64(machine, []byte("-cli-payload-"+testFatMarker))
	if opts.zeroSizeCLI {
		cliBytes = nil
	}
	stubFull := buildSyntheticELF64(machine, []byte("-stub-full"))
	stubMin := buildSyntheticELF64(machine, []byte("-stub-min"))

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	addFile := func(name string, data []byte, typ byte, mode int64) {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: typ,
			Mode:     mode,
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

	addFile("README.md", []byte("doc"), tar.TypeReg, regularFileMode)
	cliMode := int64(executableMode)
	if opts.nonExecCLI {
		cliMode = regularFileMode
	}
	addFile("microfat", cliBytes, tar.TypeReg, cliMode)
	addFile("microfat-stub", stubFull, tar.TypeReg, executableMode)
	if !opts.omitMinimal {
		addFile("microfat-stub-minimal", stubMin, tar.TypeReg, executableMode)
	}
	if !opts.omitLicense {
		if opts.symlinkLicense {
			addFile(licenseFileName, nil, tar.TypeSymlink, regularFileMode)
		} else {
			addFile(licenseFileName, []byte(testLicense), tar.TypeReg, regularFileMode)
		}
	}
	if opts.extraEntry != "" {
		switch opts.extraEntry {
		case "dup":
			addFile("./microfat", cliBytes, tar.TypeReg, executableMode)
		case "symlink":
			addFile("microfat-stub-minimal", nil, tar.TypeSymlink, executableMode)
		default:
			addFile(opts.extraEntry, []byte("bad"), tar.TypeReg, executableMode)
		}
	}
	require.NoError(t, tw.Close())
	if len(opts.trailingBytes) > 0 {
		_, err := gz.Write(opts.trailingBytes)
		require.NoError(t, err)
	}
	require.NoError(t, gz.Close())
	archive = buf.Bytes()
	return archive, sha256Hex(archive), cliBytes
}

func TestLoadSpecFromChecksumsAndValidate(t *testing.T) {
	t.Parallel()
	_, amdSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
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

	badSpecs := []ReleaseSpec{
		{Version: "bad", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: "0.2.3", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: testVersion, Repository: "evil/repo", AMD64SHA256: amdSum, ARM64SHA256: armSum},
		{Version: testVersion, AMD64SHA256: "short", ARM64SHA256: armSum},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: "short"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: -1},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Maintainer: "bad\nline"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Maintainer: "bad%macro"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Description: "bad $(id)"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Description: "bad'quote"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Description: "bad`tick`"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Homepage: "http://insecure.example"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, Homepage: "https://has space.example"},
		{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, License: "Apache 2.0"},
	}
	for _, s := range badSpecs {
		_, err := Validate(s)
		require.Error(t, err, "%+v", s)
	}
	_, err = digestForArch(spec, "mips64")
	require.Error(t, err)
}

func TestExtractVerifiedBinaries_ErrorsAndIntegrity(t *testing.T) {
	t.Parallel()
	good, goodSum, cliBytes := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
	files, err := ExtractVerifiedBinaries(good, goodSum, archAMD64)
	require.NoError(t, err)
	require.Len(t, files, 3)
	assert.Equal(t, "microfat", files[0].Name)
	assert.Equal(t, cliBytes, files[0].Data)

	_, err = ExtractVerifiedBinaries(good, "nothex", archAMD64)
	require.Error(t, err)
	_, err = ExtractVerifiedBinaries(good, goodSum, "mips64")
	require.ErrorContains(t, err, "unsupported architecture")
	_, err = ExtractVerifiedBinaries(good, goodSum, archARM64)
	require.ErrorContains(t, err, "architecture does not match arm64")
	_, err = ExtractVerifiedBinaries(good, strings.Repeat("0", 64), archAMD64)
	require.ErrorContains(t, err, "mismatch")
	notGz := []byte("not-gzip")
	_, err = ExtractVerifiedBinaries(notGz, sha256Hex(notGz), archAMD64)
	require.ErrorContains(t, err, "gzip")

	missing, missSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, omitMinimal: true})
	_, err = ExtractVerifiedBinaries(missing, missSum, archAMD64)
	require.ErrorContains(t, err, "missing required binary")

	missingLic, missLicSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, omitLicense: true})
	_, err = ExtractVerifiedBinaries(missingLic, missLicSum, archAMD64)
	require.ErrorContains(t, err, "missing required LICENSE")

	symLic, symLicSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, symlinkLicense: true})
	_, err = ExtractVerifiedBinaries(symLic, symLicSum, archAMD64)
	require.ErrorContains(t, err, "regular file")

	nonExec, nonExecSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, nonExecCLI: true})
	_, err = ExtractVerifiedBinaries(nonExec, nonExecSum, archAMD64)
	require.ErrorContains(t, err, "executable")

	zeroCLI, zeroSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, zeroSizeCLI: true})
	_, err = ExtractVerifiedBinaries(zeroCLI, zeroSum, archAMD64)
	require.ErrorContains(t, err, "nonempty")

	dup, dupSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, extraEntry: "dup"})
	_, err = ExtractVerifiedBinaries(dup, dupSum, archAMD64)
	require.ErrorContains(t, err, "duplicate")

	sym, symSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, omitMinimal: true, extraEntry: "symlink"})
	_, err = ExtractVerifiedBinaries(sym, symSum, archAMD64)
	require.ErrorContains(t, err, "regular file")

	trav, travSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, extraEntry: "../escape"})
	_, err = ExtractVerifiedBinaries(trav, travSum, archAMD64)
	require.ErrorContains(t, err, "unsafe")

	// Nested sub/microfat is NOT matched as root microfat.
	nested, nestedSum, _ := buildTestReleaseArchiveOpts(
		t, testArchiveOpts{arch: archAMD64, omitMinimal: true, extraEntry: "sub/microfat-stub-minimal"},
	)
	_, err = ExtractVerifiedBinaries(nested, nestedSum, archAMD64)
	require.ErrorContains(t, err, "missing required binary")

	// Trailing non-zero garbage after tar archive fails closed.
	trail, trailSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64, trailingBytes: []byte("extra-garbage")})
	_, err = ExtractVerifiedBinaries(trail, trailSum, archAMD64)
	require.ErrorContains(t, err, "unexpected data after tar archive")

	// Truncated tar header and body inside valid gzip stream.
	var truncBuf bytes.Buffer
	gzTrunc := gzip.NewWriter(&truncBuf)
	_, err = gzTrunc.Write([]byte("not-a-valid-tar-header"))
	require.NoError(t, err)
	require.NoError(t, gzTrunc.Close())
	_, err = ExtractVerifiedBinaries(truncBuf.Bytes(), sha256Hex(truncBuf.Bytes()), archAMD64)
	require.ErrorContains(t, err, "reading tar entry")

	var shortBodyBuf bytes.Buffer
	gzShort := gzip.NewWriter(&shortBodyBuf)
	twShort := tar.NewWriter(gzShort)
	require.NoError(t, twShort.WriteHeader(&tar.Header{
		Name: "microfat", Typeflag: tar.TypeReg, Mode: executableMode, Size: 100,
	}))
	_, err = twShort.Write([]byte("tiny"))
	require.NoError(t, err)
	require.NoError(t, gzShort.Close())
	_, err = ExtractVerifiedBinaries(shortBodyBuf.Bytes(), sha256Hex(shortBodyBuf.Bytes()), archAMD64)
	require.ErrorContains(t, err, "reading archive binary")

	require.ErrorContains(t, validateELF64ForArch([]byte("short"), archAMD64), "truncated")
	require.Error(t, validateELF64ForArch([]byte("short"), "mips64"))

	// Decompressed size limit guard inside drainTarPadding.
	over := &io.LimitedReader{R: bytes.NewReader(nil), N: 0}
	require.ErrorContains(t, drainTarPadding(over), "decompressed size limit")

	for _, badName := range []string{"", ".", "/abs/microfat", `sub\microfat`, "a/../b", "bad\x00name"} {
		_, ok := cleanArchiveEntryPath(badName)
		assert.False(t, ok, badName)
	}
}

func TestRenderNixAURAndRPMSpec(t *testing.T) {
	t.Parallel()
	_, amdSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
	spec := ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: amdSum, CreatedUnix: testEpoch}

	flake, err := RenderNixFlake(spec)
	require.NoError(t, err)
	assert.Contains(t, string(flake), "dontStrip = true;")
	assert.Contains(t, string(flake), "dontPatchELF = true;")
	assert.Contains(t, string(flake), "install -Dm644 LICENSE $out/share/licenses/microfat/LICENSE")
	assert.Contains(t, string(flake), "sha256-")

	pkgbuild, err := RenderAURPKGBUILD(spec)
	require.NoError(t, err)
	assert.Contains(t, string(pkgbuild), "pkgdesc='")
	assert.Contains(t, string(pkgbuild), "options=('!strip' '!debug')")
	assert.Contains(t, string(pkgbuild), "install -Dm644 \"${srcdir}/LICENSE\"")
	assert.Contains(t, string(pkgbuild), amdSum)

	srcinfo, err := RenderAURSRCINFO(spec)
	require.NoError(t, err)
	assert.Contains(t, string(srcinfo), "options = !strip")

	rpmSpec, err := RenderRPMSpec(spec)
	require.NoError(t, err)
	for _, want := range []string{
		"%global _build_id_links none",
		"%global _missing_build_ids_terminate_build 0",
		"%global __brp_strip_lto %{nil}",
		"%global __strip /bin/true",
		"%global __objcopy /bin/true",
		"%global __brp_strip %{nil}",
		"%global __brp_strip_comment_note %{nil}",
		"%global __brp_strip_static_archive %{nil}",
		"%global __brp_check_rpaths %{nil}",
		"%global debug_package %{nil}",
		"%setup -q -c -T",
		"%license LICENSE",
		amdSum,
	} {
		assert.Contains(t, string(rpmSpec), want)
	}

	for _, tc := range []struct {
		license string
		want    string
	}{
		{license: "Apache-2.0", want: "license = licenses.asl20;"},
		{license: "MIT", want: "license = licenses.mit;"},
		{license: "BSD-3-Clause", want: "license = licenses.bsd3;"},
	} {
		t.Run("nix_license_"+tc.license, func(t *testing.T) {
			t.Parallel()
			licSpec := spec
			licSpec.License = tc.license
			rendered, rErr := RenderNixFlake(licSpec)
			require.NoError(t, rErr)
			assert.Contains(t, string(rendered), tc.want)
		})
	}

	unsupportedSpec := spec
	unsupportedSpec.License = "Custom-Unsupported-1.0"
	_, err = RenderNixFlake(unsupportedSpec)
	require.Error(t, err)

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

func TestValidatePrintableSafe(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		val     string
		wantErr bool
	}{
		{name: "ascii", val: "nodewright <microfat@users.noreply.github.com>"},
		{name: "utf8_printable", val: "Maintainer ñ 日本語"},
		{name: "nbsp_u00a0", val: "bad\u00a0space", wantErr: true},
		{name: "zwsp_u200b", val: "zero\u200bwidth", wantErr: true},
		{name: "del_x7f", val: "del\x7fchar", wantErr: true},
		{name: "esc_ctrl", val: "esc\x1bchar", wantErr: true},
		{name: "newline", val: "bad\nline", wantErr: true},
		{name: "nul", val: "bad\x00nul", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validatePrintableSafe("maintainer", tc.val)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}

	_, amdSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
	for _, fieldVal := range []string{"bad\u00a0nbsp", "bad\u200bzwsp", "bad\x7fdel"} {
		_, err := Validate(ReleaseSpec{
			Version:     testVersion,
			AMD64SHA256: amdSum,
			ARM64SHA256: amdSum,
			Maintainer:  fieldVal,
		})
		require.Error(t, err, "%q", fieldVal)
	}
}

func TestBuildDebAndRPM_DeterminismAndRoundTrip(t *testing.T) {
	t.Parallel()
	amdArch, amdSum, cliAMD := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
	armArch, armSum, cliARM := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archARM64})
	spec := ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch}

	// Deterministic .deb build + ./ entries + ./md5sums + copyright + unmodified CLI bytes.
	deb1, err := BuildDeb(spec, archAMD64, amdArch)
	require.NoError(t, err)
	deb2, err := BuildDeb(spec, archAMD64, amdArch)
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

	ctrlEntries := readTarGZEntries(t, members["control.tar.gz"])
	assert.Contains(t, ctrlEntries, "./")
	assert.Contains(t, ctrlEntries, "./control")
	assert.Contains(t, string(ctrlEntries["./md5sums"]), "usr/bin/microfat")
	assert.Contains(t, string(ctrlEntries["./md5sums"]), debCopyrightRel)

	dataEntries := readTarGZEntries(t, members["data.tar.gz"])
	assert.Contains(t, dataEntries, "./")
	assert.Equal(t, cliAMD, dataEntries["./usr/bin/microfat"])
	assert.Equal(t, []byte(testLicense), dataEntries["./"+debCopyrightRel])

	// Deterministic RPM v4 build + CPIO/header directory ownership + live rpm 6.0.2 qualification.
	rpm1, err := BuildRPM(spec, archARM64, armArch)
	require.NoError(t, err)
	rpm2, err := BuildRPM(spec, archARM64, armArch)
	require.NoError(t, err)
	assert.Equal(t, rpm1, rpm2)
	assert.Equal(t, rpmLeadMagic, rpm1[0:4])
	assert.Equal(t, uint16(rpmArchNumAArch64), binary.BigEndian.Uint16(rpm1[8:10]))

	cpioEntries := readRPMNewcCPIO(t, rpm1)
	dirEntry, ok := cpioEntries["."+rpmLicenseDirPath]
	require.True(t, ok, "CPIO missing explicit directory entry %s", "."+rpmLicenseDirPath)
	assert.Equal(t, testCPIOModeDir, dirEntry.mode)
	assert.Equal(t, uint32(0), dirEntry.size)
	assert.Equal(t, testCPIODirNlink, dirEntry.nlink)
	assert.NotZero(t, dirEntry.ino)

	if rpmBin, lookErr := exec.LookPath("rpm"); lookErr == nil {
		rpmPath := filepath.Join(t.TempDir(), "microfat.aarch64.rpm")
		require.NoError(t, os.WriteFile(rpmPath, rpm1, outFileMode))

		verifyOut, vErr := exec.CommandContext(t.Context(), rpmBin, "-Kv", "--nosignature", rpmPath).CombinedOutput()
		require.NoError(t, vErr, "rpm -Kv failed:\n%s", verifyOut)
		assert.Contains(t, string(verifyOut), "Header SHA256 digest: OK")
		assert.Contains(t, string(verifyOut), "Payload SHA256 digest: OK")

		qf := "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}|%{FILEDIGESTALGO}|" +
			"%{PAYLOADSHA256}|%{PAYLOADSHA256ALT}|%{SOURCERPM}|%{PROVIDES}|[%{FILENAMES},]"
		queryOut, qErr := exec.CommandContext(t.Context(), rpmBin, "-q", "--qf", qf, "-p", rpmPath).CombinedOutput()
		require.NoError(t, qErr, "rpm -q failed:\n%s", queryOut)
		assert.Contains(t, string(queryOut), "microfat|"+testVersion+"|1|aarch64|8|")
		assert.Contains(t, string(queryOut), "microfat-"+testVersion+"-1.src.rpm|microfat|")
		assert.Contains(t, string(queryOut), "/usr/bin/microfat,")
		assert.Contains(t, string(queryOut), rpmLicenseDir+licenseFileName+",")

		dirQF := "[%{DIRNAMES},]\n[%{FILENAMES}|%{DIRINDEXES}|%{BASENAMES}|%{FILEMODES:octal}|%{FILESIZES}|%{FILEDIGESTS}|%{FILEINODES}\n]"
		dirOut, dErr := exec.CommandContext(t.Context(), rpmBin, "-q", "--qf", dirQF, "-p", rpmPath).CombinedOutput()
		require.NoError(t, dErr, "rpm -q dir metadata failed:\n%s", dirOut)
		dirLines := strings.Split(strings.TrimSpace(string(dirOut)), "\n")
		require.NotEmpty(t, dirLines)
		assert.Contains(t, dirLines[0], rpmLicenseParent+",")
		assert.Contains(t, dirLines[0], rpmLicenseDir+",")

		dirNames := strings.Split(strings.TrimSuffix(dirLines[0], ","), ",")
		dirMetaFound := false
		wantDirLine := rpmLicenseDirPath + "|"
		for _, line := range dirLines[1:] {
			if !strings.HasPrefix(line, wantDirLine) {
				continue
			}
			parts := strings.Split(line, "|")
			require.Len(t, parts, rpmDirMetaFields)
			dirIdx, idxErr := strconv.Atoi(parts[1])
			require.NoError(t, idxErr)
			require.Less(t, dirIdx, len(dirNames))
			assert.Equal(t, rpmLicenseParent, dirNames[dirIdx])
			assert.Equal(t, testRPMLicenseDirName, parts[2])
			assert.Equal(t, rpmDirModeOctal, parts[3])
			assert.Equal(t, "0", parts[4])
			assert.Equal(t, "", parts[5])
			assert.Equal(t, strconv.FormatUint(uint64(dirEntry.ino), rpmDecimalBase), parts[6])
			dirMetaFound = true
		}
		assert.True(t, dirMetaFound, "rpm metadata missing explicit entry for %s", rpmLicenseDirPath)

		qlpvOut, lErr := exec.CommandContext(t.Context(), rpmBin, "-qlpv", rpmPath).CombinedOutput()
		require.NoError(t, lErr, "rpm -qlpv failed:\n%s", qlpvOut)
		assertRPMQLPVDirEntry(t, string(qlpvOut), rpmLicenseDirPath)

		tmpDB := filepath.Join(t.TempDir(), "rpmdb")
		require.NoError(t, os.MkdirAll(tmpDB, 0o750))
		installOut, iErr := exec.CommandContext(
			t.Context(), rpmBin, "-i", "--test", "--nodeps", "--nosignature", "--ignorearch", "--dbpath", tmpDB, rpmPath,
		).CombinedOutput()
		require.NoError(t, iErr, "rpm -i --test failed:\n%s", installOut)

		if rpm2cpioBin, cErr := exec.LookPath("rpm2cpio"); cErr == nil {
			cpioOut, err := exec.CommandContext(t.Context(), rpm2cpioBin, rpmPath).Output()
			require.NoError(t, err)
			assert.Contains(t, string(cpioOut), string(cliARM))
			assert.Contains(t, string(cpioOut), testLicense)
		}
	} else {
		t.Log("rpm binary not installed; skipping live rpm verification")
	}

	// Error checks for BuildDeb / BuildRPM.
	badSpec := ReleaseSpec{Version: "bad"}
	_, err = BuildDeb(badSpec, archAMD64, amdArch)
	require.Error(t, err)
	_, err = BuildDeb(spec, "mips64", amdArch)
	require.Error(t, err)
	_, err = BuildDeb(spec, archAMD64, []byte("corrupt"))
	require.Error(t, err)
	_, err = BuildRPM(badSpec, archAMD64, amdArch)
	require.Error(t, err)
	_, err = BuildRPM(spec, "mips64", amdArch)
	require.Error(t, err)
	_, err = BuildRPM(spec, archAMD64, []byte("corrupt"))
	require.Error(t, err)
	badTimeSpec := spec
	badTimeSpec.CreatedUnix = 1 << 40
	_, err = BuildDeb(badTimeSpec, archAMD64, amdArch)
	require.ErrorContains(t, err, "control.tar.gz")
	_, err = BuildRPM(badTimeSpec, archAMD64, amdArch)
	require.ErrorContains(t, err, "uint32")

	// Lead truncation for long NEVRA and unsorted tag sorting in RPM header.
	longLead := buildRPMLead(strings.Repeat("x", rpmLeadNameBytes+10), rpmArchNumX86_64)
	assert.Equal(t, rpmLeadSize, len(longLead))
	hdr := buildRPMHeader([]rpmTagEntry{
		uint32Tag(rpmTagSize, 10),
		stringTag(rpmTagName, rpmTypeString, "microfat"),
		uint32Tag(rpmTagSize, 10),
	}, rpmTagHeaderImmutable, false)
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
			Name: "short", Typeflag: tar.TypeReg, Mode: executableMode, Size: 10, ModTime: modTime, Format: tar.FormatUSTAR,
		}); err != nil {
			return err
		}
		_, err := tw.Write([]byte("short"))
		return err
	}))
	require.ErrorIs(t, gzipDeterministicTo(&failingWriter{failAt: 1, err: errBoom}, incompressible, modTime), errBoom)
	require.ErrorIs(t, gzipDeterministicTo(&failingWriter{failAt: 2, err: errBoom}, bytes.Repeat([]byte("x"), 1024), modTime), errBoom)
}

func readTarGZEntries(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	entries := make(map[string][]byte)
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		require.NoError(t, nextErr)
		if hdr.Typeflag == tar.TypeDir {
			entries[hdr.Name] = nil
			continue
		}
		body, readErr := io.ReadAll(tr)
		require.NoError(t, readErr)
		entries[hdr.Name] = body
	}
	return entries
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
	amdArch, amdSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archAMD64})
	armArch, armSum, _ := buildTestReleaseArchiveOpts(t, testArchiveOpts{arch: archARM64})
	outDir := filepath.Join(t.TempDir(), "distpkg")
	res, err := GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir:       outDir,
		AMD64Archive: amdArch,
		ARM64Archive: armArch,
	})
	require.NoError(t, err)
	require.Len(t, res.Artifacts, 8)
	debStat, err := os.Stat(filepath.Join(outDir, "deb", "microfat_"+testVersion+"_amd64.deb"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(outFileMode), debStat.Mode().Perm())
	dirStat, err := os.Stat(filepath.Join(outDir, "deb"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(outDirMode), dirStat.Mode().Perm())

	sumsRaw, err := os.ReadFile(filepath.Join(outDir, "SHA256SUMS"))
	require.NoError(t, err)
	assert.Contains(t, string(sumsRaw), "deb/microfat_"+testVersion+"_amd64.deb")
	assert.Contains(t, string(sumsRaw), "rpm/microfat-"+testVersion+"-1.aarch64.rpm")
	assert.Contains(t, string(sumsRaw), "nix/flake.nix")
	assert.Contains(t, string(sumsRaw), "aur/PKGBUILD")
	assert.Contains(t, string(sumsRaw), "aur/.SRCINFO")

	_, err = GenerateAll(GenerateOptions{Spec: ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum}})
	require.ErrorContains(t, err, "output directory")
	_, err = GenerateAll(GenerateOptions{Spec: ReleaseSpec{Version: "bad"}, OutDir: outDir})
	require.Error(t, err)

	metaDir := filepath.Join(t.TempDir(), "meta-only")
	metaRes, err := GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir: metaDir,
	})
	require.NoError(t, err)
	require.Len(t, metaRes.Artifacts, 4)

	_, err = GenerateAll(GenerateOptions{
		Spec: ReleaseSpec{
			Version:     testVersion,
			AMD64SHA256: amdSum,
			ARM64SHA256: armSum,
			CreatedUnix: testEpoch,
			License:     "Custom-Unsupported-1.0",
		},
		OutDir: filepath.Join(t.TempDir(), "bad-nix-license"),
	})
	require.ErrorContains(t, err, "Nix")

	_, err = GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir:       filepath.Join(t.TempDir(), "bad-deb"),
		AMD64Archive: []byte("corrupt"),
	})
	require.ErrorContains(t, err, ".deb")
	_, err = GenerateAll(GenerateOptions{
		Spec:         ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: math.MaxUint32 + 1},
		OutDir:       filepath.Join(t.TempDir(), "bad-rpm"),
		AMD64Archive: amdArch,
	})
	require.ErrorContains(t, err, ".rpm")

	blockerFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blockerFile, []byte("x"), 0o600))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir: blockerFile,
	})
	require.ErrorContains(t, err, "creating directory")

	dirFileBlock := filepath.Join(t.TempDir(), "dir-file-block")
	require.NoError(t, os.MkdirAll(filepath.Join(dirFileBlock, "nix", "flake.nix"), 0o750))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir: dirFileBlock,
	})
	require.ErrorContains(t, err, "writing nix/flake.nix")

	dirSumsBlock := filepath.Join(t.TempDir(), "dir-sums-block")
	require.NoError(t, os.MkdirAll(filepath.Join(dirSumsBlock, "SHA256SUMS"), 0o750))
	_, err = GenerateAll(GenerateOptions{
		Spec:   ReleaseSpec{Version: testVersion, AMD64SHA256: amdSum, ARM64SHA256: armSum, CreatedUnix: testEpoch},
		OutDir: dirSumsBlock,
	})
	require.ErrorContains(t, err, "writing SHA256SUMS")
}

type parsedCPIOEntry struct {
	ino   uint32
	mode  uint32
	nlink uint32
	size  uint32
	data  []byte
}

func readRPMNewcCPIO(t *testing.T, rpmBytes []byte) map[string]parsedCPIOEntry {
	t.Helper()
	require.Greater(t, len(rpmBytes), rpmLeadSize)
	pos := rpmLeadSize
	for i := range rpmHeaderSections {
		require.GreaterOrEqual(t, len(rpmBytes)-pos, rpmHeaderHdrBytes)
		require.Equal(t, rpmHeaderMagic, rpmBytes[pos:pos+len(rpmHeaderMagic)])
		nindex := int(binary.BigEndian.Uint32(rpmBytes[pos+rpmHeaderNidxOff : pos+rpmHeaderNidxOff+rpmHexFieldWidth]))
		hsize := int(binary.BigEndian.Uint32(rpmBytes[pos+rpmHeaderHsizeOff : pos+rpmHeaderHsizeOff+rpmHexFieldWidth]))
		pos += rpmHeaderHdrBytes + nindex*rpmTagEntrySize + hsize
		if i == 0 && pos%rpmHeaderAlign != 0 {
			pos += rpmHeaderAlign - (pos % rpmHeaderAlign)
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(rpmBytes[pos:]))
	require.NoError(t, err)
	defer func() { _ = gz.Close() }()
	raw, err := io.ReadAll(gz)
	require.NoError(t, err)
	return parseNewcCPIO(t, raw)
}

func parseNewcCPIO(t *testing.T, raw []byte) map[string]parsedCPIOEntry {
	t.Helper()
	entries := make(map[string]parsedCPIOEntry)
	pos := 0
	for pos < len(raw) {
		require.GreaterOrEqual(t, len(raw)-pos, cpioNewcHeaderLen)
		hdr := raw[pos : pos+cpioNewcHeaderLen]
		require.Equal(t, cpioNewcMagic, string(hdr[:len(cpioNewcMagic)]))
		ino := parseCPIOHex32(t, hdr[cpioInoStart:cpioInoEnd])
		mode := parseCPIOHex32(t, hdr[cpioModeStart:cpioModeEnd])
		nlink := parseCPIOHex32(t, hdr[cpioNlinkStart:cpioNlinkEnd])
		size := parseCPIOHex32(t, hdr[cpioSizeStart:cpioSizeEnd])
		nameSize := int(parseCPIOHex32(t, hdr[cpioNameSizeStart:cpioNameSizeEnd]))
		pos += cpioNewcHeaderLen

		require.Greater(t, nameSize, 0)
		require.GreaterOrEqual(t, len(raw)-pos, nameSize)
		name := strings.TrimSuffix(string(raw[pos:pos+nameSize]), "\x00")
		pos += nameSize
		if rem := pos % cpioAlign; rem != 0 {
			pos += cpioAlign - rem
		}
		var data []byte
		if size > 0 {
			require.GreaterOrEqual(t, len(raw)-pos, int(size))
			data = raw[pos : pos+int(size)]
			pos += int(size)
			if rem := pos % cpioAlign; rem != 0 {
				pos += cpioAlign - rem
			}
		}
		if name == "TRAILER!!!" {
			break
		}
		entries[name] = parsedCPIOEntry{ino: ino, mode: mode, nlink: nlink, size: size, data: data}
	}
	return entries
}

func parseCPIOHex32(t *testing.T, b []byte) uint32 {
	t.Helper()
	v, err := strconv.ParseUint(string(b), cpioHexBase, cpioHexBits32)
	require.NoError(t, err)
	return uint32(v)
}

func evalRPMMacro(t *testing.T, rpmBin, expr string, extraArgs ...string) string {
	t.Helper()
	args := make([]string, 0, len(extraArgs)+rpmEvalFlagArgs)
	args = append(args, extraArgs...)
	args = append(args, "--eval", expr)
	out, err := exec.CommandContext(t.Context(), rpmBin, args...).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			require.NoError(t, err, "rpm --eval %q failed:\n%s", expr, exitErr.Stderr)
		}
		require.NoError(t, err, "rpm --eval %q failed", expr)
	}
	return strings.TrimSpace(string(out))
}

func expectedRPMBuildLicenseDir(t *testing.T, rpmBin, version string, extraArgs ...string) string {
	t.Helper()
	macroArgs := make([]string, 0, len(extraArgs)+rpmEvalBaseMacroArgs)
	macroArgs = append(macroArgs, extraArgs...)
	macroArgs = append(macroArgs,
		rpmDefineFlag, "NAME "+testRPMLicenseDirName,
		rpmDefineFlag, "name "+testRPMLicenseDirName,
		rpmDefineFlag, "VERSION "+version,
		rpmDefineFlag, "version "+version,
		rpmDefineFlag, "RELEASE 1",
		rpmDefineFlag, "release 1",
	)
	baseDir := strings.TrimRight(evalRPMMacro(t, rpmBin, "%{_defaultlicensedir}", macroArgs...), "/")
	require.True(t, strings.HasPrefix(baseDir, "/"), "unexpected %%{_defaultlicensedir}: %q", baseDir)
	require.NotContains(t, baseDir, "%", "unexpanded %%{_defaultlicensedir}: %q", baseDir)

	subDir := evalRPMMacro(t, rpmBin, "%{expand:%{?_docdir_fmt}}", macroArgs...)
	if subDir == "" {
		subDir = testRPMLicenseDirName + "-" + version
	}
	require.NotContains(t, subDir, "%", "unexpanded %%{_docdir_fmt}: %q", subDir)
	require.NotContains(t, subDir, "/", "invalid %%{_docdir_fmt} subdir: %q", subDir)
	require.True(t, strings.HasPrefix(subDir, testRPMLicenseDirName), "unexpected license subdir: %q", subDir)
	return baseDir + "/" + subDir
}

func TestExpectedRPMBuildLicenseDir_MacroVariants(t *testing.T) {
	t.Parallel()
	rpmBin, err := exec.LookPath("rpm")
	if err != nil {
		t.Skip("rpm not installed; skipping macro expansion verification")
	}

	const (
		defaultLicBase = "/usr/share/licenses"
		customLicBase  = "/usr/local/share/licenses"
	)
	for _, tc := range []struct {
		name      string
		extraArgs []string
		want      string
	}{
		{
			name:      "name_only_docdir_fmt",
			extraArgs: []string{rpmDefineFlag, "_defaultlicensedir " + defaultLicBase, rpmDefineFlag, "_docdir_fmt %%{NAME}"},
			want:      rpmLicenseDirPath,
		},
		{
			name:      "undefined_docdir_fmt_falls_back_to_name_version",
			extraArgs: []string{rpmDefineFlag, "_defaultlicensedir " + defaultLicBase, "--undefine", "_docdir_fmt"},
			want:      rpmLicenseDirPath + "-" + testVersion,
		},
		{
			name:      "empty_docdir_fmt_falls_back_to_name_version",
			extraArgs: []string{rpmDefineFlag, "_defaultlicensedir " + defaultLicBase, rpmDefineFlag, "_docdir_fmt %{nil}"},
			want:      rpmLicenseDirPath + "-" + testVersion,
		},
		{
			name: "name_version_release_docdir_fmt",
			extraArgs: []string{
				rpmDefineFlag, "_defaultlicensedir " + defaultLicBase,
				rpmDefineFlag, "_docdir_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}",
			},
			want: rpmLicenseDirPath + "-" + testVersion + "-1",
		},
		{
			name: "custom_defaultlicensedir",
			extraArgs: []string{
				rpmDefineFlag, "_defaultlicensedir " + customLicBase,
				rpmDefineFlag, "_docdir_fmt %%{NAME}",
			},
			want: customLicBase + "/" + testRPMLicenseDirName,
		},
		{
			name: "stderr_warning_does_not_pollute_stdout",
			extraArgs: []string{
				rpmDefineFlag, "_defaultlicensedir " + defaultLicBase,
				rpmDefineFlag, "_docdir_fmt %{warn:host macro notice}%%{NAME}",
			},
			want: rpmLicenseDirPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := expectedRPMBuildLicenseDir(t, rpmBin, testVersion, tc.extraArgs...)
			assert.Equal(t, tc.want, got)
		})
	}
}

func assertRPMQLPVDirEntry(t *testing.T, qlpvOut, dirPath string) {
	t.Helper()
	for line := range strings.SplitSeq(qlpvOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[len(fields)-1] != dirPath {
			continue
		}
		assert.Equal(t, rpmDirPermText, fields[0], line)
		assert.Equal(t, strconv.FormatUint(uint64(testCPIODirNlink), rpmDecimalBase), fields[1], line)
		assert.Equal(t, packageOwnerRoot, fields[2], line)
		assert.Equal(t, packageOwnerRoot, fields[3], line)
		assert.Equal(t, "0", fields[4], line)
		return
	}
	require.Failf(t, "missing directory entry in rpm -qlpv output", "expected %s in:\n%s", dirPath, qlpvOut)
}

func TestRenderRPMSpec_RPMBuild(t *testing.T) {
	t.Parallel()
	rpmbuildBin, err := exec.LookPath("rpmbuild")
	if err != nil {
		t.Skip("rpmbuild not installed; skipping live rpmbuild verification")
	}
	rpmBin, err := exec.LookPath("rpm")
	if err != nil {
		t.Skip("rpm not installed; skipping live rpmbuild verification")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed; skipping live rpmbuild verification")
	}

	var hostArch string
	switch runtime.GOARCH {
	case archAMD64:
		hostArch = archAMD64
	case archARM64:
		hostArch = archARM64
	default:
		t.Skipf("unsupported host GOARCH %s for RPM spec ExclusiveArch", runtime.GOARCH)
	}

	// Build a stripped ELF64 executable lacking .note.gnu.build-id.
	srcDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/tiny\n\ngo 1.27\n"), outFileMode))
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main() {}\n"), outFileMode))
	binPath := filepath.Join(srcDir, "tiny")
	buildCmd := exec.CommandContext(t.Context(), goBin, "build", "-ldflags=-s -w -buildid=", "-o", binPath, ".")
	buildCmd.Dir = srcDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH="+hostArch, "GOOS=linux")
	buildOut, bErr := buildCmd.CombinedOutput()
	require.NoError(t, bErr, "building stripped ELF failed:\n%s", buildOut)

	ef, efErr := elf.Open(binPath)
	require.NoError(t, efErr)
	assert.Nil(t, ef.Section(".note.gnu.build-id"), "test ELF must lack .note.gnu.build-id")
	assert.Nil(t, ef.Section(".symtab"), "test ELF must be stripped")
	require.NoError(t, ef.Close())

	elfBytes, err := os.ReadFile(binPath)
	require.NoError(t, err)
	elfSHA := sha256Hex(elfBytes)

	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	for _, name := range expectedBinaries {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Typeflag: tar.TypeReg, Mode: executableMode, Size: int64(len(elfBytes)),
		}))
		_, err = tw.Write(elfBytes)
		require.NoError(t, err)
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: licenseFileName, Typeflag: tar.TypeReg, Mode: regularFileMode, Size: int64(len(testLicense)),
	}))
	_, err = tw.Write([]byte(testLicense))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	archBytes := tarBuf.Bytes()
	archSum := sha256Hex(archBytes)
	dummySum := strings.Repeat("a", sha256ByteLen*2)
	spec := ReleaseSpec{
		Version:     testVersion,
		AMD64SHA256: dummySum,
		ARM64SHA256: dummySum,
		CreatedUnix: testEpoch,
	}
	if hostArch == archAMD64 {
		spec.AMD64SHA256 = archSum
	} else {
		spec.ARM64SHA256 = archSum
	}

	renderedSpec, err := RenderRPMSpec(spec)
	require.NoError(t, err)
	for _, want := range []string{
		"%global _build_id_links none",
		"%global _missing_build_ids_terminate_build 0",
		"%global __brp_strip_lto %{nil}",
	} {
		assert.Contains(t, string(renderedSpec), want)
	}

	topDir := t.TempDir()
	for _, sub := range []string{"BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS"} {
		require.NoError(t, os.MkdirAll(filepath.Join(topDir, sub), 0o750))
	}
	require.NoError(t, os.WriteFile(filepath.Join(topDir, "SOURCES", ArchiveName(testVersion, hostArch)), archBytes, outFileMode))
	specPath := filepath.Join(topDir, "SPECS", "microfat.spec")
	require.NoError(t, os.WriteFile(specPath, renderedSpec, outFileMode))

	rbOut, rbErr := exec.CommandContext(
		t.Context(), rpmbuildBin, "--define", "_topdir "+topDir, "-bb", specPath,
	).CombinedOutput()
	require.NoError(t, rbErr, "rpmbuild -bb failed:\n%s", rbOut)

	rpmArch, _ := rpmArchFor(hostArch)
	builtRPM := filepath.Join(topDir, "RPMS", rpmArch, "microfat-"+testVersion+"-1."+rpmArch+".rpm")
	verifyOut, vErr := exec.CommandContext(t.Context(), rpmBin, "-Kv", "--nosignature", builtRPM).CombinedOutput()
	require.NoError(t, vErr, "rpm -Kv failed on rpmbuild output:\n%s", verifyOut)

	expectedLicDir := expectedRPMBuildLicenseDir(t, rpmBin, testVersion)
	qlpvOut, lErr := exec.CommandContext(t.Context(), rpmBin, "-qlpv", builtRPM).CombinedOutput()
	require.NoError(t, lErr, "rpm -qlpv failed on rpmbuild output:\n%s", qlpvOut)
	assertRPMQLPVDirEntry(t, string(qlpvOut), expectedLicDir)
	assert.Contains(t, string(qlpvOut), expectedLicDir+"/"+licenseFileName)
	assert.Contains(t, string(qlpvOut), "/usr/bin/microfat")

	if rpm2cpioBin, cErr := exec.LookPath("rpm2cpio"); cErr == nil {
		cpioRaw, pErr := exec.CommandContext(t.Context(), rpm2cpioBin, builtRPM).Output()
		require.NoError(t, pErr)
		builtCPIO := parseNewcCPIO(t, cpioRaw)
		cliEntry, hasCLI := builtCPIO["./usr/bin/microfat"]
		require.True(t, hasCLI, "rpmbuild RPM missing ./usr/bin/microfat")
		assert.Equal(t, elfSHA, sha256Hex(cliEntry.data), "rpmbuild altered stripped ELF bytes")
	}
}
