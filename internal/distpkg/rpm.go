package distpkg

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
	"time"
)

const (
	rpmLeadSize         = 96
	rpmLeadMajor        = 3
	rpmLeadMinor        = 0
	rpmLeadNameBytes    = 66
	rpmLeadOSLinux      = 1
	rpmLeadSigHeader    = 5
	rpmArchNumX86_64    = 1
	rpmArchNumAArch64   = 19
	rpmHeaderAlign      = 8
	rpmInt32Align       = 4
	rpmInt16Align       = 2
	rpmIndexEntryBytes  = 16
	cpioAlign           = 4
	cpioModeRegExec     = 0o100755
	cpioModeRegFile     = 0o100644
	cpioModeDir         = 0o040755
	cpioDirNlink        = 2
	rpmTypeInt16        = uint32(3)
	rpmTypeInt32        = uint32(4)
	rpmTypeString       = uint32(6)
	rpmTypeBin          = uint32(7)
	rpmTypeStringArray  = uint32(8)
	rpmTypeI18NString   = uint32(9)
	rpmDigestAlgoSHA256 = uint32(8)
	rpmFileFlagLicense  = uint32(128)
	rpmVerifyAllFlags   = uint32(0xffffffff)
	rpmSenseEqual       = uint32(8)
	rpmSenseRPMLibLE    = uint32(0x0100000a)

	rpmTagHeaderSignatures = uint32(62)
	rpmTagHeaderImmutable  = uint32(63)
	rpmTagHeaderI18NTable  = uint32(100)

	rpmSigTagSHA256     = uint32(273)
	rpmSigTagSize       = uint32(1000)
	rpmSigTagPayloadLen = uint32(1007)

	rpmTagName              = uint32(1000)
	rpmTagVersion           = uint32(1001)
	rpmTagRelease           = uint32(1002)
	rpmTagSummary           = uint32(1004)
	rpmTagDescription       = uint32(1005)
	rpmTagBuildTime         = uint32(1006)
	rpmTagSize              = uint32(1009)
	rpmTagLicense           = uint32(1014)
	rpmTagURL               = uint32(1020)
	rpmTagOS                = uint32(1021)
	rpmTagArch              = uint32(1022)
	rpmTagFileSizes         = uint32(1028)
	rpmTagFileModes         = uint32(1030)
	rpmTagFileRdevs         = uint32(1033)
	rpmTagFileMtimes        = uint32(1034)
	rpmTagFileDigests       = uint32(1035)
	rpmTagFileLinktos       = uint32(1036)
	rpmTagFileFlags         = uint32(1037)
	rpmTagFileUserName      = uint32(1039)
	rpmTagFileGroupName     = uint32(1040)
	rpmTagSourceRPM         = uint32(1044)
	rpmTagFileVerifyFlags   = uint32(1045)
	rpmTagProvideName       = uint32(1047)
	rpmTagRequireFlags      = uint32(1048)
	rpmTagRequireName       = uint32(1049)
	rpmTagRequireVersion    = uint32(1050)
	rpmTagFileDevices       = uint32(1095)
	rpmTagFileInodes        = uint32(1096)
	rpmTagFileLangs         = uint32(1097)
	rpmTagProvideFlags      = uint32(1112)
	rpmTagProvideVersion    = uint32(1113)
	rpmTagDirIndexes        = uint32(1116)
	rpmTagBaseNames         = uint32(1117)
	rpmTagDirNames          = uint32(1118)
	rpmTagPayloadFormat     = uint32(1124)
	rpmTagPayloadComp       = uint32(1125)
	rpmTagPayloadFlags      = uint32(1126)
	rpmTagFileDigestAlgo    = uint32(5011)
	rpmTagPayloadSHA256     = uint32(5092)
	rpmTagPayloadSHA256Algo = uint32(5093)
	rpmTagPayloadSHA256Alt  = uint32(5097)

	rpmBinDir           = "/usr/bin/"
	rpmLicenseParentDir = "/usr/share/licenses/"
	rpmLicenseDirName   = "microfat"
	rpmLicenseDir       = "/usr/share/licenses/microfat/"
	rpmDirIdxBin        = uint32(0)
	rpmDirIdxLicParent  = uint32(1)
	rpmDirIdxLicDir     = uint32(2)
	rpmInodeLicDirOff   = 1
	rpmInodeLicFileOff  = 2
)

var (
	rpmLeadMagic   = []byte{0xed, 0xab, 0xee, 0xdb}
	rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00}
)

// RenderRPMSpec emits a deterministic RPM .spec file with binary stripping and debuginfo disabled.
func RenderRPMSpec(spec ReleaseSpec) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return renderRPMSpecValidated(spec), nil
}

func renderRPMSpecValidated(spec ReleaseSpec) []byte {
	content := fmt.Sprintf(`%%global __strip /bin/true
%%global __objcopy /bin/true
%%global __brp_strip %%{nil}
%%global __brp_strip_comment_note %%{nil}
%%global __brp_strip_static_archive %%{nil}
%%global __brp_strip_lto %%{nil}
%%global __brp_check_rpaths %%{nil}
%%global _build_id_links none
%%global _missing_build_ids_terminate_build 0
%%global debug_package %%{nil}

Name:           microfat
Version:        %s
Release:        1
Summary:        %s
License:        %s
URL:            %s
ExclusiveArch:  x86_64 aarch64

Source0:        %s
Source1:        %s

%%description
%s

%%prep
%%setup -q -c -T
%%ifarch x86_64
echo "%s  %%{SOURCE0}" | sha256sum -c -
tar -xzf %%{SOURCE0}
%%endif
%%ifarch aarch64
echo "%s  %%{SOURCE1}" | sha256sum -c -
tar -xzf %%{SOURCE1}
%%endif

%%install
mkdir -p %%{buildroot}%%{_bindir}
install -m 0755 microfat %%{buildroot}%%{_bindir}/microfat
install -m 0755 microfat-stub-minimal %%{buildroot}%%{_bindir}/microfat-stub-minimal
install -m 0755 microfat-stub %%{buildroot}%%{_bindir}/microfat-stub

%%files
%%license LICENSE
%%{_bindir}/microfat
%%{_bindir}/microfat-stub-minimal
%%{_bindir}/microfat-stub
`,
		spec.Version,
		spec.Description,
		spec.License,
		spec.Homepage,
		ArchiveURL(spec, archAMD64),
		ArchiveURL(spec, archARM64),
		spec.Description,
		spec.AMD64SHA256,
		spec.ARM64SHA256,
	)
	return []byte(content)
}

// BuildRPM builds a deterministic RPM v4 binary package containing exact unmodified executables
// and LICENSE wrapped in a gzipped SVR4 newc CPIO payload with immutable region headers and SHA-256 digests.
func BuildRPM(spec ReleaseSpec, arch string, archiveTarGz []byte) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return buildRPMValidated(spec, arch, archiveTarGz)
}

func buildRPMValidated(spec ReleaseSpec, arch string, archiveTarGz []byte) ([]byte, error) {
	expectedSum, err := digestForArch(spec, arch)
	if err != nil {
		return nil, err
	}
	rpmArch, archNum := rpmArchFor(arch)
	rel, err := ExtractVerifiedRelease(archiveTarGz, expectedSum, arch)
	if err != nil {
		return nil, err
	}
	if spec.CreatedUnix > math.MaxUint32 {
		return nil, fmt.Errorf("RPM BUILDTIME %d exceeds uint32 range", spec.CreatedUnix)
	}
	mtime32 := uint32(spec.CreatedUnix) // #nosec G115 -- checked 0 <= CreatedUnix <= math.MaxUint32

	cpioRaw := buildNewcCPIO(rel, mtime32)
	payloadGZ, err := gzipDeterministic(cpioRaw, time.Unix(spec.CreatedUnix, 0).UTC())
	if err != nil {
		return nil, err
	}

	mainHeader := buildRPMMainHeader(spec, rpmArch, rel, mtime32, sha256Hex(payloadGZ), sha256Hex(cpioRaw))
	sigHeader := buildRPMSigHeader(mainHeader, len(payloadGZ), len(cpioRaw))

	lead := buildRPMLead(fmt.Sprintf("microfat-%s-1.%s", spec.Version, rpmArch), archNum)
	var out bytes.Buffer
	out.Write(lead)
	out.Write(sigHeader)
	out.Write(mainHeader)
	out.Write(payloadGZ)
	return out.Bytes(), nil
}

func rpmArchFor(arch string) (string, uint16) {
	if arch == archARM64 {
		return rpmArchARM64, rpmArchNumAArch64
	}
	return rpmArchAMD64, rpmArchNumX86_64
}

func buildRPMLead(nevra string, archNum uint16) []byte {
	lead := make([]byte, rpmLeadSize)
	copy(lead[0:4], rpmLeadMagic)
	lead[4] = rpmLeadMajor
	lead[5] = rpmLeadMinor
	binary.BigEndian.PutUint16(lead[6:8], 0)
	binary.BigEndian.PutUint16(lead[8:10], archNum)
	nameBytes := []byte(nevra)
	if len(nameBytes) > rpmLeadNameBytes-1 {
		nameBytes = nameBytes[:rpmLeadNameBytes-1]
	}
	copy(lead[10:10+rpmLeadNameBytes], nameBytes)
	binary.BigEndian.PutUint16(lead[76:78], rpmLeadOSLinux)
	binary.BigEndian.PutUint16(lead[78:80], rpmLeadSigHeader)
	return lead
}

type rpmTagEntry struct {
	tag     uint32
	typ     uint32
	count   uint32
	payload []byte
	align   int
}

func buildRPMHeader(entries []rpmTagEntry, regionTag uint32, padTo8 bool) []byte {
	totalEntries := len(entries)
	if regionTag != 0 {
		totalEntries++
	}
	trailer := make([]byte, rpmIndexEntryBytes)
	if regionTag != 0 {
		negOffset := int32(-totalEntries * rpmIndexEntryBytes) // #nosec G115 -- small fixed tag table
		binary.BigEndian.PutUint32(trailer[0:4], regionTag)
		binary.BigEndian.PutUint32(trailer[4:8], rpmTypeBin)
		binary.BigEndian.PutUint32(trailer[8:12], uint32(negOffset)) // #nosec G115 -- RPM v4 immutable region negative offset
		binary.BigEndian.PutUint32(trailer[12:16], rpmIndexEntryBytes)
	}

	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b rpmTagEntry) int {
		if a.tag < b.tag {
			return -1
		}
		if a.tag > b.tag {
			return 1
		}
		return 0
	})

	var store bytes.Buffer
	idx := make([]byte, 0, totalEntries*rpmIndexEntryBytes)
	var regionEntryOff int
	if regionTag != 0 {
		// Placeholder for immutable region tag entry; populated once store size is known.
		var placeholder [rpmIndexEntryBytes]byte
		idx = append(idx, placeholder[:]...)
		regionEntryOff = 0
	}
	for _, e := range sorted {
		if e.align > 1 {
			for store.Len()%e.align != 0 {
				store.WriteByte(0)
			}
		}
		off := uint32(store.Len()) // #nosec G115 -- bounded package metadata store
		store.Write(e.payload)
		var ent [rpmIndexEntryBytes]byte
		binary.BigEndian.PutUint32(ent[0:4], e.tag)
		binary.BigEndian.PutUint32(ent[4:8], e.typ)
		binary.BigEndian.PutUint32(ent[8:12], off)
		binary.BigEndian.PutUint32(ent[12:16], e.count)
		idx = append(idx, ent[:]...)
	}
	if regionTag != 0 {
		trailerOff := uint32(store.Len()) // #nosec G115 -- bounded package metadata store
		store.Write(trailer)
		binary.BigEndian.PutUint32(idx[regionEntryOff:regionEntryOff+4], regionTag)
		binary.BigEndian.PutUint32(idx[regionEntryOff+4:regionEntryOff+8], rpmTypeBin)
		binary.BigEndian.PutUint32(idx[regionEntryOff+8:regionEntryOff+12], trailerOff)
		binary.BigEndian.PutUint32(idx[regionEntryOff+12:regionEntryOff+16], rpmIndexEntryBytes)
	}

	var out bytes.Buffer
	out.Write(rpmHeaderMagic)
	_ = binary.Write(&out, binary.BigEndian, uint32(totalEntries)) // #nosec G115 -- small fixed tag table
	_ = binary.Write(&out, binary.BigEndian, uint32(store.Len()))  // #nosec G115 -- bounded package metadata store
	out.Write(idx)
	out.Write(store.Bytes())
	if padTo8 {
		for out.Len()%rpmHeaderAlign != 0 {
			out.WriteByte(0)
		}
	}
	return out.Bytes()
}

func uint32Tag(tag uint32, vals ...uint32) rpmTagEntry {
	buf := make([]byte, len(vals)*rpmInt32Align)
	for i, v := range vals {
		binary.BigEndian.PutUint32(buf[i*rpmInt32Align:], v)
	}
	return rpmTagEntry{tag: tag, typ: rpmTypeInt32, count: uint32(len(vals)), payload: buf, align: rpmInt32Align} // #nosec G115
}

func uint16Tag(tag uint32, vals ...uint16) rpmTagEntry {
	buf := make([]byte, len(vals)*rpmInt16Align)
	for i, v := range vals {
		binary.BigEndian.PutUint16(buf[i*rpmInt16Align:], v)
	}
	return rpmTagEntry{tag: tag, typ: rpmTypeInt16, count: uint32(len(vals)), payload: buf, align: rpmInt16Align} // #nosec G115
}

func stringTag(tag, typ uint32, vals ...string) rpmTagEntry {
	var buf bytes.Buffer
	for _, s := range vals {
		buf.WriteString(s)
		buf.WriteByte(0)
	}
	return rpmTagEntry{tag: tag, typ: typ, count: uint32(len(vals)), payload: buf.Bytes(), align: 1} // #nosec G115
}

func buildRPMSigHeader(mainHeader []byte, payloadGZLen, cpioRawLen int) []byte {
	hdrAndPayload := uint32(len(mainHeader) + payloadGZLen) // #nosec G115 -- bounded by maxArchiveFileBytes
	rawLen := uint32(cpioRawLen)                            // #nosec G115 -- bounded by maxArchiveFileBytes
	return buildRPMHeader([]rpmTagEntry{
		stringTag(rpmSigTagSHA256, rpmTypeString, sha256Hex(mainHeader)),
		uint32Tag(rpmSigTagSize, hdrAndPayload),
		uint32Tag(rpmSigTagPayloadLen, rawLen),
	}, rpmTagHeaderSignatures, true)
}

func buildRPMMainHeader(
	spec ReleaseSpec,
	rpmArch string,
	rel *ExtractedRelease,
	mtime32 uint32,
	payloadSHA256, payloadAltSHA256 string,
) []byte {
	type fileMeta struct {
		name     string
		data     []byte
		sha256   string
		dirIndex uint32
		mode     uint16
		flags    uint32
	}
	items := make([]fileMeta, 0, len(rel.Binaries)+rpmInodeLicFileOff)
	for _, f := range rel.Binaries {
		items = append(items, fileMeta{
			name:     f.Name,
			data:     f.Data,
			sha256:   f.SHA256,
			dirIndex: rpmDirIdxBin,
			mode:     cpioModeRegExec,
			flags:    0,
		})
	}
	items = append(items,
		fileMeta{
			name:     rpmLicenseDirName,
			dirIndex: rpmDirIdxLicParent,
			mode:     cpioModeDir,
			flags:    0,
		},
		fileMeta{
			name:     rel.License.Name,
			data:     rel.License.Data,
			sha256:   rel.License.SHA256,
			dirIndex: rpmDirIdxLicDir,
			mode:     cpioModeRegFile,
			flags:    rpmFileFlagLicense,
		},
	)

	count := len(items)
	var totalSize uint32
	fileSizes := make([]uint32, count)
	fileModes := make([]uint16, count)
	fileRdevs := make([]uint16, count)
	fileMtimes := make([]uint32, count)
	fileDigests := make([]string, count)
	fileLinktos := make([]string, count)
	fileFlags := make([]uint32, count)
	fileUsers := make([]string, count)
	fileGroups := make([]string, count)
	fileVerify := make([]uint32, count)
	fileDevices := make([]uint32, count)
	fileInodes := make([]uint32, count)
	fileLangs := make([]string, count)
	dirIndexes := make([]uint32, count)
	baseNames := make([]string, count)

	for i, it := range items {
		sz := uint32(len(it.data)) // #nosec G115 -- bounded by maxArchiveFileBytes
		totalSize += sz
		fileSizes[i] = sz
		fileModes[i] = it.mode
		fileRdevs[i] = 0
		fileMtimes[i] = mtime32
		fileDigests[i] = it.sha256
		fileLinktos[i] = ""
		fileFlags[i] = it.flags
		fileUsers[i] = packageOwnerRoot
		fileGroups[i] = packageOwnerRoot
		fileVerify[i] = rpmVerifyAllFlags
		fileDevices[i] = 1
		fileInodes[i] = uint32(i + 1) // #nosec G115 -- fixed 5 entries
		fileLangs[i] = ""
		dirIndexes[i] = it.dirIndex
		baseNames[i] = it.name
	}

	return buildRPMHeader([]rpmTagEntry{
		stringTag(rpmTagHeaderI18NTable, rpmTypeStringArray, "C"),
		stringTag(rpmTagName, rpmTypeString, "microfat"),
		stringTag(rpmTagVersion, rpmTypeString, spec.Version),
		stringTag(rpmTagRelease, rpmTypeString, "1"),
		stringTag(rpmTagSummary, rpmTypeI18NString, spec.Description),
		stringTag(rpmTagDescription, rpmTypeI18NString, spec.Description),
		uint32Tag(rpmTagBuildTime, mtime32),
		uint32Tag(rpmTagSize, totalSize),
		stringTag(rpmTagLicense, rpmTypeString, spec.License),
		stringTag(rpmTagURL, rpmTypeString, spec.Homepage),
		stringTag(rpmTagOS, rpmTypeString, "linux"),
		stringTag(rpmTagArch, rpmTypeString, rpmArch),
		uint32Tag(rpmTagFileSizes, fileSizes...),
		uint16Tag(rpmTagFileModes, fileModes...),
		uint16Tag(rpmTagFileRdevs, fileRdevs...),
		uint32Tag(rpmTagFileMtimes, fileMtimes...),
		stringTag(rpmTagFileDigests, rpmTypeStringArray, fileDigests...),
		stringTag(rpmTagFileLinktos, rpmTypeStringArray, fileLinktos...),
		uint32Tag(rpmTagFileFlags, fileFlags...),
		stringTag(rpmTagFileUserName, rpmTypeStringArray, fileUsers...),
		stringTag(rpmTagFileGroupName, rpmTypeStringArray, fileGroups...),
		stringTag(rpmTagSourceRPM, rpmTypeString, fmt.Sprintf("microfat-%s-1.src.rpm", spec.Version)),
		uint32Tag(rpmTagFileVerifyFlags, fileVerify...),
		stringTag(rpmTagProvideName, rpmTypeStringArray, "microfat"),
		uint32Tag(rpmTagRequireFlags, rpmSenseRPMLibLE, rpmSenseRPMLibLE, rpmSenseRPMLibLE),
		stringTag(rpmTagRequireName, rpmTypeStringArray,
			"rpmlib(CompressedFileNames)", "rpmlib(FileDigests)", "rpmlib(PayloadFilesHavePrefix)"),
		stringTag(rpmTagRequireVersion, rpmTypeStringArray, "3.0.4-1", "4.6.0-1", "4.0-1"),
		uint32Tag(rpmTagFileDevices, fileDevices...),
		uint32Tag(rpmTagFileInodes, fileInodes...),
		stringTag(rpmTagFileLangs, rpmTypeStringArray, fileLangs...),
		uint32Tag(rpmTagProvideFlags, rpmSenseEqual),
		stringTag(rpmTagProvideVersion, rpmTypeStringArray, spec.Version+"-1"),
		uint32Tag(rpmTagDirIndexes, dirIndexes...),
		stringTag(rpmTagBaseNames, rpmTypeStringArray, baseNames...),
		stringTag(rpmTagDirNames, rpmTypeStringArray, rpmBinDir, rpmLicenseParentDir, rpmLicenseDir),
		stringTag(rpmTagPayloadFormat, rpmTypeString, "cpio"),
		stringTag(rpmTagPayloadComp, rpmTypeString, "gzip"),
		stringTag(rpmTagPayloadFlags, rpmTypeString, "9"),
		uint32Tag(rpmTagFileDigestAlgo, rpmDigestAlgoSHA256),
		stringTag(rpmTagPayloadSHA256, rpmTypeStringArray, payloadSHA256),
		uint32Tag(rpmTagPayloadSHA256Algo, rpmDigestAlgoSHA256),
		stringTag(rpmTagPayloadSHA256Alt, rpmTypeStringArray, payloadAltSHA256),
	}, rpmTagHeaderImmutable, false)
}

func buildNewcCPIO(rel *ExtractedRelease, mtime32 uint32) []byte {
	var buf bytes.Buffer
	for i, f := range rel.Binaries {
		ino := uint32(i + 1) // #nosec G115 -- fixed 3 binary entries
		writeCPIOEntry(&buf, "."+rpmBinDir+f.Name, ino, cpioModeRegExec, 1, mtime32, f.Data)
	}
	licDirIno := uint32(len(rel.Binaries) + rpmInodeLicDirOff) // #nosec G115 -- fixed 4th directory entry
	writeCPIOEntry(&buf, "."+rpmLicenseParentDir+rpmLicenseDirName, licDirIno, cpioModeDir, cpioDirNlink, mtime32, nil)
	licIno := uint32(len(rel.Binaries) + rpmInodeLicFileOff) // #nosec G115 -- fixed 5th license entry
	writeCPIOEntry(&buf, "."+rpmLicenseDir+rel.License.Name, licIno, cpioModeRegFile, 1, mtime32, rel.License.Data)
	writeCPIOEntry(&buf, "TRAILER!!!", 0, 0, 1, 0, nil)
	return buf.Bytes()
}

func writeCPIOEntry(buf *bytes.Buffer, name string, ino, mode, nlink, mtime uint32, data []byte) {
	nameBytes := append([]byte(name), 0)
	_, _ = fmt.Fprintf(buf,
		"070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		ino, mode, 0, 0, nlink, mtime, uint32(len(data)), // #nosec G115 -- bounded by maxArchiveFileBytes
		0, 0, 0, 0, uint32(len(nameBytes)), 0, // #nosec G115 -- short fixed path
	)
	buf.Write(nameBytes)
	for buf.Len()%cpioAlign != 0 {
		buf.WriteByte(0)
	}
	if len(data) > 0 {
		buf.Write(data)
		for buf.Len()%cpioAlign != 0 {
			buf.WriteByte(0)
		}
	}
}

func gzipDeterministic(data []byte, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	if err := gzipDeterministicTo(&buf, data, modTime); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipDeterministicTo(dst io.Writer, data []byte, modTime time.Time) error {
	gz, err := gzip.NewWriterLevel(dst, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = modTime
	gz.OS = 3
	if _, err := gz.Write(data); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}
