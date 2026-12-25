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
	cpioAlign           = 4
	cpioHeaderBytes     = 110
	cpioModeRegExec     = 0o100755
	rpmTypeInt16        = uint32(3)
	rpmTypeInt32        = uint32(4)
	rpmTypeString       = uint32(6)
	rpmTypeStringArray  = uint32(8)
	rpmTypeI18NString   = uint32(9)
	rpmSigTagSHA256     = uint32(273)
	rpmSigTagSize       = uint32(1000)
	rpmSigTagPayloadLen = uint32(1007)
	rpmDigestAlgoSHA256 = uint32(8)

	rpmTagName          = uint32(1000)
	rpmTagVersion       = uint32(1001)
	rpmTagRelease       = uint32(1002)
	rpmTagSummary       = uint32(1004)
	rpmTagDescription   = uint32(1005)
	rpmTagBuildTime     = uint32(1006)
	rpmTagSize          = uint32(1009)
	rpmTagLicense       = uint32(1014)
	rpmTagURL           = uint32(1020)
	rpmTagOS            = uint32(1021)
	rpmTagArch          = uint32(1022)
	rpmTagFileSizes     = uint32(1028)
	rpmTagFileModes     = uint32(1030)
	rpmTagFileMtimes    = uint32(1034)
	rpmTagFileDigests   = uint32(1035)
	rpmTagFileUserName  = uint32(1039)
	rpmTagFileGroupName = uint32(1040)
	rpmTagDigestAlgo    = uint32(1095)
	rpmTagDirIndexes    = uint32(1116)
	rpmTagBaseNames     = uint32(1117)
	rpmTagDirNames      = uint32(1118)
	rpmTagPayloadFormat = uint32(1124)
	rpmTagPayloadComp   = uint32(1125)
	rpmTagPayloadFlags  = uint32(1126)
)

var (
	rpmLeadMagic   = []byte{0xed, 0xab, 0xee, 0xdb}
	rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00}
)

// RenderRPMSpec emits a deterministic RPM .spec file with binary stripping disabled.
func RenderRPMSpec(spec ReleaseSpec) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return renderRPMSpecValidated(spec), nil
}

func renderRPMSpecValidated(spec ReleaseSpec) []byte {
	content := fmt.Sprintf(`%%global __strip /bin/true
%%define debug_package %%{nil}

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

// BuildRPM builds a deterministic binary RPM package containing exact unmodified executables
// wrapped in a gzipped SVR4 newc CPIO payload with a SHA-256 header digest.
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
	files, err := ExtractVerifiedBinaries(archiveTarGz, expectedSum)
	if err != nil {
		return nil, err
	}
	if spec.CreatedUnix > math.MaxUint32 {
		return nil, fmt.Errorf("RPM BUILDTIME %d exceeds uint32 range", spec.CreatedUnix)
	}
	mtime32 := uint32(spec.CreatedUnix) // #nosec G115 -- checked 0 <= CreatedUnix <= math.MaxUint32

	cpioRaw := buildNewcCPIO(files, mtime32)
	payloadGZ, err := gzipDeterministic(cpioRaw, time.Unix(spec.CreatedUnix, 0).UTC())
	if err != nil {
		return nil, err
	}

	mainHeader := buildRPMMainHeader(spec, rpmArch, files, mtime32)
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

func buildRPMHeader(entries []rpmTagEntry, padTo8 bool) []byte {
	slices.SortFunc(entries, func(a, b rpmTagEntry) int {
		if a.tag < b.tag {
			return -1
		}
		if a.tag > b.tag {
			return 1
		}
		return 0
	})
	var store bytes.Buffer
	idx := make([]byte, 0, len(entries)*16)
	for _, e := range entries {
		if e.align > 1 {
			for store.Len()%e.align != 0 {
				store.WriteByte(0)
			}
		}
		off := uint32(store.Len()) // #nosec G115 -- bounded package metadata store
		store.Write(e.payload)
		var ent [16]byte
		binary.BigEndian.PutUint32(ent[0:4], e.tag)
		binary.BigEndian.PutUint32(ent[4:8], e.typ)
		binary.BigEndian.PutUint32(ent[8:12], off)
		binary.BigEndian.PutUint32(ent[12:16], e.count)
		idx = append(idx, ent[:]...)
	}

	var out bytes.Buffer
	out.Write(rpmHeaderMagic)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(entries))) // #nosec G115 -- small fixed tag table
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
	}, true)
}

func buildRPMMainHeader(spec ReleaseSpec, rpmArch string, files []PackagedFile, mtime32 uint32) []byte {
	var totalSize uint32
	fileSizes := make([]uint32, len(files))
	fileModes := make([]uint16, len(files))
	fileMtimes := make([]uint32, len(files))
	fileDigests := make([]string, len(files))
	fileUsers := make([]string, len(files))
	fileGroups := make([]string, len(files))
	dirIndexes := make([]uint32, len(files))
	baseNames := make([]string, len(files))

	for i, f := range files {
		sz := uint32(len(f.Data)) // #nosec G115 -- bounded by maxArchiveFileBytes
		totalSize += sz
		fileSizes[i] = sz
		fileModes[i] = cpioModeRegExec
		fileMtimes[i] = mtime32
		fileDigests[i] = f.SHA256
		fileUsers[i] = packageOwnerRoot
		fileGroups[i] = packageOwnerRoot
		dirIndexes[i] = 0
		baseNames[i] = f.Name
	}

	return buildRPMHeader([]rpmTagEntry{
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
		uint32Tag(rpmTagFileMtimes, fileMtimes...),
		stringTag(rpmTagFileDigests, rpmTypeStringArray, fileDigests...),
		stringTag(rpmTagFileUserName, rpmTypeStringArray, fileUsers...),
		stringTag(rpmTagFileGroupName, rpmTypeStringArray, fileGroups...),
		uint32Tag(rpmTagDigestAlgo, rpmDigestAlgoSHA256),
		uint32Tag(rpmTagDirIndexes, dirIndexes...),
		stringTag(rpmTagBaseNames, rpmTypeStringArray, baseNames...),
		stringTag(rpmTagDirNames, rpmTypeStringArray, "/usr/bin/"),
		stringTag(rpmTagPayloadFormat, rpmTypeString, "cpio"),
		stringTag(rpmTagPayloadComp, rpmTypeString, "gzip"),
		stringTag(rpmTagPayloadFlags, rpmTypeString, "9"),
	}, false)
}

func buildNewcCPIO(files []PackagedFile, mtime32 uint32) []byte {
	var buf bytes.Buffer
	for i, f := range files {
		ino := uint32(i + 1) // #nosec G115 -- fixed 3 entries
		writeCPIOEntry(&buf, "./usr/bin/"+f.Name, ino, cpioModeRegExec, 1, mtime32, f.Data)
	}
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
