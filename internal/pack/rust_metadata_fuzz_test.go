package pack

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func FuzzParseCargoAuditableDepV0(f *testing.F) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"packages":[{"name":"app","version":"1.0.0","root":true},{"name":"libc","version":"0.2.192"}]}`))
	_ = zw.Close()

	f.Add(buf.Bytes())
	f.Add([]byte("not-zlib"))
	f.Add([]byte{})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _, _ = parseCargoAuditableDepV0(data)
	})
}

func FuzzParseFDOPackageNote(f *testing.F) {
	f.Add([]byte(`{"type":"deb","name":"ripgrep","version":"14.1.0"}`))
	f.Add([]byte(`{"name":"bad\nname"}`))
	f.Add([]byte(`{`))
	f.Add([]byte{})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseFDOPackageNoteJSON(data)
	})
}
