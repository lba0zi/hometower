package discovery

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf8"
)

func buildNetBIOSResponse(entries []struct {
	name   string
	suffix byte
}) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x4E42)
	binary.BigEndian.PutUint16(msg[2:4], 0x8400)
	binary.BigEndian.PutUint16(msg[6:8], 1) // one answer

	// Answer name: the encoded 32 character wildcard name.
	msg = append(msg, 32)
	msg = append(msg, []byte("CK"+strings.Repeat("A", 30))...)
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, nbstatType)
	msg = binary.BigEndian.AppendUint16(msg, nbstatClass)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0) // placeholder rdlength

	rdata := make([]byte, 0, 1+len(entries)*18)
	rdata = append(rdata, byte(len(entries)))
	for _, entry := range entries {
		name := make([]byte, 15)
		copy(name, entry.name)
		for i := len(entry.name); i < 15; i++ {
			name[i] = ' '
		}
		rdata = append(rdata, name...)
		rdata = append(rdata, entry.suffix, 0, 0)
	}
	binary.BigEndian.PutUint16(msg[len(msg)-2:], uint16(len(rdata)))
	msg = append(msg, rdata...)
	return msg
}

func TestParseNetBIOSResponsePicksWorkstationName(t *testing.T) {
	msg := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{
		{name: "WORKGROUP", suffix: 0x1E},
		{name: "DESKTOP-928NHMA", suffix: 0x00},
		{name: "DESKTOP-928NHMA", suffix: 0x20},
	})
	name, err := parseNetBIOSResponse(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if name != "DESKTOP-928NHMA" {
		t.Fatalf("unexpected name %q", name)
	}
}

func TestParseNetBIOSResponsePrefersWorkstationSuffixOverFileServer(t *testing.T) {
	msg := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{
		{name: "NAS-HOME", suffix: 0x20},
		{name: "NAS-HOME", suffix: 0x00},
	})
	name, err := parseNetBIOSResponse(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if name != "NAS-HOME" {
		t.Fatalf("unexpected name %q", name)
	}
}

func TestParseNetBIOSResponseRejectsTruncatedData(t *testing.T) {
	msg := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{{name: "NAS-HOME", suffix: 0x00}})
	if _, err := parseNetBIOSResponse(msg[:len(msg)-3]); err == nil {
		t.Fatal("a truncated response must be rejected")
	}
	if _, err := parseNetBIOSResponse([]byte{1, 2, 3}); err == nil {
		t.Fatal("garbage must be rejected")
	}
}

func TestParseNetBIOSResponseRejectsGBKName(t *testing.T) {
	gbk := string([]byte{0xcd, 0xb6, 0xd3, 0xb0})
	msg := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{{name: gbk, suffix: 0x00}})
	name, err := parseNetBIOSResponse(msg)
	if name != "" {
		t.Fatalf("a GBK NetBIOS name must be discarded, got %q (err=%v)", name, err)
	}
	if strings.ContainsRune(name, utf8.RuneError) {
		t.Fatalf("a discarded name must never contain replacement runes: %q", name)
	}

	mixed := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{
		{name: gbk, suffix: 0x00},
		{name: "DESKTOP-TEST02", suffix: 0x20},
	})
	if name, err := parseNetBIOSResponse(mixed); err != nil || name != "DESKTOP-TEST02" {
		t.Fatalf("a valid sibling entry must still parse: name=%q err=%v", name, err)
	}
}

func TestParseNetBIOSResponseAcceptsUTF8Name(t *testing.T) {
	msg := buildNetBIOSResponse([]struct {
		name   string
		suffix byte
	}{{name: "测试主机", suffix: 0x00}})
	name, err := parseNetBIOSResponse(msg)
	if err != nil || name != "测试主机" {
		t.Fatalf("a clean UTF-8 name must parse: name=%q err=%v", name, err)
	}
}

func TestEncodeNetBIOSQuery(t *testing.T) {
	query := encodeNetBIOSQuery()
	if len(query) < 12 {
		t.Fatal("a query needs a header")
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		t.Fatal("expected one question")
	}
	if query[12] != 32 {
		t.Fatalf("expected a 32 character encoded name, got length byte %d", query[12])
	}
	if string(query[13:15]) != "CK" {
		t.Fatalf("expected wildcard prefix CK, got %q", query[13:15])
	}
	if binary.BigEndian.Uint16(query[len(query)-4:len(query)-2]) != nbstatType {
		t.Fatal("expected an NBSTAT question")
	}
}
