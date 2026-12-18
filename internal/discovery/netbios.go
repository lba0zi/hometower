package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// NetBIOS node status (NBSTAT) record type and class.
const (
	nbstatType  uint16 = 0x0021
	nbstatClass uint16 = 0x0001
)

var errBadNetBIOS = errors.New("discovery: malformed NetBIOS NBSTAT response")

// NetBIOSResolver resolves the machine name of an IPv4 host with a single
// NetBIOS node status query.
type NetBIOSResolver interface {
	LookupName(ctx context.Context, ip string) (string, error)
}

// NetBIOSFunc adapts a function to a NetBIOSResolver.
type NetBIOSFunc func(ctx context.Context, ip string) (string, error)

// LookupName implements NetBIOSResolver.
func (f NetBIOSFunc) LookupName(ctx context.Context, ip string) (string, error) {
	return f(ctx, ip)
}

// encodeNetBIOSQuery builds an NBSTAT query for the wildcard name "*".
func encodeNetBIOSQuery() []byte {
	msg := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(msg[0:2], 0x4E42) // transaction id
	binary.BigEndian.PutUint16(msg[4:6], 1)      // one question

	msg = append(msg, 32) // length of the encoded 16 byte NetBIOS name
	msg = append(msg, 'C', 'K')
	for i := 0; i < 15; i++ {
		msg = append(msg, 'A', 'A')
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, nbstatType)
	msg = binary.BigEndian.AppendUint16(msg, nbstatClass)
	return msg
}

// parseNetBIOSResponse extracts the best machine name from an NBSTAT answer.
// It prefers the workstation service name (suffix 0x00) and then the file
// server service name (suffix 0x20).
func parseNetBIOSResponse(msg []byte) (string, error) {
	if len(msg) < 12 {
		return "", errBadNetBIOS
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	authority := int(binary.BigEndian.Uint16(msg[8:10]))
	additional := int(binary.BigEndian.Uint16(msg[10:12]))

	offset := 12
	for i := 0; i < questions; i++ {
		_, next, err := readName(msg, offset)
		if err != nil {
			return "", errBadNetBIOS
		}
		offset = next + 4
		if offset > len(msg) {
			return "", errBadNetBIOS
		}
	}

	bestName := ""
	bestRank := 0
	total := answers + authority + additional
	for i := 0; i < total; i++ {
		_, next, err := readName(msg, offset)
		if err != nil {
			return "", errBadNetBIOS
		}
		offset = next
		if offset+10 > len(msg) {
			return "", errBadNetBIOS
		}
		typ := binary.BigEndian.Uint16(msg[offset : offset+2])
		class := binary.BigEndian.Uint16(msg[offset+2 : offset+4])
		rdLength := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdLength > len(msg) {
			return "", errBadNetBIOS
		}
		rdata := msg[offset : offset+rdLength]
		offset += rdLength
		if typ != nbstatType || class != nbstatClass {
			continue
		}
		name, rank, err := parseNBSTATData(rdata)
		if err != nil {
			return "", err
		}
		if rank > bestRank {
			bestName = name
			bestRank = rank
		}
	}
	if bestName == "" {
		return "", errBadNetBIOS
	}
	return bestName, nil
}

// isValidNetBIOSName reports whether the raw NetBIOS machine name bytes are
// clean UTF-8 text. Legacy OEM codepages such as GBK/CP936 are not valid
// UTF-8, and control bytes or replacement runes are never real hostnames.
func isValidNetBIOSName(raw []byte) bool {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	for _, r := range string(raw) {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
		// Legacy OEM codepages such as GBK/CP936 can accidentally form valid
		// two-byte UTF-8 sequences that decode to unrelated Greek, Cyrillic or
		// other non-Latin scripts. Real UTF-8 hostnames in that byte range are
		// Latin letters such as accented European names.
		if r >= 0x80 && r <= 0x7ff && !unicode.Is(unicode.Latin, r) {
			return false
		}
	}
	return true
}

func parseNBSTATData(rdata []byte) (string, int, error) {
	if len(rdata) < 1 {
		return "", 0, errBadNetBIOS
	}
	count := int(rdata[0])
	if count == 0 {
		return "", 0, errBadNetBIOS
	}
	if len(rdata) < 1+count*18 {
		return "", 0, errBadNetBIOS
	}
	bestName := ""
	bestRank := 0
	for i := 0; i < count; i++ {
		entry := rdata[1+i*18 : 1+(i+1)*18]
		rawName := bytes.Trim(entry[0:15], "\x00 ")
		suffix := entry[15]
		flags := binary.BigEndian.Uint16(entry[16:18])
		if len(rawName) == 0 {
			continue
		}
		if !isValidNetBIOSName(rawName) {
			continue
		}
		name := string(rawName)
		// Bit 15 marks a group name such as WORKGROUP, not a machine name.
		if flags&0x8000 != 0 {
			continue
		}
		rank := 1
		switch suffix {
		case 0x00:
			rank = 3
		case 0x20:
			rank = 2
		}
		if rank > bestRank {
			bestName = name
			bestRank = rank
		}
	}
	if bestName == "" {
		return "", 0, errBadNetBIOS
	}
	return bestName, bestRank, nil
}

// NetBIOS is the real UDP 137 resolver. It sends one NBSTAT query with a
// short timeout and never authenticates or sends any other traffic.
type NetBIOS struct {
	Timeout time.Duration
}

// LookupName sends one NBSTAT query and returns the machine name.
func (n NetBIOS) LookupName(ctx context.Context, ip string) (string, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.To4() == nil {
		return "", errors.New("discovery: NetBIOS lookup needs an IPv4 address")
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(queryCtx, "udp4", net.JoinHostPort(parsed.String(), "137"))
	if err != nil {
		return "", fmt.Errorf("discovery: open the NetBIOS socket: %w", err)
	}
	defer conn.Close()
	deadline, ok := queryCtx.Deadline()
	if ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(encodeNetBIOSQuery()); err != nil {
		return "", fmt.Errorf("discovery: send the NetBIOS query: %w", err)
	}
	buf := make([]byte, 1024)
	nRead, err := conn.Read(buf)
	if err != nil {
		return "", fmt.Errorf("discovery: read the NetBIOS answer: %w", err)
	}
	return parseNetBIOSResponse(buf[:nRead])
}
