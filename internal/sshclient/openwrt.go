package sshclient

import (
	"bytes"
	"context"
	"errors"
	"strings"
)

// OpenWrt's Dropbear looks outside the home directory for uid 0. A name
// from discovery is never a reason to create a directory or choose a path.
// Check the existing system directory and identity on every operation.
const openWrtDir = `[ "$(id -u)" = 0 ] && [ -f /etc/openwrt_release ] && [ ! -L /etc ] || exit 1; ` +
	`d=/etc/dropbear; [ -d "$d" ] && [ ! -L "$d" ] && [ -r "$d" ] && [ -x "$d" ] || exit 1; f="$d/authorized_keys"; `

// A digest and fixed envelope allow exact read-back on BusyBox builds
// without base64. Do not infer an absent file from an empty response.
const OpenWrtReadKeysCommand = openWrtDir +
	`[ ! -L "$f" ] || exit 1; if [ ! -e "$f" ]; then printf 'HT_AK_ABSENT\n'; exit 0; fi; ` +
	`[ -f "$f" ] && [ -r "$f" ] || exit 1; sum=$(sha256sum < "$f") || exit 1; ` +
	`printf 'HT_AK_RAW\n%s\n' "${sum%% *}" && cat "$f" && printf '\nHT_AK_END\n'`

var ErrNotDropbear = errors.New("sshclient: the confirmed server does not identify as Dropbear")

// ServerVersion is only an additional compatibility check. The pinned
// host key and explicit local operator selection remain mandatory.
func (c *Conn) IsDropbear() bool {
	s := strings.ToLower(string(c.client.ServerVersion()))
	return s == "ssh-2.0-dropbear" || strings.HasPrefix(s, "ssh-2.0-dropbear_") || strings.HasPrefix(s, "ssh-2.0-dropbear ")
}

func parseOpenWrtKeys(out []byte) ([]byte, error) {
	if string(out) == "HT_AK_ABSENT\n" {
		return nil, ErrAuthorizedKeysNotFound
	}
	body, ok := bytes.CutPrefix(out, []byte("HT_AK_RAW\n"))
	if !ok {
		return nil, ErrAuthorizedKeysProtocol
	}
	sum, rest, ok := bytes.Cut(body, []byte("\n"))
	if !ok || !isLowerHex64(string(sum)) {
		return nil, ErrAuthorizedKeysProtocol
	}
	data, ok := bytes.CutSuffix(rest, []byte("\nHT_AK_END\n"))
	if !ok {
		return nil, ErrAuthorizedKeysProtocol
	}
	if len(data) > MaxAuthorizedKeysBytes {
		return nil, ErrOutputTooLarge
	}
	if AuthorizedKeysSHA256(data) != string(sum) {
		return nil, ErrAuthorizedKeysProtocol
	}
	return data, nil
}

func (c *Conn) ReadOpenWrtKeys(ctx context.Context) ([]byte, error) {
	if !c.IsDropbear() {
		return nil, ErrNotDropbear
	}
	out, err := c.runSession(ctx, OpenWrtReadKeysCommand, nil, MaxAuthorizedKeysBytes+128, DefaultMaxStderr, true)
	if err != nil {
		return nil, err
	}
	return parseOpenWrtKeys(out)
}

func (c *Conn) WriteOpenWrtKeysCAS(ctx context.Context, present bool, oldSHA string, content []byte) error {
	if !c.IsDropbear() {
		return ErrNotDropbear
	}
	n, digest := len(content), AuthorizedKeysSHA256(content)
	if err := validCASExpectation(present, oldSHA, content, n, digest); err != nil {
		return err
	}
	cmd := casCommand(openWrtDir+atomicReplace, present, oldSHA, n, digest)
	return c.writeAuthorizedKeysCAS(ctx, cmd, content)
}
