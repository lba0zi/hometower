package sshclient

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenWrtExactRead(t *testing.T) {
	body := "line\r\n\nHT_AK_END\nlast"
	frame := "HT_AK_RAW\n" + AuthorizedKeysSHA256([]byte(body)) + "\n" + body + "\nHT_AK_END\n"
	data, err := parseOpenWrtKeys([]byte(frame))
	if err != nil || string(data) != body {
		t.Fatal("read-back changed", err)
	}
	for _, v := range []string{"", "HT_AK_ABSENT", "noise\nHT_AK_ABSENT\n", frame + "extra", strings.Replace(frame, "last", "lost", 1)} {
		if _, err := parseOpenWrtKeys([]byte(v)); !errors.Is(err, ErrAuthorizedKeysProtocol) {
			t.Fatal("ambiguous frame accepted")
		}
	}
}

func TestOpenWrtShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	dir := t.TempDir()
	// Translate only the appliance's identity and fixed system paths into
	// the fixture. No part of this test accesses a real system directory.
	run := func(command string, input []byte) ([]byte, error) {
		cmd := exec.Command("sh", "-c", strings.NewReplacer("$(id -u)", "0", "/etc", "./etc").Replace(command))
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(input)
		return cmd.Output()
	}
	write := func(present bool, old []byte, next []byte) error {
		_, err := run(casCommand(openWrtDir+atomicReplace, present, AuthorizedKeysSHA256(old), len(next), AuthorizedKeysSHA256(next)), next)
		return err
	}
	root := filepath.Join(dir, "etc")
	d := filepath.Join(root, "dropbear")
	f := filepath.Join(d, "authorized_keys")
	next := []byte("# fixture without final newline")
	if err := os.MkdirAll(d, 0700); err != nil {
		t.Fatal(err)
	}
	if err := write(false, nil, next); err == nil {
		t.Fatal("non-OpenWrt host accepted")
	}
	if err := os.WriteFile(filepath.Join(root, "openwrt_release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := write(false, nil, next); err == nil {
		t.Fatal("missing directory created")
	}
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := run(OpenWrtReadKeysCommand, nil); err != nil || string(out) != "HT_AK_ABSENT\n" {
		t.Fatal("missing status", err)
	}
	if err := write(false, nil, next); err != nil {
		t.Fatal(err)
	}
	if err := write(true, []byte("stale"), nil); err == nil {
		t.Fatal("overwrote stale state")
	}
	out, err := run(OpenWrtReadKeysCommand, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseOpenWrtKeys(out)
	if err != nil || !bytes.Equal(b, next) {
		t.Fatal("bad read", err)
	}
	if err := write(true, b, nil); err != nil {
		t.Fatal("remove last entry", err)
	}
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", f); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"file", "directory"} {
		if target == "directory" {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(d); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dir, d); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := run(OpenWrtReadKeysCommand, nil); err == nil {
			t.Fatal("followed", target)
		}
		if err := write(false, nil, next); err == nil {
			t.Fatal("wrote to linked", target)
		}
	}
}
