package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/lba0zi/hometower/internal/backup"
)

const backupUsage = `Usage: hometowerd backup create|verify|restore --file PATH [--data-dir DIR]
Read a passphrase (12–1024 bytes) from redirected stdin.
create requires a stopped controller and --data-dir.
restore requires a new, nonexistent --data-dir. OS keyring secrets are excluded.
verify checks the archive and ledger in a temporary private directory.`

func backupCommand(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(backupUsage)
		return nil
	}
	op := args[0]
	fs := flag.NewFlagSet("backup "+op, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { fmt.Println(backupUsage) }
	dir := fs.String("data-dir", "", "controller data directory")
	file := fs.String("file", "", "encrypted archive")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || *file == "" || (op != "verify" && op != "create" && op != "restore") || (op == "verify") != (*dir == "") {
		return errors.New(backupUsage)
	}
	pass, err := stdinPassphrase()
	if err != nil {
		return err
	}
	defer clear(pass)
	switch op {
	case "create":
		err = backup.Create(*dir, *file, pass)
	case "verify":
		err = backup.Verify(*file, pass)
	case "restore":
		err = backup.Restore(*file, *dir, pass)
	}
	if err == nil {
		fmt.Printf("backup %s OK\n", op)
	}
	return err
}

func stdinPassphrase() ([]byte, error) {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice != 0 {
		return nil, errors.New("supply a passphrase using a pipe or input redirection")
	}
	pass, err := io.ReadAll(io.LimitReader(os.Stdin, 1027))
	if err != nil {
		clear(pass)
		return nil, err
	}
	pass = bytes.TrimSuffix(pass, []byte("\n"))
	pass = bytes.TrimSuffix(pass, []byte("\r"))
	if len(pass) < 12 || len(pass) > 1024 || bytes.ContainsAny(pass, "\r\n") {
		clear(pass)
		return nil, errors.New("supply one line of 12 to 1024 bytes")
	}

	return pass, nil
}
