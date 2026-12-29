package transfer

import (
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pkg/sftp"
)

type stagingSpy struct {
	sftp.FileWriter
	opened, written atomic.Int64
}

type watchedWriter struct {
	io.WriterAt
	spy *stagingSpy
}

func (w watchedWriter) WriteAt(b []byte, offset int64) (int, error) {
	w.spy.written.Add(int64(len(b)))
	return w.WriterAt.WriteAt(b, offset)
}

func (s *stagingSpy) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := s.FileWriter.Filewrite(r)
	if err != nil || !strings.HasSuffix(r.Filepath, ".part") {
		return w, err
	}
	s.opened.Add(1)
	return watchedWriter{w, s}, nil
}

func TestDesktopRejectsIgnoredChmodBeforeFirstByte(t *testing.T) {
	// The unmodified in-memory handler acknowledges chmod but reports 0644.
	handlers := sftp.InMemHandler()
	if err := handlers.FileCmd.Filecmd(sftp.NewRequest("Mkdir", "/fixture")); err != nil {
		t.Fatal(err)
	}
	spy := &stagingSpy{FileWriter: handlers.FilePut}
	handlers.FilePut = spy
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := sftp.NewRequestServer(a, handlers, sftp.WithStartDirectory("/fixture"))
	defer server.Close()
	go func() { _ = server.Serve() }()
	client, err := sftp.NewClientPipe(b, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	f, err := client.OpenFile("/fixture/existing.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte("original")); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	allow := func(Stamp) bool { return true }
	key := func(bool) ([]byte, error) { return make([]byte, 32), nil }
	for _, q := range []Request{
		{Action: "upload", Name: "new.txt", Data: []byte("private")},
		{Action: "copy", Name: "existing.txt", Dest: "new.txt"},
		{Action: "overwrite", Name: "existing.txt", Data: []byte("private")},
		{Action: "delete", Name: "existing.txt"},
	} {
		if r := RunDesktop(t.Context(), client, q, allow, key); r.Outcome != "preview" {
			t.Fatal(q.Action, r.Outcome)
		}
		q.Confirm = "once"
		spy.opened.Store(0)
		r := RunDesktop(t.Context(), client, q, allow, key)
		if (r.Outcome != "failed" && r.Outcome != "backupFailed") || spy.opened.Load() != 1 || spy.written.Load() != 0 {
			t.Fatalf("%s: %s, opened %d, wrote %d bytes", q.Action, r.Outcome, spy.opened.Load(), spy.written.Load())
		}
		if data, status := read(client, "/fixture/existing.txt"); status != "ok" || string(data) != "original" {
			t.Fatal("original changed")
		}
		if rows, err := client.ReadDir("/fixture"); err != nil || len(rows) != 1 {
			t.Fatal("staging file was not removed", err)
		}
	}
}
