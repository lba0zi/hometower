package ownercheck

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSingleUse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "codes")
	codes, e := Generate(dir)
	if e != nil || len(codes) != 24 {
		t.Fatal(e)
	}
	if _, e = Generate(dir); e == nil {
		t.Fatal("existing directory reused")
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if Consume(dir, codes[0]) {
				count.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := count.Load(); got != 1 {
		t.Fatalf("admitted %d simultaneous requests, want exactly one", got)
	}
	if Consume(dir, codes[0]) {
		t.Fatal("accepted replay after concurrent use")
	}
	if !Consume(dir, codes[1]) {
		t.Fatal("refused a different unused code")
	}
	if e = os.Rename(dir, dir+"-moved"); e != nil {
		t.Fatal(e)
	}
	if Consume(dir, codes[2]) {
		t.Fatal("missing directory allowed")
	}
}

func TestClaimSurvivesInterruptedRemoval(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "codes")
	codes, err := Generate(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name(codes[0]))
	if !Consume(dir, codes[0]) {
		t.Fatal("first request denied")
	}
	// Simulate a verifier still visible after the exclusive claim.
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if Consume(dir, codes[0]) {
		t.Fatal("stale verifier admitted after claim")
	}
	if !Consume(dir, codes[1]) {
		t.Fatal("unrelated code denied")
	}
}
