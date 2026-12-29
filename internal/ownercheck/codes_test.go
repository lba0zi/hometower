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
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if Consume(dir, codes[0]) {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 || Consume(dir, codes[0]) || !Consume(dir, codes[1]) {
		t.Fatal("not single use")
	}
	if e = os.Rename(dir, dir+"-moved"); e != nil {
		t.Fatal(e)
	}
	if Consume(dir, codes[2]) {
		t.Fatal("missing directory allowed")
	}
}
