package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestSchemaV13PreservesReadDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, step := range migrations {
		if step.Version > 12 {
			break
		}
		for _, stmt := range step.Statements {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(`PRAGMA user_version=12;
 INSERT INTO grants (client_id,device_id,actions,revoked,policy_version,updated_at)
 VALUES('a','d','["service_health","device_profile","file_read"]',0,'v1','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	g, err := s.Grant("a", "d")
	now := time.Now()
	if err != nil || len(g.AccessRules) != 0 || g.ReadMode(domain.ActionServiceHealth, "demo", now) != domain.AccessAsk || g.ReadMode(domain.ActionDeviceProfile, "", now) != domain.AccessPermanent || g.ReadMode(domain.ActionFileRead, "", now) != domain.AccessPermanent || g.ReadMode(domain.ActionDiskUsage, "", now) != domain.AccessDeny {
		t.Fatal("v12 authorization changed", err)
	}
}
