package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"time"

	"github.com/pkg/sftp"
)

// Pruning is an explicit local operation. Never remove legacy plaintext
// snapshots or the most recent N encrypted snapshots of any file. Freeze the
// exact candidates, times and sizes into the single-use confirmation stamp.
func prune(ctx context.Context, c *sftp.Client, q Request, home, dir string, registered []string, approve func(Stamp) bool, key BackupKey, desktop bool) Result {
	result := versions(ctx, c, dir, registered, desktop)
	if result.Outcome != "ok" || result.Limited {
		return Result{Outcome: "blocked"}
	}
	keep := make(map[string]int)
	var candidates []Version
	cut := time.Now().AddDate(0, 0, -q.Days).Unix()
	for _, v := range result.Versions {
		if v.Source == "" {
			continue
		}
		keep[v.Name]++
		if keep[v.Name] > q.Keep && v.Time > 0 && v.Time < cut {
			candidates = append(candidates, v)
			if len(candidates) >= 16 {
				break
			}
		}
	}
	if len(candidates) == 0 && q.Confirm == "" {
		return Result{Outcome: "ok"}
	}
	data, err := json.Marshal([]any{q.Days, q.Keep, candidates})
	if err != nil {
		return Result{Outcome: "failed"}
	}
	stamp := Stamp{Home: home, Action: q.Action, Dir: q.Dir, Digest: sha256.Sum256(data)}
	if ctx.Err() != nil || !approve(stamp) {
		return Result{Outcome: "changed"}
	}
	if q.Confirm == "" {
		return Result{Outcome: "preview", Versions: candidates}
	}
	for i, v := range candidates {
		// Authentication also binds a remote backup to its original path.
		if desktop && !canonicalFile(c, path.Join(dir, sealedPrefix+v.ID+"-"+v.Name), false) {
			if i > 0 {
				return Result{Outcome: "unknown"}
			}
			return Result{Outcome: "blocked"}
		}
		if _, code := readBackup(c, key, dir, v.Name, v.ID); code != "ok" || ctx.Err() != nil || !approve(stamp) {
			if i > 0 {
				return Result{Outcome: "unknown"}
			}
			return Result{Outcome: "changed"}
		}
		p := path.Join(dir, sealedPrefix+v.ID+"-"+v.Name)
		if c.Remove(p) != nil {
			return Result{Outcome: "unknown"}
		}
		if _, e := c.Lstat(p); !errors.Is(e, fs.ErrNotExist) {
			return Result{Outcome: "unknown"}
		}
	}
	return Result{Outcome: "ok"}
}
