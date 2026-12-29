#!/usr/bin/env bash
# Use synthetic data only. Both readers must agree on the complete grant set.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/old" "$tmp/current" "$tmp/data"
git archive v0.2.0 | tar -xf - -C "$tmp/old"
# Include only the current Go source needed for the backup tool and data reader.
cp -R go.mod go.sum internal cmd "$tmp/current/"
sed 's/store.SchemaVersion != 7/store.SchemaVersion != 15/' tests/fixtures/v012-seed.go.txt > "$tmp/old/seed.go"
cat > "$tmp/old/read.go" <<'GO'
package main

import (
 "encoding/json"
 "os"

 "github.com/lba0zi/hometower/internal/store"
)

func main() {
 s, err := store.OpenInDir(os.Args[1])
 if err != nil {panic(err)}
 defer s.Close()
 emit := func(v any, err error){
  if err != nil {panic(err)}
  if err = json.NewEncoder(os.Stdout).Encode(v); err!=nil {panic(err)}
 }
 emit(s.Devices())
 emit(s.Clients())
 emit(s.Grants())
}
GO
cp "$tmp/old/read.go" "$tmp/current/"
(cd "$tmp/old" && go run seed.go "$tmp/data" && go run read.go "$tmp/data" > "$tmp/before")
(cd "$tmp/current" && go build -o "$tmp/controller" ./cmd/hometowerd)
head -c 32 /dev/urandom | base64 > "$tmp/pass"
"$tmp/controller" backup create --file "$tmp/archive" --data-dir "$tmp/data" < "$tmp/pass"
"$tmp/controller" backup verify --file "$tmp/archive" < "$tmp/pass"
(cd "$tmp/current" && go run read.go "$tmp/data" > "$tmp/after")
cmp "$tmp/before" "$tmp/after"
"$tmp/controller" backup restore --file "$tmp/archive" --data-dir "$tmp/recovered" < "$tmp/pass"
(cd "$tmp/old" && go run read.go "$tmp/recovered" > "$tmp/rollback")
cmp "$tmp/before" "$tmp/rollback"
echo 'v0.2.0 → development → restored v0.2.0: devices, clients and grants matched'
