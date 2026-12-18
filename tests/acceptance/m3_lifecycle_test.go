// M3 acceptance: the lifecycle of an installation, and the independent
// reproduction of a release archive.
//
// Nothing here touches a real device, a real network or a personal key. The
// takeover runs against the isolated loopback SSH instance of
// internal/testssh and the in-process keyring, and the release test runs the
// shipped binaries from a temporary directory with a temporary HOME.
package acceptance

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
	"github.com/lba0zi/hometower/internal/store"

	_ "modernc.org/sqlite" // the same pure Go driver the ledger uses
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func splitStatements(text string) []string {
	out := []string{}
	for _, raw := range strings.Split(text, ";\n") {
		statement := strings.TrimSpace(raw)
		if statement == "" {
			continue
		}
		out = append(out, statement)
	}
	return out
}

// writeLegacyLedger creates a ledger of schema version 1, the way an older
// build would have left it on disk.
func writeLegacyLedger(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ledger-v1.sql"))
	if err != nil {
		t.Fatalf("read the version 1 fixture: %v", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open the legacy ledger: %v", err)
	}
	defer db.Close()
	for _, statement := range splitStatements(string(data)) {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("apply the version 1 fixture: %v", err)
		}
	}
}

// setLedgerVersion writes a schema version the way a newer build would.
func setLedgerVersion(t *testing.T, path string, version int) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open the ledger: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
		t.Fatalf("set the schema version: %v", err)
	}
}

func deviceIDs(t *testing.T, ledger *store.Store) []string {
	t.Helper()
	devices, err := ledger.Devices()
	if err != nil {
		t.Fatalf("list the devices: %v", err)
	}
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.ID)
	}
	sort.Strings(ids)
	return ids
}

func auditIDs(t *testing.T, ledger *store.Store) []string {
	t.Helper()
	events, err := ledger.AuditEvents(1000)
	if err != nil {
		t.Fatalf("read the audit trail: %v", err)
	}
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.ID)
	}
	sort.Strings(ids)
	return ids
}

// ---------------------------------------------------------------------------
// 1: a fresh install, an upgrade, a restore and a refusal to downgrade
// ---------------------------------------------------------------------------

func TestUpgradeRestoreAndDowngradeRefusal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, store.FileName)
	writeLegacyLedger(t, path)

	// The upgrade migrates the version 1 ledger to the current schema and
	// leaves a restorable copy behind.
	ledger, err := store.Open(path)
	if err != nil {
		t.Fatalf("upgrade the legacy ledger: %v", err)
	}
	defer func() {
		if ledger != nil {
			_ = ledger.Close()
		}
	}()

	version, err := ledger.SchemaVersion()
	if err != nil {
		t.Fatalf("read the schema version: %v", err)
	}
	if version != store.SchemaVersion {
		t.Fatalf("expected schema version %d after the upgrade, got %d", store.SchemaVersion, version)
	}
	backups, err := ledger.Backups()
	if err != nil {
		t.Fatalf("list the backups: %v", err)
	}
	if len(backups) != 1 {
		t.Fatalf("the upgrade must leave exactly one backup, got %v", backups)
	}
	info, err := os.Stat(backups[0])
	if err != nil {
		t.Fatalf("stat the backup: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the upgrade backup must be 0600, got %v", info.Mode().Perm())
	}
	legacy, err := ledger.Device("dev-legacy")
	if err != nil {
		t.Fatalf("the device of the old install must survive the upgrade: %v", err)
	}
	if legacy.Alias != "legacy" {
		t.Fatalf("unexpected legacy device: %+v", legacy)
	}

	// Take over one isolated device, create a client and authorize it.
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	manager, err := onboarding.New(onboarding.Config{
		Store:     ledger,
		Keyring:   credentials,
		Discovery: discovery.NewService(discovery.NewStatic()),
	})
	if err != nil {
		t.Fatalf("onboarding manager: %v", err)
	}
	ctx := context.Background()

	device, err := manager.AddDevice(onboarding.AddRequest{
		Alias: "workshop", Address: target.host, Port: target.port, Username: "hometower",
	})
	if err != nil {
		t.Fatalf("register the device: %v", err)
	}
	probe, err := manager.Probe(ctx, device.ID)
	if err != nil {
		t.Fatalf("probe the device: %v", err)
	}
	wizard, err := manager.ConfirmHostKey(ctx, device.ID, probe.Algorithm, probe.Fingerprint)
	if err != nil {
		t.Fatalf("confirm the host key: %v", err)
	}
	target.install(t, wizard.AuthorizedKeyLine)
	verified, err := manager.Verify(ctx, device.ID)
	if err != nil {
		t.Fatalf("verify the device: %v", err)
	}
	if verified.Device.Adoption != domain.AdoptionManaged {
		t.Fatalf("a verified device must be managed, got %s", verified.Device.Adoption)
	}

	gate, err := control.New(control.Config{
		Store:    ledger,
		Keyring:  credentials,
		Executor: executor.New(executor.Options{}),
	})
	if err != nil {
		t.Fatalf("inspection gate: %v", err)
	}
	client, token, _, err := gate.CreateClient("lifecycle")
	if err != nil {
		t.Fatalf("create the client: %v", err)
	}
	if _, _, err := gate.SetGrant(client.ID, device.ID, []domain.Action{
		domain.ActionDevicesList, domain.ActionDeviceProfile, domain.ActionDiskUsage,
	}); err != nil {
		t.Fatalf("grant the actions: %v", err)
	}
	if _, _, err := gate.SetDevicePolicy(device.ID, []string{"/"}, []string{"demo-agent"}); err != nil {
		t.Fatalf("set the preset whitelist: %v", err)
	}

	allowed := gate.Call(ctx, client, domain.ActionDevicesList, nil)
	if !allowed.OK {
		t.Fatalf("an authorized client must be able to list its devices: %+v", allowed)
	}

	// Revoke the authorization, the client and the device.
	if _, _, err := gate.RevokeGrant(client.ID, device.ID); err != nil {
		t.Fatalf("revoke the grant: %v", err)
	}
	if _, _, err := gate.RevokeClient(client.ID); err != nil {
		t.Fatalf("revoke the client: %v", err)
	}
	if _, err := manager.Revoke(ctx, device.ID); err != nil {
		t.Fatalf("revoke the device: %v", err)
	}

	// Back up and restore: the ledger and the audit trail come back complete,
	// and nothing that was revoked comes back to life.
	devicesBefore := deviceIDs(t, ledger)
	auditBefore := auditIDs(t, ledger)
	backup, err := ledger.Backup()
	if err != nil {
		t.Fatalf("back up the ledger: %v", err)
	}
	if backup == "" {
		t.Fatal("a ledger that exists must produce a backup")
	}
	if err := ledger.RestoreFrom(backup); err != nil {
		t.Fatalf("restore the ledger: %v", err)
	}

	restoredVersion, err := ledger.SchemaVersion()
	if err != nil {
		t.Fatalf("read the restored schema version: %v", err)
	}
	if restoredVersion != store.SchemaVersion {
		t.Fatalf("the restored ledger must stay at schema version %d, got %d", store.SchemaVersion, restoredVersion)
	}
	if got := deviceIDs(t, ledger); strings.Join(got, ",") != strings.Join(devicesBefore, ",") {
		t.Fatalf("the device ledger must be restored exactly: %v, want %v", got, devicesBefore)
	}
	if got := auditIDs(t, ledger); strings.Join(got, ",") != strings.Join(auditBefore, ",") {
		t.Fatalf("the audit trail must be restored exactly: %d events, want %d", len(got), len(auditBefore))
	}

	grant, err := ledger.Grant(client.ID, device.ID)
	if err != nil {
		t.Fatalf("read the grant after the restore: %v", err)
	}
	if !grant.Revoked {
		t.Fatal("a revoked grant must not come back to life after a restore")
	}
	storedClient, err := ledger.Client(client.ID)
	if err != nil {
		t.Fatalf("read the client after the restore: %v", err)
	}
	if !storedClient.Revoked {
		t.Fatal("a revoked client must not come back to life after a restore")
	}
	restoredDevice, err := ledger.Device(device.ID)
	if err != nil {
		t.Fatalf("read the device after the restore: %v", err)
	}
	if restoredDevice.Adoption != domain.AdoptionRevoked {
		t.Fatalf("a revoked device must not come back to life after a restore, got %s", restoredDevice.Adoption)
	}

	// A process that starts on the restored ledger still refuses everything.
	restarted, err := control.New(control.Config{
		Store:    ledger,
		Keyring:  credentials,
		Executor: executor.New(executor.Options{}),
	})
	if err != nil {
		t.Fatalf("restart the gate: %v", err)
	}
	if _, err := restarted.Authenticate(token); !errors.Is(err, control.ErrClientRevoked) {
		t.Fatalf("the token of a revoked client must be refused, got %v", err)
	}
	denied := restarted.Call(ctx, storedClient, domain.ActionDevicesList, nil)
	if denied.OK {
		t.Fatalf("a revoked client must not be able to call after a restore: %+v", denied)
	}
	if _, err := manager.Reconnect(ctx, device.ID); err == nil {
		t.Fatal("a revoked device must stay refused after a restore")
	}

	// A ledger written by a newer build is refused with a clear error.
	if err := ledger.Close(); err != nil {
		t.Fatalf("close the ledger: %v", err)
	}
	ledger = nil
	setLedgerVersion(t, path, store.SchemaVersion+1)
	if _, err := store.Open(path); err == nil {
		t.Fatal("a ledger of a newer schema version must be refused")
	} else if !strings.Contains(err.Error(), fmt.Sprintf("schema version %d", store.SchemaVersion+1)) {
		t.Fatalf("the refusal must name the schema version, got %v", err)
	}

	// The paired rollback: the backup file restores the previous state.
	data, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read the backup: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("put the backup back: %v", err)
	}
	rolledBack, err := store.Open(path)
	if err != nil {
		t.Fatalf("the backup must open again: %v", err)
	}
	defer rolledBack.Close()
	rollbackVersion, err := rolledBack.SchemaVersion()
	if err != nil {
		t.Fatalf("read the rolled back schema version: %v", err)
	}
	if rollbackVersion != store.SchemaVersion {
		t.Fatalf("the rolled back ledger must be at schema version %d, got %d", store.SchemaVersion, rollbackVersion)
	}
	rollbackClient, err := rolledBack.Client(client.ID)
	if err != nil {
		t.Fatalf("read the client after the rollback: %v", err)
	}
	if !rollbackClient.Revoked {
		t.Fatal("the rollback must keep the client revoked")
	}
}

// ---------------------------------------------------------------------------
// 2: the release archive reproduces the demo in a clean directory
// ---------------------------------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve the repository root: %v", err)
	}
	return root
}

func releaseDistDir(t *testing.T, root string) string {
	t.Helper()
	dist := strings.TrimSpace(os.Getenv("HOMETOWER_DIST_DIR"))
	if dist == "" {
		dist = filepath.Join(root, "dist")
	}
	return dist
}

func findReleaseTarball(t *testing.T, root string) string {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("release archive packaging and linux-amd64 binary execution run on linux/amd64")
	}
	dist := releaseDistDir(t, root)
	matches, err := filepath.Glob(filepath.Join(dist, "hometower-*-linux-amd64.tar.gz"))
	if err != nil {
		t.Fatalf("look for the release tarball: %v", err)
	}
	if len(matches) == 0 {
		// Build the artifacts the same way a maintainer does.
		cmd := exec.Command("make", "release", "VERSION=v0.1.0-preview")
		cmd.Dir = root
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("no release artifact in %s and make release failed: %v", dist, err)
		}
		matches, err = filepath.Glob(filepath.Join(dist, "hometower-*-linux-amd64.tar.gz"))
		if err != nil || len(matches) == 0 {
			t.Fatalf("make release produced no tarball in %s", dist)
		}
	}
	sort.Strings(matches)
	return matches[len(matches)-1]
}

func verifyChecksums(t *testing.T, dist string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		t.Fatalf("read SHA256SUMS: %v", err)
	}
	names := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("unexpected SHA256SUMS line %q", line)
		}
		raw, err := os.ReadFile(filepath.Join(dist, fields[1]))
		if err != nil {
			t.Fatalf("read %s: %v", fields[1], err)
		}
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != fields[0] {
			t.Fatalf("%s does not match its SHA-256 checksum", fields[1])
		}
		names = append(names, fields[1])
	}
	if len(names) < 2 {
		t.Fatalf("SHA256SUMS must cover the archive and the bill of materials, got %v", names)
	}
	return names
}

func extractTarball(t *testing.T, tarball, dest string) string {
	t.Helper()
	file, err := os.Open(tarball)
	if err != nil {
		t.Fatalf("open the archive: %v", err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatalf("read the archive: %v", err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	top := ""
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read the archive entry: %v", err)
		}
		name := filepath.Clean(header.Name)
		if filepath.IsAbs(name) || strings.HasPrefix(name, "..") {
			t.Fatalf("the archive holds an unsafe path %q", header.Name)
		}
		target := filepath.Join(dest, name)
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				t.Fatalf("create %s: %v", target, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatalf("create %s: %v", filepath.Dir(target), err)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode).Perm())
			if err != nil {
				t.Fatalf("create %s: %v", target, err)
			}
			if _, err := io.Copy(out, reader); err != nil {
				out.Close()
				t.Fatalf("write %s: %v", target, err)
			}
			if err := out.Close(); err != nil {
				t.Fatalf("close %s: %v", target, err)
			}
		default:
			t.Fatalf("unexpected archive entry %q", header.Name)
		}
		if top == "" {
			top = strings.Split(name, string(os.PathSeparator))[0]
		}
	}
	if top == "" {
		t.Fatal("the archive is empty")
	}
	return top
}

func tarballEntries(t *testing.T, path string) map[string]os.FileMode {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open the archive %s: %v", path, err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatalf("read the archive %s: %v", path, err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	entries := map[string]os.FileMode{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read an entry of %s: %v", path, err)
		}
		name := filepath.Clean(header.Name)
		if filepath.IsAbs(name) || strings.HasPrefix(name, "..") {
			t.Fatalf("the archive %s holds an unsafe path %q", path, header.Name)
		}
		if header.Typeflag == tar.TypeReg {
			entries[filepath.Base(name)] = os.FileMode(header.Mode).Perm()
		}
	}
	return entries
}

func zipEntries(t *testing.T, path string) map[string]os.FileMode {
	t.Helper()
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open the zip archive %s: %v", path, err)
	}
	defer reader.Close()
	entries := map[string]os.FileMode{}
	for _, file := range reader.File {
		name := filepath.Clean(file.Name)
		if filepath.IsAbs(name) || strings.HasPrefix(name, "..") {
			t.Fatalf("the zip archive %s holds an unsafe path %q", path, file.Name)
		}
		if file.FileInfo().IsDir() {
			continue
		}
		entries[filepath.Base(name)] = file.Mode().Perm()
	}
	return entries
}

// archiveEntryContent reads one regular file from a release tar.gz or zip.
func archiveEntryContent(t *testing.T, path, base string) ([]byte, bool) {
	t.Helper()
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		reader, err := zip.OpenReader(path)
		if err != nil {
			t.Fatalf("open the zip archive %s: %v", path, err)
		}
		defer reader.Close()
		for _, file := range reader.File {
			if file.FileInfo().IsDir() || filepath.Base(filepath.Clean(file.Name)) != base {
				continue
			}
			handle, err := file.Open()
			if err != nil {
				t.Fatalf("open %s in %s: %v", base, path, err)
			}
			data, err := io.ReadAll(handle)
			closeErr := handle.Close()
			if err != nil {
				t.Fatalf("read %s in %s: %v", base, path, err)
			}
			if closeErr != nil {
				t.Fatalf("close %s in %s: %v", base, path, closeErr)
			}
			return data, true
		}
		return nil, false
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open the archive %s: %v", path, err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatalf("read the archive %s: %v", path, err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, false
		}
		if err != nil {
			t.Fatalf("read an entry of %s: %v", path, err)
		}
		if header.Typeflag != tar.TypeReg || filepath.Base(filepath.Clean(header.Name)) != base {
			continue
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read %s in %s: %v", base, path, err)
		}
		return data, true
	}
}

func readGoModRequirements(t *testing.T, root string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	inBlock := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := raw
		if index := strings.Index(line, "//"); index >= 0 {
			line = line[:index]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inBlock {
			if line == ")" {
				inBlock = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 1 {
				add(fields[0])
			}
			continue
		}
		if line == "require (" {
			inBlock = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				add(fields[1])
			}
		}
	}
	sort.Strings(out)
	return out
}

func packageNodeModulesDir(dir string) string {
	parent := filepath.Dir(filepath.Clean(dir))
	if strings.HasPrefix(filepath.Base(parent), "@") {
		return filepath.Dir(parent)
	}
	return parent
}

// readNpmRuntimeDependencies walks the runtime dependency closure of
// web/package.json through the installed node_modules tree.
func readNpmRuntimeDependencies(t *testing.T, root string) []string {
	t.Helper()
	webDir := filepath.Join(root, "web")
	data, err := os.ReadFile(filepath.Join(webDir, "package.json"))
	if err != nil {
		t.Fatalf("read web/package.json: %v", err)
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("decode web/package.json: %v", err)
	}
	type item struct {
		nodeModules string
		name        string
	}
	queue := []item{}
	for name := range manifest.Dependencies {
		queue = append(queue, item{nodeModules: filepath.Join(webDir, "node_modules"), name: name})
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i].name < queue[j].name })

	seenDirs := map[string]bool{}
	names := []string{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		realDir, err := filepath.EvalSymlinks(filepath.Join(current.nodeModules, filepath.FromSlash(current.name)))
		if err != nil {
			t.Fatalf("resolve frontend package %s: %v", current.name, err)
		}
		if seenDirs[realDir] {
			continue
		}
		seenDirs[realDir] = true
		pkgData, err := os.ReadFile(filepath.Join(realDir, "package.json"))
		if err != nil {
			t.Fatalf("read package.json of %s: %v", current.name, err)
		}
		var pkg struct {
			Name                 string            `json:"name"`
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			PeerDependencies     map[string]string `json:"peerDependencies"`
		}
		if err := json.Unmarshal(pkgData, &pkg); err != nil {
			t.Fatalf("decode package.json of %s: %v", current.name, err)
		}
		name := pkg.Name
		if name == "" {
			name = current.name
		}
		names = append(names, name)
		deps := map[string]bool{}
		for dep := range pkg.Dependencies {
			deps[dep] = true
		}
		for dep := range pkg.OptionalDependencies {
			deps[dep] = true
		}
		for dep := range pkg.PeerDependencies {
			deps[dep] = true
		}
		depNames := make([]string, 0, len(deps))
		for dep := range deps {
			depNames = append(depNames, dep)
		}
		sort.Strings(depNames)
		nextNodeModules := packageNodeModulesDir(realDir)
		for _, dep := range depNames {
			queue = append(queue, item{nodeModules: nextNodeModules, name: dep})
		}
	}
	sort.Strings(names)
	return names
}

// verifyThirdPartyNotices asserts the bundled notice file carries the React
// MIT text and covers every shipped Go and frontend runtime dependency.
func verifyThirdPartyNotices(t *testing.T, root string, content []byte) {
	t.Helper()
	text := string(content)
	if strings.TrimSpace(text) == "" {
		t.Fatal("THIRD_PARTY_NOTICES.txt must not be empty")
	}
	if !strings.Contains(text, "Permission is hereby granted") {
		t.Fatal("THIRD_PARTY_NOTICES.txt must contain the React MIT license text")
	}
	required := append(readGoModRequirements(t, root), readNpmRuntimeDependencies(t, root)...)
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Fatalf("THIRD_PARTY_NOTICES.txt must cover the shipped runtime dependency %s", want)
		}
	}
}

func TestReleaseMatrixCoversAllPlatforms(t *testing.T) {
	root := repoRoot(t)
	dist := releaseDistDir(t, root)
	linuxTarball := findReleaseTarball(t, root)

	base := filepath.Base(linuxTarball)
	const linuxSuffix = "-linux-amd64.tar.gz"
	if !strings.HasSuffix(base, linuxSuffix) {
		t.Fatalf("unexpected release archive name %q", base)
	}
	prefix := strings.TrimSuffix(base, linuxSuffix) + "-"

	names := verifyChecksums(t, dist)
	listed := map[string]bool{}
	for _, name := range names {
		listed[name] = true
	}
	archives := []string{
		"darwin-amd64.tar.gz",
		"darwin-arm64.tar.gz",
		"linux-amd64.tar.gz",
		"linux-arm64.tar.gz",
		"windows-amd64.zip",
		"windows-arm64.zip",
	}
	for _, archive := range archives {
		name := prefix + archive
		if !listed[name] {
			t.Fatalf("SHA256SUMS must cover %s, got %v", name, names)
		}
		info, err := os.Stat(filepath.Join(dist, name))
		if err != nil {
			t.Fatalf("the release archive %s must exist: %v", name, err)
		}
		if info.Size() == 0 {
			t.Fatalf("the release archive %s is empty", name)
		}
	}
	if len(names) < len(archives)+1 {
		t.Fatalf("SHA256SUMS must cover all %d archives and the bill of materials, got %v", len(archives), names)
	}

	docs := []string{"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md", "README.zh-CN.md"}
	zipPath := filepath.Join(dist, prefix+"windows-amd64.zip")
	zipFiles := zipEntries(t, zipPath)
	for _, binary := range []string{"hometowerd.exe", "hometower-mcp.exe"} {
		mode, ok := zipFiles[binary]
		if !ok {
			t.Fatalf("%s must contain %s, got %v", zipPath, binary, zipFiles)
		}
		if mode != 0o755 {
			t.Fatalf("%s must be 0755 in %s, got %v", binary, zipPath, mode)
		}
	}
	for _, doc := range docs {
		mode, ok := zipFiles[doc]
		if !ok {
			t.Fatalf("%s must contain %s, got %v", zipPath, doc, zipFiles)
		}
		if mode != 0o644 {
			t.Fatalf("%s must be 0644 in %s, got %v", doc, zipPath, mode)
		}
	}

	tarPath := filepath.Join(dist, prefix+"darwin-arm64.tar.gz")
	tarFiles := tarballEntries(t, tarPath)
	for _, binary := range []string{"hometowerd", "hometower-mcp"} {
		mode, ok := tarFiles[binary]
		if !ok {
			t.Fatalf("%s must contain %s, got %v", tarPath, binary, tarFiles)
		}
		if mode != 0o755 {
			t.Fatalf("%s must be 0755 in %s, got %v", binary, tarPath, mode)
		}
	}
	for _, doc := range docs {
		mode, ok := tarFiles[doc]
		if !ok {
			t.Fatalf("%s must contain %s, got %v", tarPath, doc, tarFiles)
		}
		if mode != 0o644 {
			t.Fatalf("%s must be 0644 in %s, got %v", doc, tarPath, mode)
		}
	}

	// Every one of the six archives bundles the complete third-party notices.
	for _, archive := range archives {
		path := filepath.Join(dist, prefix+archive)
		content, ok := archiveEntryContent(t, path, "THIRD_PARTY_NOTICES.txt")
		if !ok {
			t.Fatalf("%s must contain THIRD_PARTY_NOTICES.txt", path)
		}
		verifyThirdPartyNotices(t, root, content)
	}
}

func cleanEnv(home string) []string {
	return []string{
		"HOME=" + home,
		"XDG_DATA_HOME=" + filepath.Join(home, "data"),
		"XDG_CONFIG_HOME=" + filepath.Join(home, "config"),
		"PATH=/usr/bin:/bin",
		"LANG=C",
	}
}

// freeLoopbackAddr returns a loopback address whose port is free right now.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a loopback port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("release the reserved port: %v", err)
	}
	return addr
}

// waitForConsole polls the health endpoint until the console answers.
func waitForConsole(base string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(15 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := client.Get(base + "/api/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = fmt.Errorf("the health endpoint answered %d", resp.StatusCode)
		} else {
			last = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return last
}

func startDemoConsole(t *testing.T, bin, dir, home, addr string) (string, func()) {
	t.Helper()
	cmd := exec.Command(bin, "--mode", "demo", "--addr", addr)
	cmd.Dir = dir
	cmd.Env = cleanEnv(home)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pipe the console output: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the demo console: %v", err)
	}
	reader := bufio.NewReader(stdout)
	base := ""
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		index := strings.Index(line, "http://")
		if index < 0 {
			continue
		}
		rest := line[index:]
		if end := strings.IndexAny(rest, " 	"); end > 0 {
			rest = rest[:end]
		}
		base = strings.TrimSpace(rest)
		break
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(os.Interrupt)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		})
	}
	if base == "" {
		stop()
		t.Fatal("the demo console did not report the address it listens on")
	}
	if base != "http://"+addr {
		stop()
		t.Fatalf("the console reported %s, expected http://%s", base, addr)
	}
	return base, stop
}

type mcpProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	nextID int
	once   sync.Once
}

func startMCP(t *testing.T, bin, dir, home string) *mcpProcess {
	t.Helper()
	cmd := exec.Command(bin, "--mode", "demo")
	cmd.Dir = dir
	cmd.Env = cleanEnv(home)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("pipe the adapter input: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pipe the adapter output: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the adapter: %v", err)
	}
	return &mcpProcess{cmd: cmd, stdin: stdin, reader: bufio.NewReader(stdout)}
}

func (p *mcpProcess) request(t *testing.T, method string, params any) map[string]any {
	t.Helper()
	p.nextID++
	payload := map[string]any{"jsonrpc": "2.0", "id": p.nextID, "method": method}
	if params != nil {
		payload["params"] = params
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode the request: %v", err)
	}
	if _, err := io.WriteString(p.stdin, string(encoded)+"\n"); err != nil {
		t.Fatalf("write the request: %v", err)
	}
	line, err := p.reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read the response of %s: %v", method, err)
	}
	var response map[string]any
	if err := json.Unmarshal(line, &response); err != nil {
		t.Fatalf("decode the response of %s: %v (%s)", method, err, line)
	}
	return response
}

func (p *mcpProcess) close() {
	p.once.Do(func() {
		_ = p.stdin.Close()
		done := make(chan error, 1)
		go func() { done <- p.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
		}
	})
}

func toolResult(t *testing.T, response map[string]any) map[string]any {
	t.Helper()
	result, ok := response["result"].(map[string]any)
	if !ok {
		t.Fatalf("the call has no result: %v", response)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("the call has no content: %v", response)
	}
	text, ok := content[0].(map[string]any)["text"].(string)
	if !ok {
		t.Fatalf("the call content is not text: %v", response)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode the tool result: %v", err)
	}
	return out
}

func TestReleaseArchiveReproducesTheDemoInACleanDirectory(t *testing.T) {
	root := repoRoot(t)
	dist := releaseDistDir(t, root)
	tarball := findReleaseTarball(t, root)

	names := verifyChecksums(t, dist)
	joined := strings.Join(names, " ")
	if !strings.Contains(joined, ".tar.gz") || !strings.Contains(joined, "sbom.cdx.json") {
		t.Fatalf("SHA256SUMS must cover the archive and the bill of materials, got %v", names)
	}

	// The bill of materials is a CycloneDX 1.5 document with real components.
	sbomPath := ""
	for _, name := range names {
		if strings.HasSuffix(name, "sbom.cdx.json") {
			sbomPath = filepath.Join(dist, name)
		}
	}
	raw, err := os.ReadFile(sbomPath)
	if err != nil {
		t.Fatalf("read the bill of materials: %v", err)
	}
	var document struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("decode the bill of materials: %v", err)
	}
	if document.BomFormat != "CycloneDX" || document.SpecVersion != "1.5" {
		t.Fatalf("expected a CycloneDX 1.5 document, got %s %s", document.BomFormat, document.SpecVersion)
	}
	if document.Metadata.Component.Name != "hometower" || document.Metadata.Component.Version == "" {
		t.Fatalf("the document must describe hometower, got %+v", document.Metadata.Component)
	}
	if len(document.Components) == 0 {
		t.Fatal("the bill of materials lists no component")
	}
	found := map[string]bool{}
	for _, component := range document.Components {
		if component.Name == "" || component.Version == "" || component.PURL == "" {
			t.Fatalf("a component is missing a name, a version or a purl: %+v", component)
		}
		found[component.Name] = true
	}
	for _, want := range []string{"modernc.org/sqlite", "golang.org/x/crypto", "react", "react-dom"} {
		if !found[want] {
			t.Fatalf("the bill of materials must list %s", want)
		}
	}

	// Everything below runs from the extracted archive only.
	tempRoot := t.TempDir()
	home := filepath.Join(tempRoot, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("create the temporary home: %v", err)
	}
	top := extractTarball(t, tarball, tempRoot)
	extracted := filepath.Join(tempRoot, top)
	for _, name := range []string{"hometowerd", "hometower-mcp", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md", "README.zh-CN.md"} {
		if _, err := os.Stat(filepath.Join(extracted, name)); err != nil {
			t.Fatalf("the archive must contain %s: %v", name, err)
		}
	}
	notices, err := os.ReadFile(filepath.Join(extracted, "THIRD_PARTY_NOTICES.txt"))
	if err != nil {
		t.Fatalf("read the bundled third-party notices: %v", err)
	}
	verifyThirdPartyNotices(t, root, notices)

	version := exec.Command(filepath.Join(extracted, "hometowerd"), "--version")
	version.Dir = extracted
	version.Env = cleanEnv(home)
	out, err := version.CombinedOutput()
	if err != nil {
		t.Fatalf("hometowerd --version: %v (%s)", err, out)
	}
	text := string(out)
	for _, want := range []string{"hometowerd", "stage:", "commit:", "build date:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the version output must contain %q, got %q", want, text)
		}
	}
	adapterVersion := exec.Command(filepath.Join(extracted, "hometower-mcp"), "--version")
	adapterVersion.Dir = extracted
	adapterVersion.Env = cleanEnv(home)
	adapterOut, err := adapterVersion.CombinedOutput()
	if err != nil {
		t.Fatalf("hometower-mcp --version: %v (%s)", err, adapterOut)
	}
	if !strings.Contains(string(adapterOut), "hometower-mcp") {
		t.Fatalf("unexpected adapter version output: %s", adapterOut)
	}

	base := ""
	var stop func()
	for attempt := 0; attempt < 3; attempt++ {
		candidate, candidateStop := startDemoConsole(t, filepath.Join(extracted, "hometowerd"), extracted, home, freeLoopbackAddr(t))
		if err := waitForConsole(candidate); err == nil {
			base, stop = candidate, candidateStop
			break
		}
		candidateStop()
	}
	if base == "" {
		t.Fatal("the demo console never became reachable on a loopback port")
	}
	defer stop()

	client := &http.Client{Timeout: 15 * time.Second}
	page, err := client.Get(base + "/")
	if err != nil {
		t.Fatalf("get the console page: %v", err)
	}
	body, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil {
		t.Fatalf("read the console page: %v", err)
	}
	if page.StatusCode != http.StatusOK {
		t.Fatalf("the console page must answer 200, got %d", page.StatusCode)
	}
	if strings.Contains(string(body), "frontend not built") {
		t.Fatal("the release archive must embed the built console, not the placeholder")
	}

	status := map[string]any{}
	statusResp, err := client.Get(base + "/api/status")
	if err != nil {
		t.Fatalf("get the status: %v", err)
	}
	if err := json.NewDecoder(statusResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode the status: %v", err)
	}
	statusResp.Body.Close()
	for _, key := range []string{"networkProbing", "sshKeysRead", "externalModelCall"} {
		if status[key] != false {
			t.Fatalf("%s must be false in demo mode, got %v", key, status[key])
		}
	}

	devices := map[string]any{}
	devicesResp, err := client.Get(base + "/api/devices")
	if err != nil {
		t.Fatalf("get the devices: %v", err)
	}
	if err := json.NewDecoder(devicesResp.Body).Decode(&devices); err != nil {
		t.Fatalf("decode the devices: %v", err)
	}
	devicesResp.Body.Close()
	list, ok := devices["devices"].([]any)
	if !ok || len(list) != 3 {
		t.Fatalf("the demo must expose three virtual devices, got %v", devices["devices"])
	}
	firstDevice := list[0].(map[string]any)
	deviceID, _ := firstDevice["id"].(string)
	if deviceID == "" {
		t.Fatalf("a demo device must carry an id: %v", firstDevice)
	}

	adapter := startMCP(t, filepath.Join(extracted, "hometower-mcp"), extracted, home)
	defer adapter.close()

	initialize := adapter.request(t, "initialize", map[string]any{"protocolVersion": "2024-11-05"})
	if initialize["error"] != nil {
		t.Fatalf("initialize failed: %v", initialize["error"])
	}
	tools := adapter.request(t, "tools/list", nil)
	toolList, ok := tools["result"].(map[string]any)["tools"].([]any)
	if !ok || len(toolList) != 4 {
		t.Fatalf("the adapter must expose exactly four tools, got %v", tools["result"])
	}
	devicesCall := toolResult(t, adapter.request(t, "tools/call", map[string]any{
		"name": "devices_list", "arguments": map[string]any{},
	}))
	if devicesCall["ok"] != true {
		t.Fatalf("devices_list must succeed: %v", devicesCall)
	}
	diskCall := toolResult(t, adapter.request(t, "tools/call", map[string]any{
		"name": "disk_usage", "arguments": map[string]any{"device_id": deviceID},
	}))
	if diskCall["ok"] != true {
		t.Fatalf("disk_usage must succeed for a visible device: %v", diskCall)
	}
	refused := adapter.request(t, "demo/approve", map[string]any{"requestId": "req-1"})
	errorObject, ok := refused["error"].(map[string]any)
	if !ok {
		t.Fatalf("a management method must be refused, got %v", refused)
	}
	if code, _ := errorObject["code"].(float64); int(code) != -32601 {
		t.Fatalf("a management method must be refused with -32601, got %v", errorObject["code"])
	}

	stop()
	adapter.close()

	// Nothing is left behind outside the temporary directory.
	if err := os.RemoveAll(tempRoot); err != nil {
		t.Fatalf("remove the temporary directory: %v", err)
	}
	if _, err := os.Stat(tempRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the temporary directory must be gone, got %v", err)
	}
}
