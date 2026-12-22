// Package store is the local SQLite ledger of the real takeover mode.
//
// It keeps the device ledger, the discovery leads, the redacted audit events
// and the approval records of --mode local. The database lives outside the
// repository, in a directory the operator chooses.
//
// One rule is absolute: no private key material is ever written here. A
// device row holds a credential reference (keyRef), the public key and the
// confirmed host key fingerprint, and nothing else. The private key lives in
// the system keyring only.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"

	_ "modernc.org/sqlite" // pure Go SQLite driver, CGO_ENABLED=0 stays possible
)

// FileName is the ledger file inside the data directory.
const FileName = "hometower.db"

// SchemaVersion is the schema version this build expects.
const SchemaVersion = 10

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("store: record not found")

// Store is the ledger. It is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	db   *sql.DB
	path string
	now  func() time.Time
	// auditFault is an injected audit write failure. It exists so the fail
	// closed behaviour of the inspection mode can be exercised for real.
	auditFault error
	// coordMu guards the optional emergency-stop coordinator shared with the
	// onboarding manager through this ledger.
	coordMu           sync.RWMutex
	stopCoordActive   func() bool
	stopCoordRegister func(context.Context) (context.Context, func(), error)
}

// Open opens or creates the ledger at path and migrates it to SchemaVersion.
//
// An existing database is backed up to a timestamped copy before any
// migration runs, so an upgrade can always be undone by restoring the backup.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store: a database path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: resolve %q: %w", path, err)
	}
	dir := filepath.Dir(absolute)
	// Only a directory HomeTower created itself is hardened: an existing
	// directory belongs to the operator and is never re-permissioned.
	_, statErr := os.Stat(dir)
	created := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, dataDirMode); err != nil {
		return nil, fmt.Errorf("store: create the data directory: %w", err)
	}
	if created {
		if err := tightenDir(dir); err != nil {
			return nil, err
		}
	}
	// An existing ledger file is tightened before SQLite opens or migrates
	// it, so its protected owner/SYSTEM DACL (Windows) or 0600 mode (POSIX)
	// is already in place.
	if err := ensurePrivateFile(absolute); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("store: tighten the ledger permissions: %w", err)
	}
	db, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("store: open %q: %w", absolute, err)
	}
	// One connection keeps the file free of lock contention and makes a
	// backup a plain copy of a quiescent file.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: set busy timeout: %w", err)
	}
	s := &Store{db: db, path: absolute, now: time.Now}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// A new ledger file only exists once the migration touched it, so the
	// permissions are tightened again afterwards: the file must be owner only
	// and never the default of the process umask or a wider inherited ACL.
	if err := ensurePrivateFile(absolute); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// OpenInDir opens the ledger inside a data directory.
func OpenInDir(dir string) (*Store, error) { return Open(filepath.Join(dir, FileName)) }

// Path returns the absolute path of the ledger file.
func (s *Store) Path() string { return s.path }

// Close releases the database handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// SetClock overrides the clock. It exists for tests.
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now != nil {
		s.now = now
	}
}

// ResolveDataDir returns the data directory of the real mode for the platform
// this binary was built for. The directory is always outside the repository.
func ResolveDataDir(flagValue string) (string, error) {
	return resolveDataDirFor(runtime.GOOS, flagValue, os.Getenv, os.UserHomeDir, os.UserConfigDir)
}

// resolveDataDirFor resolves the data directory for one explicit platform.
//
// The precedence is the explicit flag, then the platform specific environment
// variable, then the platform default location:
//
//   - darwin: XDG_DATA_HOME when it is explicitly set, otherwise
//     ~/Library/Application Support/hometower.
//   - windows: LOCALAPPDATA when it is set, otherwise the user configuration
//     directory, otherwise ~/AppData/Local/hometower.
//   - linux and everything else: XDG_DATA_HOME when it is set, otherwise
//     ~/.local/share/hometower.
//
// The lookups are injected so every branch can be tested on any host.
func resolveDataDirFor(goos, flagValue string, getenv func(string) string, userHomeDir, userConfigDir func() (string, error)) (string, error) {
	if trimmed := strings.TrimSpace(flagValue); trimmed != "" {
		absolute, err := filepath.Abs(trimmed)
		if err != nil {
			return "", fmt.Errorf("store: resolve the data directory: %w", err)
		}
		return absolute, nil
	}
	noDir := func(err error) (string, error) {
		return "", fmt.Errorf("store: no data directory: pass --data-dir or set XDG_DATA_HOME: %w", err)
	}
	switch goos {
	case "darwin":
		if base := strings.TrimSpace(getenv("XDG_DATA_HOME")); base != "" {
			return filepath.Join(base, "hometower"), nil
		}
		home, err := userHomeDir()
		if err != nil {
			return noDir(err)
		}
		return filepath.Join(home, "Library", "Application Support", "hometower"), nil
	case "windows":
		if base := strings.TrimSpace(getenv("LOCALAPPDATA")); base != "" {
			return filepath.Join(base, "hometower"), nil
		}
		if base, err := userConfigDir(); err == nil && strings.TrimSpace(base) != "" {
			return filepath.Join(base, "hometower"), nil
		}
		home, err := userHomeDir()
		if err != nil {
			return noDir(err)
		}
		return filepath.Join(home, "AppData", "Local", "hometower"), nil
	default:
		if base := strings.TrimSpace(getenv("XDG_DATA_HOME")); base != "" {
			return filepath.Join(base, "hometower"), nil
		}
		home, err := userHomeDir()
		if err != nil {
			return noDir(err)
		}
		return filepath.Join(home, ".local", "share", "hometower"), nil
	}
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func parseTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

const deviceColumns = `id, code, alias, address, port, username, platform, adoption, reachability,
	host_key_algorithm, host_key_fingerprint, host_key_confirmed_at,
	observed_algorithm, observed_fingerprint, observed_at,
	key_ref, public_key, key_comment, unsupported_reason,
	remote_cleanup_pending, source, created_at, updated_at, last_seen, cleanup_note,
	cleanup_verification, os_family, protocol, group_name, paused, paused_at, last_failure`

// SaveDevice inserts or replaces one device.
func (s *Store) SaveDevice(device domain.OnboardDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(device.ID) == "" {
		return errors.New("store: a device needs an id")
	}
	_, err := s.db.Exec(`INSERT INTO devices (
		id, code, alias, address, port, username, platform, adoption, reachability,
		host_key_algorithm, host_key_fingerprint, host_key_confirmed_at,
		observed_algorithm, observed_fingerprint, observed_at,
		key_ref, public_key, key_comment, unsupported_reason,
		remote_cleanup_pending, source, created_at, updated_at, last_seen, cleanup_note,
		cleanup_verification, os_family, protocol, group_name, paused, paused_at, last_failure
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		code = excluded.code, alias = excluded.alias, address = excluded.address,
		port = excluded.port, username = excluded.username, platform = excluded.platform,
		adoption = excluded.adoption, reachability = excluded.reachability,
		host_key_algorithm = excluded.host_key_algorithm,
		host_key_fingerprint = excluded.host_key_fingerprint,
		host_key_confirmed_at = excluded.host_key_confirmed_at,
		observed_algorithm = excluded.observed_algorithm,
		observed_fingerprint = excluded.observed_fingerprint,
		observed_at = excluded.observed_at,
		key_ref = excluded.key_ref, public_key = excluded.public_key,
		key_comment = excluded.key_comment, unsupported_reason = excluded.unsupported_reason,
		remote_cleanup_pending = excluded.remote_cleanup_pending,
		source = excluded.source, updated_at = excluded.updated_at, last_seen = excluded.last_seen,
		cleanup_note = excluded.cleanup_note,
		cleanup_verification = excluded.cleanup_verification,
		os_family = excluded.os_family, protocol = excluded.protocol,
		group_name = excluded.group_name, paused = excluded.paused, paused_at = excluded.paused_at,
		last_failure = excluded.last_failure`,
		device.ID, device.Code, device.Alias, device.Address, device.Port, device.Username,
		device.Platform, string(device.Adoption), string(device.Reachability),
		device.HostKeyAlgorithm, device.HostKeyFingerprint, formatTime(device.HostKeyConfirmedAt),
		device.ObservedAlgorithm, device.ObservedFingerprint, formatTime(device.ObservedAt),
		device.KeyRef, device.PublicKey, device.KeyComment, device.UnsupportedReason,
		boolToInt(device.RemoteCleanupPending), device.Source,
		formatTime(device.CreatedAt), formatTime(device.UpdatedAt), formatTime(device.LastSeen),
		device.CleanupNote, string(device.CleanupVerification),
		deviceOSFamily(device), deviceProtocol(device), device.Group,
		boolToInt(device.Paused), formatTime(device.PausedAt), encodeFailure(device.LastFailure))
	if err != nil {
		return fmt.Errorf("store: save device: %w", err)
	}
	return nil
}

// Device returns one device by id.
func (s *Store) Device(id string) (domain.OnboardDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+deviceColumns+" FROM devices WHERE id = ?", id)
	device, err := scanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.OnboardDevice{}, ErrNotFound
	}
	if err != nil {
		return domain.OnboardDevice{}, fmt.Errorf("store: read device: %w", err)
	}
	return device, nil
}

// Devices returns every device, ordered by creation time then id.
func (s *Store) Devices() ([]domain.OnboardDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + deviceColumns + " FROM devices ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("store: list devices: %w", err)
	}
	defer rows.Close()
	devices := make([]domain.OnboardDevice, 0, 8)
	for rows.Next() {
		device, err := scanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan device: %w", err)
		}
		devices = append(devices, device)
	}
	return devices, rows.Err()
}

// DeleteDevice removes one device.
func (s *Store) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM devices WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("store: delete device: %w", err)
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanDevice(row scanner) (domain.OnboardDevice, error) {
	var (
		device                         domain.OnboardDevice
		adoption, reachability         string
		confirmedAt, observedAt        string
		createdAt, updatedAt, lastSeen string
		remoteCleanupPending           int
		cleanupVerification            string
		osFamily, protocol             string
		paused                         int
		pausedAt                       string
		lastFailure                    string
	)
	err := row.Scan(
		&device.ID, &device.Code, &device.Alias, &device.Address, &device.Port, &device.Username,
		&device.Platform, &adoption, &reachability,
		&device.HostKeyAlgorithm, &device.HostKeyFingerprint, &confirmedAt,
		&device.ObservedAlgorithm, &device.ObservedFingerprint, &observedAt,
		&device.KeyRef, &device.PublicKey, &device.KeyComment, &device.UnsupportedReason,
		&remoteCleanupPending, &device.Source, &createdAt, &updatedAt, &lastSeen, &device.CleanupNote,
		&cleanupVerification, &osFamily, &protocol, &device.Group, &paused, &pausedAt, &lastFailure)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	device.Adoption = domain.AdoptionState(adoption)
	device.Reachability = domain.Reachability(reachability)
	device.HostKeyConfirmedAt = parseTime(confirmedAt)
	device.ObservedAt = parseTime(observedAt)
	device.CreatedAt = parseTime(createdAt)
	device.UpdatedAt = parseTime(updatedAt)
	device.LastSeen = parseTime(lastSeen)
	device.RemoteCleanupPending = remoteCleanupPending != 0
	device.CleanupVerification = domain.CleanupVerification(cleanupVerification)
	device.OSFamily = domain.OSFamily(osFamily)
	device.Protocol = domain.DeviceProtocol(protocol)
	device.Paused = paused != 0
	device.PausedAt = parseTime(pausedAt)
	device.LastFailure = decodeFailure(lastFailure)
	return device, nil
}

func encodeFailure(failure *domain.OperationFailure) string {
	if failure == nil {
		return ""
	}
	encoded, err := json.Marshal(failure)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func decodeFailure(raw string) *domain.OperationFailure {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var failure domain.OperationFailure
	if err := json.Unmarshal([]byte(raw), &failure); err != nil || failure.Code == "" {
		return nil
	}
	return &failure
}

// deviceOSFamily returns the family to persist. A device written by an older
// build, or by code that never set the field, is a Linux SSH device.
func deviceOSFamily(device domain.OnboardDevice) string {
	if device.OSFamily == "" {
		return string(domain.OSFamilyLinux)
	}
	return string(device.OSFamily)
}

// deviceProtocol returns the protocol to persist, defaulting to ssh.
func deviceProtocol(device domain.OnboardDevice) string {
	if device.Protocol == "" {
		return string(domain.ProtocolSSH)
	}
	return string(device.Protocol)
}

// SaveLead inserts or replaces one discovery lead.
func (s *Store) SaveLead(lead domain.DiscoveryLead) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(lead.ID) == "" {
		return errors.New("store: a lead needs an id")
	}
	services, err := marshalStrings(lead.Services)
	if err != nil {
		return fmt.Errorf("store: encode lead services: %w", err)
	}
	sources, err := marshalStrings(lead.Sources)
	if err != nil {
		return fmt.Errorf("store: encode lead sources: %w", err)
	}
	evidence, err := marshalStrings(lead.Evidence)
	if err != nil {
		return fmt.Errorf("store: encode lead evidence: %w", err)
	}
	lastDiscovered := lead.LastDiscoveredAt
	if lastDiscovered.IsZero() {
		lastDiscovered = lead.DiscoveredAt
	}
	_, err = s.db.Exec(`INSERT INTO leads
		(id, device_name, hostname, address, port, service_type, source, vendor, mac_prefix,
		 device_kind, os_hint, protocol_hint, services, sources, state, note, discovered_at,
		 alias, group_name, kind_override, os_override, evidence, last_discovered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			device_name = excluded.device_name, hostname = excluded.hostname,
			address = excluded.address, port = excluded.port,
			service_type = excluded.service_type, source = excluded.source,
			vendor = excluded.vendor, mac_prefix = excluded.mac_prefix,
			device_kind = excluded.device_kind, os_hint = excluded.os_hint,
			protocol_hint = excluded.protocol_hint, services = excluded.services,
			sources = excluded.sources, state = excluded.state, note = excluded.note,
			discovered_at = excluded.discovered_at,
			alias = excluded.alias, group_name = excluded.group_name,
			kind_override = excluded.kind_override, os_override = excluded.os_override,
			evidence = excluded.evidence, last_discovered_at = excluded.last_discovered_at`,
		lead.ID, lead.DeviceName, lead.Hostname, lead.Address, lead.Port, lead.ServiceType, lead.Source,
		lead.Vendor, lead.MACPrefix, lead.DeviceKind, string(lead.OSHint), string(lead.ProtocolHint),
		services, sources, string(lead.State), lead.Note, formatTime(lastDiscovered),
		lead.Alias, lead.Group, lead.KindOverride, string(lead.OSOverride), evidence, formatTime(lastDiscovered))
	if err != nil {
		return fmt.Errorf("store: save lead: %w", err)
	}
	return nil
}

// Leads returns every lead, newest first.
func (s *Store) Leads() ([]domain.DiscoveryLead, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, device_name, hostname, address, port, service_type, source,
		vendor, mac_prefix, device_kind, os_hint, protocol_hint, services, sources, state, note, discovered_at,
		alias, group_name, kind_override, os_override, evidence, last_discovered_at
		FROM leads ORDER BY last_discovered_at DESC, discovered_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list leads: %w", err)
	}
	defer rows.Close()
	leads := make([]domain.DiscoveryLead, 0, 8)
	for rows.Next() {
		var (
			lead             domain.DiscoveryLead
			osHint           string
			osOverride       string
			protocolHint     string
			services         string
			sources          string
			evidence         string
			state            string
			discoveredAt     string
			lastDiscoveredAt string
		)
		if err := rows.Scan(&lead.ID, &lead.DeviceName, &lead.Hostname, &lead.Address, &lead.Port,
			&lead.ServiceType, &lead.Source, &lead.Vendor, &lead.MACPrefix, &lead.DeviceKind,
			&osHint, &protocolHint, &services, &sources, &state, &lead.Note, &discoveredAt,
			&lead.Alias, &lead.Group, &lead.KindOverride, &osOverride, &evidence, &lastDiscoveredAt); err != nil {
			return nil, fmt.Errorf("store: scan lead: %w", err)
		}
		lead.OSHint = domain.OSFamily(osHint)
		lead.OSOverride = domain.OSFamily(osOverride)
		lead.ProtocolHint = domain.DeviceProtocol(protocolHint)
		lead.Services = unmarshalStrings(services)
		lead.Sources = unmarshalStrings(sources)
		lead.Evidence = unmarshalStrings(evidence)
		lead.State = domain.LeadState(state)
		lead.DiscoveredAt = parseTime(discoveredAt)
		lead.LastDiscoveredAt = parseTime(lastDiscoveredAt)
		if lead.LastDiscoveredAt.IsZero() {
			lead.LastDiscoveredAt = lead.DiscoveredAt
		}
		// The randomized flag is derived reliably from the stored OUI prefix,
		// so older ledgers need no schema migration.
		lead.RandomizedMAC = discovery.IsRandomizedMAC(lead.MACPrefix)
		leads = append(leads, lead)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortDiscoveryLeads(leads)
	return leads, nil
}

// discoveryLeadTier mirrors the discovery package smart priority tiers.
func discoveryLeadTier(lead domain.DiscoveryLead) int {
	if lead.ProtocolHint != "" {
		return 0
	}
	if strings.TrimSpace(lead.Hostname) != "" || !isFallbackDiscoveryName(lead.DeviceName) {
		return 1
	}
	if strings.TrimSpace(lead.Vendor) != "" {
		return 2
	}
	if lead.RandomizedMAC {
		return 4
	}
	return 3
}

// isFallbackDiscoveryName reports whether a lead name is only the generic or
// vendor-derived fallback rather than a real device name.
func isFallbackDiscoveryName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "局域网设备" {
		return true
	}
	if strings.HasPrefix(trimmed, "局域网设备 (") {
		return true
	}
	if strings.HasSuffix(trimmed, " 设备") || strings.Contains(trimmed, " 设备 (") {
		return true
	}
	return false
}

// sortDiscoveryLeads applies the deterministic smart priority order: a
// manageable protocol first, then real names, then recognized vendors, then
// unknown non-randomized MACs, then randomized MAC devices. Inside a tier
// linked devices and more services come first, then the name and address.
func sortDiscoveryLeads(leads []domain.DiscoveryLead) {
	sort.SliceStable(leads, func(i, j int) bool {
		a, b := leads[i], leads[j]
		tierA, tierB := discoveryLeadTier(a), discoveryLeadTier(b)
		if tierA != tierB {
			return tierA < tierB
		}
		linkedA := a.State == domain.LeadAdopted
		linkedB := b.State == domain.LeadAdopted
		if linkedA != linkedB {
			return linkedA
		}
		if len(a.Services) != len(b.Services) {
			return len(a.Services) > len(b.Services)
		}
		nameA := strings.ToLower(strings.TrimSpace(a.DeviceName))
		nameB := strings.ToLower(strings.TrimSpace(b.DeviceName))
		if nameA != nameB {
			return nameA < nameB
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Hostname != b.Hostname {
			return a.Hostname < b.Hostname
		}
		if a.ServiceType != b.ServiceType {
			return a.ServiceType < b.ServiceType
		}
		return a.ID < b.ID
	})
}

func marshalStrings(values []string) (string, error) {
	if len(values) == 0 {
		return "[]", nil
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func unmarshalStrings(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil
	}
	return values
}

// Lead returns one lead by id.
func (s *Store) Lead(id string) (domain.DiscoveryLead, error) {
	leads, err := s.Leads()
	if err != nil {
		return domain.DiscoveryLead{}, err
	}
	for _, lead := range leads {
		if lead.ID == id {
			return lead, nil
		}
	}
	return domain.DiscoveryLead{}, ErrNotFound
}

// DeleteLead removes one lead.
func (s *Store) DeleteLead(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("DELETE FROM leads WHERE id = ?", id); err != nil {
		return fmt.Errorf("store: delete lead: %w", err)
	}
	return nil
}

// AppendAudit stores one already redacted audit event.
func (s *Store) AppendAudit(event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fault := s.auditFaultLocked(); fault != nil {
		return fmt.Errorf("store: the audit record could not be written: %w", fault)
	}
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	_, err := s.db.Exec(`INSERT INTO audit_events
		(id, time, client_code, device_code, action, decision, result_code, request_id, policy_version, duration_ms, note)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		event.ID, formatTime(event.Time),
		audit.SanitizeText(event.ClientCode), audit.SanitizeText(event.DeviceCode),
		audit.SanitizeText(event.Action), string(event.Decision), string(event.ResultCode),
		audit.SanitizeText(event.RequestID), audit.SanitizeText(event.PolicyVersion),
		event.DurationMS, audit.SanitizeText(event.Note))
	if err != nil {
		return fmt.Errorf("store: append audit event: %w", err)
	}
	return nil
}

// AuditEvents returns the most recent events, oldest first.
func (s *Store) AuditEvents(limit int) ([]domain.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT id, time, client_code, device_code, action, decision, result_code,
		request_id, policy_version, duration_ms, note FROM (
			SELECT * FROM audit_events ORDER BY time DESC, id DESC LIMIT ?
		) ORDER BY time ASC, id ASC`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list audit events: %w", err)
	}
	defer rows.Close()
	events := make([]domain.AuditEvent, 0, limit)
	for rows.Next() {
		var (
			event                    domain.AuditEvent
			at, decision, resultCode string
		)
		if err := rows.Scan(&event.ID, &at, &event.ClientCode, &event.DeviceCode, &event.Action,
			&decision, &resultCode, &event.RequestID, &event.PolicyVersion, &event.DurationMS, &event.Note); err != nil {
			return nil, fmt.Errorf("store: scan audit event: %w", err)
		}
		event.Time = parseTime(at)
		event.Decision = domain.AuditDecision(decision)
		event.ResultCode = domain.ResultCode(resultCode)
		events = append(events, event)
	}
	return events, rows.Err()
}

// SaveApproval inserts or replaces one approval record.
func (s *Store) SaveApproval(approval domain.Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO approvals
		(request_id, client, device_id, action, normalized_args, policy_version,
		 created_at, expires_at, single_use, decision, decided_at, consumed_at, canceled_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(request_id) DO UPDATE SET
			decision = excluded.decision, decided_at = excluded.decided_at,
			consumed_at = excluded.consumed_at, canceled_at = excluded.canceled_at`,
		approval.RequestID, string(approval.Client), approval.DeviceID, string(approval.Action),
		approval.NormalizedArgs, approval.PolicyVersion,
		formatTime(approval.CreatedAt), formatTime(approval.ExpiresAt),
		boolToInt(approval.SingleUse), string(approval.Decision),
		formatTime(approval.DecidedAt), formatTime(approval.ConsumedAt), formatTime(approval.CanceledAt))
	if err != nil {
		return fmt.Errorf("store: save approval: %w", err)
	}
	return nil
}

// Approvals returns every approval record, oldest first.
func (s *Store) Approvals() ([]domain.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT request_id, client, device_id, action, normalized_args, policy_version,
		created_at, expires_at, single_use, decision, decided_at, consumed_at, canceled_at
		FROM approvals ORDER BY created_at, request_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list approvals: %w", err)
	}
	defer rows.Close()
	approvals := make([]domain.Approval, 0, 8)
	for rows.Next() {
		var (
			approval                        domain.Approval
			client, action, decision        string
			createdAt, expiresAt, decidedAt string
			consumedAt, canceledAt          string
			singleUse                       int
		)
		if err := rows.Scan(&approval.RequestID, &client, &approval.DeviceID, &action,
			&approval.NormalizedArgs, &approval.PolicyVersion, &createdAt, &expiresAt,
			&singleUse, &decision, &decidedAt, &consumedAt, &canceledAt); err != nil {
			return nil, fmt.Errorf("store: scan approval: %w", err)
		}
		approval.Client = domain.ClientID(client)
		approval.Action = domain.Action(action)
		approval.Decision = domain.Decision(decision)
		approval.SingleUse = singleUse != 0
		approval.CreatedAt = parseTime(createdAt)
		approval.ExpiresAt = parseTime(expiresAt)
		approval.DecidedAt = parseTime(decidedAt)
		approval.ConsumedAt = parseTime(consumedAt)
		approval.CanceledAt = parseTime(canceledAt)
		approvals = append(approvals, approval)
	}
	return approvals, rows.Err()
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// Backups returns the backup files next to the ledger, oldest first.
func (s *Store) Backups() ([]string, error) {
	dir := filepath.Dir(s.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("store: list backups: %w", err)
	}
	base := filepath.Base(s.path)
	backups := make([]string, 0, 4)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, base+".") || !strings.HasSuffix(name, ".bak") {
			continue
		}
		backups = append(backups, filepath.Join(dir, name))
	}
	sort.Strings(backups)
	return backups, nil
}
