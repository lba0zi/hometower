package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
)

// --------------------------------------------------------------------------
// clients
// --------------------------------------------------------------------------

// SaveClient inserts or replaces one client credential record.
//
// Only the token hash is stored. A value that does not have the exact shape
// of a SHA-256 hex digest is refused, so a plaintext token can never be
// persisted by mistake.
func (s *Store) SaveClient(client domain.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(client.ID) == "" {
		return errors.New("store: a client needs an id")
	}
	if !looksLikeHash(client.TokenHash) {
		return errors.New("store: refusing to store anything that is not a SHA-256 hex token hash")
	}
	_, err := s.db.Exec(`INSERT INTO clients (id, code, display_name, token_hash, revoked, created_at, revoked_at,
			allow_discovery_read, allow_onboarding_request, paused, paused_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			code = excluded.code, display_name = excluded.display_name,
			token_hash = excluded.token_hash, revoked = excluded.revoked,
			revoked_at = excluded.revoked_at,
			allow_discovery_read = excluded.allow_discovery_read,
			allow_onboarding_request = excluded.allow_onboarding_request,
			paused = excluded.paused, paused_at = excluded.paused_at`,
		client.ID, client.Code, client.DisplayName, client.TokenHash,
		boolToInt(client.Revoked), formatTime(client.CreatedAt), formatTime(client.RevokedAt),
		boolToInt(client.AllowDiscoveryRead), boolToInt(client.AllowOnboardingRequest),
		boolToInt(client.Paused), formatTime(client.PausedAt))
	if err != nil {
		return fmt.Errorf("store: save client: %w", err)
	}
	return nil
}

// looksLikeHash reports whether value has the exact shape of a SHA-256 hex
// digest. It is a shape check, not a security boundary.
func looksLikeHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 0x30 && r <= 0x39:
		case r >= 0x61 && r <= 0x66:
		default:
			return false
		}
	}
	return true
}

const clientColumns = `id, code, display_name, token_hash, revoked, created_at, revoked_at,
	allow_discovery_read, allow_onboarding_request, paused, paused_at`

// Client returns one client by id.
func (s *Store) Client(id string) (domain.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+clientColumns+" FROM clients WHERE id = ?", id)
	client, err := scanClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Client{}, ErrNotFound
	}
	if err != nil {
		return domain.Client{}, fmt.Errorf("store: read client: %w", err)
	}
	return client, nil
}

// ClientByTokenHash returns the client whose stored hash matches hash.
func (s *Store) ClientByTokenHash(hash string) (domain.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+clientColumns+" FROM clients WHERE token_hash = ?", hash)
	client, err := scanClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Client{}, ErrNotFound
	}
	if err != nil {
		return domain.Client{}, fmt.Errorf("store: read client by token: %w", err)
	}
	return client, nil
}

// Clients returns every client, oldest first.
func (s *Store) Clients() ([]domain.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + clientColumns + " FROM clients ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("store: list clients: %w", err)
	}
	defer rows.Close()
	clients := make([]domain.Client, 0, 8)
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan client: %w", err)
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

func scanClient(row scanner) (domain.Client, error) {
	var (
		client                          domain.Client
		revoked                         int
		paused                          int
		createdAt                       string
		revokedAt, pausedAt             string
		allowDiscovery, allowOnboarding int
	)
	if err := row.Scan(&client.ID, &client.Code, &client.DisplayName, &client.TokenHash,
		&revoked, &createdAt, &revokedAt, &allowDiscovery, &allowOnboarding, &paused, &pausedAt); err != nil {
		return domain.Client{}, err
	}
	client.Revoked = revoked != 0
	client.Paused = paused != 0
	client.CreatedAt = parseTime(createdAt)
	client.RevokedAt = parseTime(revokedAt)
	client.PausedAt = parseTime(pausedAt)
	client.AllowDiscoveryRead = allowDiscovery != 0
	client.AllowOnboardingRequest = allowOnboarding != 0
	return client, nil
}

// --------------------------------------------------------------------------
// grants
// --------------------------------------------------------------------------

// SaveGrant inserts or replaces one (client, device) authorization record.
func (s *Store) SaveGrant(grant domain.AgentGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	return saveGrantExec(s.db, grant)
}

func saveGrantExec(execer sqlExecer, grant domain.AgentGrant) error {
	if strings.TrimSpace(grant.ClientID) == "" || strings.TrimSpace(grant.DeviceID) == "" {
		return errors.New("store: a grant needs a client and a device")
	}
	actions, err := json.Marshal(actionNames(grant.Actions))
	if err != nil {
		return fmt.Errorf("store: encode grant actions: %w", err)
	}
	rules, err := json.Marshal(append([]domain.AccessRule{}, grant.AccessRules...))
	if err != nil {
		return fmt.Errorf("store: encode access rules: %w", err)
	}
	_, err = execer.Exec(`INSERT INTO grants (client_id, device_id, actions, revoked, policy_version, updated_at, revoked_at, access_rules)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_id, device_id) DO UPDATE SET
			actions = excluded.actions, revoked = excluded.revoked,
			policy_version = excluded.policy_version, updated_at = excluded.updated_at,
			revoked_at = excluded.revoked_at, access_rules = excluded.access_rules`,
		grant.ClientID, grant.DeviceID, string(actions), boolToInt(grant.Revoked),
		grant.PolicyVersion, formatTime(grant.UpdatedAt), formatTime(grant.RevokedAt), string(rules))
	if err != nil {
		return fmt.Errorf("store: save grant: %w", err)
	}
	return nil
}

func actionNames(actions []domain.Action) []string {
	out := make([]string, 0, len(actions))
	for _, action := range actions {
		out = append(out, string(action))
	}
	return out
}

const grantColumns = `client_id, device_id, actions, revoked, policy_version, updated_at, revoked_at, access_rules`

// Grant returns one authorization record.
func (s *Store) Grant(clientID, deviceID string) (domain.AgentGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+grantColumns+" FROM grants WHERE client_id = ? AND device_id = ?", clientID, deviceID)
	grant, err := scanGrant(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.AgentGrant{}, ErrNotFound
	}
	if err != nil {
		return domain.AgentGrant{}, fmt.Errorf("store: read grant: %w", err)
	}
	return grant, nil
}

// Grants returns every authorization record.
func (s *Store) Grants() ([]domain.AgentGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + grantColumns + " FROM grants ORDER BY client_id, device_id")
	if err != nil {
		return nil, fmt.Errorf("store: list grants: %w", err)
	}
	defer rows.Close()
	grants := make([]domain.AgentGrant, 0, 8)
	for rows.Next() {
		grant, err := scanGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan grant: %w", err)
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func scanGrant(row scanner) (domain.AgentGrant, error) {
	var (
		grant          domain.AgentGrant
		actions, rules string
		revoked        int
		updatedAt      string
		revokedAt      string
	)
	if err := row.Scan(&grant.ClientID, &grant.DeviceID, &actions, &revoked,
		&grant.PolicyVersion, &updatedAt, &revokedAt, &rules); err != nil {
		return domain.AgentGrant{}, err
	}
	names := []string{}
	if err := json.Unmarshal([]byte(actions), &names); err != nil {
		return domain.AgentGrant{}, fmt.Errorf("store: decode grant actions: %w", err)
	}
	grant.Actions = make([]domain.Action, 0, len(names))
	for _, name := range names {
		grant.Actions = append(grant.Actions, domain.Action(name))
	}
	if err := json.Unmarshal([]byte(rules), &grant.AccessRules); err != nil || grant.AccessRules == nil {
		return domain.AgentGrant{}, errors.New("store: invalid grant rules")
	}
	if len(grant.AccessRules) == 0 {
		grant.AccessRules = nil
	}
	grant.Revoked = revoked != 0
	grant.UpdatedAt = parseTime(updatedAt)
	grant.RevokedAt = parseTime(revokedAt)
	return grant, nil
}

// --------------------------------------------------------------------------
// device policies
// --------------------------------------------------------------------------

// SaveDevicePolicy inserts or replaces the preset whitelist of one device.
func (s *Store) SaveDevicePolicy(devicePolicy domain.DevicePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(devicePolicy.DeviceID) == "" {
		return errors.New("store: a device policy needs a device")
	}
	mounts, err := json.Marshal(append([]string{}, devicePolicy.AllowedMounts...))
	if err != nil {
		return fmt.Errorf("store: encode allowed mounts: %w", err)
	}
	services, err := json.Marshal(append([]string{}, devicePolicy.AllowedServices...))
	if err != nil {
		return fmt.Errorf("store: encode allowed services: %w", err)
	}
	version, err := s.policyVersionLocked()
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A changed whitelist needs a new explicit selection. Removing and
	// later re-adding a service must never revive a background job.
	if _, err := tx.Exec(`DELETE FROM inspections WHERE device_id=? AND NOT EXISTS
		(SELECT 1 FROM device_policies WHERE device_id=? AND allowed_mounts=? AND allowed_services=?)`,
		devicePolicy.DeviceID, devicePolicy.DeviceID, string(mounts), string(services)); err != nil {
		return err
	}
	if err := pruneServiceRules(tx, devicePolicy, version); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO device_policies (device_id, allowed_mounts, allowed_services, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET
			allowed_mounts = excluded.allowed_mounts,
			allowed_services = excluded.allowed_services,
			updated_at = excluded.updated_at`,
		devicePolicy.DeviceID, string(mounts), string(services), formatTime(devicePolicy.UpdatedAt))
	if err != nil {
		return fmt.Errorf("store: save device policy: %w", err)
	}
	return tx.Commit()
}

const policyColumns = `device_id, allowed_mounts, allowed_services, updated_at`

// DevicePolicy returns the preset whitelist of one device.
func (s *Store) DevicePolicy(deviceID string) (domain.DevicePolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+policyColumns+" FROM device_policies WHERE device_id = ?", deviceID)
	devicePolicy, err := scanDevicePolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.DevicePolicy{}, ErrNotFound
	}
	if err != nil {
		return domain.DevicePolicy{}, fmt.Errorf("store: read device policy: %w", err)
	}
	return devicePolicy, nil
}

// DevicePolicies returns every preset whitelist.
func (s *Store) DevicePolicies() ([]domain.DevicePolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + policyColumns + " FROM device_policies ORDER BY device_id")
	if err != nil {
		return nil, fmt.Errorf("store: list device policies: %w", err)
	}
	defer rows.Close()
	policies := make([]domain.DevicePolicy, 0, 8)
	for rows.Next() {
		devicePolicy, err := scanDevicePolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan device policy: %w", err)
		}
		policies = append(policies, devicePolicy)
	}
	return policies, rows.Err()
}

func scanDevicePolicy(row scanner) (domain.DevicePolicy, error) {
	var (
		devicePolicy domain.DevicePolicy
		mounts       string
		services     string
		updatedAt    string
	)
	if err := row.Scan(&devicePolicy.DeviceID, &mounts, &services, &updatedAt); err != nil {
		return domain.DevicePolicy{}, err
	}
	devicePolicy.AllowedMounts = []string{}
	devicePolicy.AllowedServices = []string{}
	if err := json.Unmarshal([]byte(mounts), &devicePolicy.AllowedMounts); err != nil {
		return domain.DevicePolicy{}, fmt.Errorf("store: decode allowed mounts: %w", err)
	}
	if err := json.Unmarshal([]byte(services), &devicePolicy.AllowedServices); err != nil {
		return domain.DevicePolicy{}, fmt.Errorf("store: decode allowed services: %w", err)
	}
	devicePolicy.UpdatedAt = parseTime(updatedAt)
	return devicePolicy, nil
}

// --------------------------------------------------------------------------
// policy version
// --------------------------------------------------------------------------

// PolicyVersion returns the local policy version currently in force.
func (s *Store) PolicyVersion() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyVersionLocked()
}

func (s *Store) policyVersionLocked() (string, error) {
	if s.db == nil {
		return "", errors.New("store: the ledger is closed")
	}
	var counter int
	if err := s.db.QueryRow("SELECT counter FROM policy_state WHERE id = 1").Scan(&counter); err != nil {
		return "", fmt.Errorf("store: read the policy counter: %w", err)
	}
	if counter <= 0 {
		counter = 1
	}
	return policy.Version(counter), nil
}

// BumpPolicyVersion increments the local policy counter and returns the new
// version. It is called on every grant change, whitelist change and
// revocation, so an approval created under the previous policy is void.
func (s *Store) BumpPolicyVersion() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", errors.New("store: the ledger is closed")
	}
	if _, err := s.db.Exec("UPDATE policy_state SET counter = counter + 1, updated_at = ? WHERE id = 1",
		formatTime(s.now().UTC())); err != nil {
		return "", fmt.Errorf("store: bump the policy counter: %w", err)
	}
	return s.policyVersionLocked()
}

// --------------------------------------------------------------------------
// audit health
// --------------------------------------------------------------------------

// SetAuditFault injects an audit write failure. It exists so the fail closed
// behaviour can be exercised for real instead of being assumed; a nil value
// clears the fault.
func (s *Store) SetAuditFault(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditFault = err
}

// AuditFault returns the injected audit failure, if any.
func (s *Store) AuditFault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auditFault
}

// auditFaultLocked returns the injected audit failure. The caller holds the
// lock.
func (s *Store) auditFaultLocked() error { return s.auditFault }

// AuditWritable reports whether an audit record can be written right now.
//
// It is not a cached flag and it does not touch a scratch probe table: it
// performs a real insert into audit_events inside a transaction and rolls the
// transaction back, so a read only file, a full disk, an injected fault or a
// failing trigger on the real audit table is detected before a tool call is
// allowed to reach a managed device.
func (s *Store) AuditWritable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.auditFault != nil {
		return false
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false
	}
	_, err = tx.Exec(auditInsertSQL,
		"aud-write-probe", formatTime(s.now().UTC()), "operator", "", "audit_probe",
		string(domain.AuditDecisionAutoAllowed), string(domain.ResultOK), "",
		"m2-local-probe", 0, "durable audit write probe")
	if err != nil {
		_ = tx.Rollback()
		return false
	}
	if err := tx.Rollback(); err != nil {
		return false
	}
	return true
}

// --------------------------------------------------------------------------
// approvals
// --------------------------------------------------------------------------

// ConsumeApproval atomically consumes one approved, single use approval.
//
// The update only matches a record that is still approved, not canceled, not
// consumed, not expired and bound to the policy version in force, so two
// concurrent callers can never both win: at most one row is updated.
func (s *Store) ConsumeApproval(requestID, policyVersion string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, errors.New("store: the ledger is closed")
	}
	const empty = ""
	result, err := s.db.Exec(`UPDATE approvals SET consumed_at = ?
		WHERE request_id = ? AND decision = ? AND consumed_at = ?
		  AND canceled_at = ?
		  AND (expires_at = ? OR expires_at > ?)
		  AND policy_version = ?`,
		formatTime(now), requestID, string(domain.DecisionApproved), empty,
		empty, empty, formatTime(now), policyVersion)
	if err != nil {
		return false, fmt.Errorf("store: consume the approval: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume the approval: %w", err)
	}
	return affected == 1, nil
}

// CancelOpenApprovals voids every pending approval and every approved but not
// yet consumed approval. An empty filter field matches everything, so the
// caller decides whether a device, a client or the whole queue is voided.
func (s *Store) CancelOpenApprovals(deviceID, clientID string, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, errors.New("store: the ledger is closed")
	}
	const empty = ""
	query := `UPDATE approvals SET decision = ?, decided_at = ?, canceled_at = ?
		WHERE decision IN (?, ?) AND consumed_at = ? AND canceled_at = ?`
	args := []any{string(domain.DecisionCanceled), formatTime(now), formatTime(now),
		string(domain.DecisionPending), string(domain.DecisionApproved), empty, empty}
	if strings.TrimSpace(deviceID) != "" {
		query += " AND device_id = ?"
		args = append(args, deviceID)
	}
	if strings.TrimSpace(clientID) != "" {
		query += " AND client = ?"
		args = append(args, clientID)
	}
	result, err := s.db.Exec(query, args...)
	if err != nil {
		return 0, fmt.Errorf("store: cancel the open approvals: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cancel the open approvals: %w", err)
	}
	return int(affected), nil
}

// ApprovalsFor returns the approvals of one client, oldest first.
func (s *Store) ApprovalsFor(clientID string) ([]domain.Approval, error) {
	approvals, err := s.Approvals()
	if err != nil {
		return nil, err
	}
	out := make([]domain.Approval, 0, len(approvals))
	for _, approval := range approvals {
		if string(approval.Client) == clientID {
			out = append(out, approval)
		}
	}
	return out, nil
}

// ApprovalByID returns one approval record.
func (s *Store) ApprovalByID(requestID string) (domain.Approval, error) {
	approvals, err := s.Approvals()
	if err != nil {
		return domain.Approval{}, err
	}
	for _, approval := range approvals {
		if approval.RequestID == requestID {
			return approval, nil
		}
	}
	return domain.Approval{}, ErrNotFound
}

// LastAgentCheck is a historical receipt for the local operator, not a
// heartbeat. Audit codes are short, so never attribute an ambiguous one.
func (s *Store) LastAgentCheck(client domain.Client) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Ledger times are UTC RFC3339Nano. Strip Z so whole seconds sort
	// before their fractional samples.
	var stamp string
	err := s.db.QueryRow(`SELECT time FROM audit_events
 WHERE client_code=? AND action=? AND result_code=? AND decision=?
 AND (SELECT count(*) FROM clients WHERE code=?)=1
 ORDER BY rtrim(time,'Z') DESC LIMIT 1`,
		client.Code, domain.ActionConnectionCheck, domain.ResultOK, domain.AuditDecisionAutoAllowed, client.Code).Scan(&stamp)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	at := parseTime(stamp)
	if at.Before(client.CreatedAt) {
		return time.Time{}, nil
	}
	return at, nil
}
