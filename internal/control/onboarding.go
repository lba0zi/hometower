package control

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// LeadRefTTL is how long an issued opaque lead reference stays valid.
const LeadRefTTL = 30 * time.Minute

// invalidLeadRefMessage is the single opaque refusal used for unknown,
// expired and cross-client discovery references.
const invalidLeadRefMessage = "the discovery reference is invalid or expired"

// leadRefRecord binds one opaque reference token to one client and one lead.
type leadRefRecord struct {
	ClientID  string
	LeadID    string
	ExpiresAt time.Time
}

// redactedText strips every network address, MAC, path, fingerprint and
// personal identifier from free text returned to an MCP client.
func redactedText(value string) string {
	return audit.SanitizeText(strings.TrimSpace(value))
}

// newLeadRefToken returns a fresh cryptographically random opaque reference.
func newLeadRefToken() string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return "ref-" + hex.EncodeToString(buf)
}

// pruneLeadRefsLocked drops expired references. The caller holds m.mu.
func (m *Manager) pruneLeadRefsLocked(now time.Time) {
	for ref, record := range m.leadRefs {
		if !now.Before(record.ExpiresAt) {
			delete(m.leadRefs, ref)
		}
	}
}

// issueLeadRefLocked returns a random client-bound reference for a lead,
// reusing the active reference of the same client and lead when one exists.
// Different clients always receive different tokens. The caller holds m.mu.
func (m *Manager) issueLeadRefLocked(clientID, leadID string, now time.Time) string {
	if m.leadRefs == nil {
		m.leadRefs = map[string]leadRefRecord{}
	}
	m.pruneLeadRefsLocked(now)
	for ref, record := range m.leadRefs {
		if record.ClientID == clientID && record.LeadID == leadID && now.Before(record.ExpiresAt) {
			return ref
		}
	}
	for attempt := 0; attempt < 8; attempt++ {
		ref := newLeadRefToken()
		if ref == "" {
			ref = "ref-" + m.newID() + m.newID()
			if len(ref) > 28 {
				ref = ref[:28]
			}
		}
		if _, exists := m.leadRefs[ref]; exists {
			continue
		}
		m.leadRefs[ref] = leadRefRecord{
			ClientID:  clientID,
			LeadID:    leadID,
			ExpiresAt: now.Add(LeadRefTTL),
		}
		return ref
	}
	return ""
}

// resolveLeadRefLocked resolves an opaque reference only for the client it
// was issued to while it is still unexpired. The caller holds m.mu.
func (m *Manager) resolveLeadRefLocked(clientID, ref string, now time.Time) (domain.DiscoveryLead, bool) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || m.leadRefs == nil {
		return domain.DiscoveryLead{}, false
	}
	record, ok := m.leadRefs[trimmed]
	if !ok {
		return domain.DiscoveryLead{}, false
	}
	if !now.Before(record.ExpiresAt) {
		delete(m.leadRefs, trimmed)
		return domain.DiscoveryLead{}, false
	}
	if record.ClientID != clientID {
		return domain.DiscoveryLead{}, false
	}
	lead, err := m.store.Lead(record.LeadID)
	if err != nil {
		delete(m.leadRefs, trimmed)
		return domain.DiscoveryLead{}, false
	}
	return lead, true
}

// dropLeadRefsForClientLocked invalidates every reference issued to a client.
// The caller holds m.mu.
func (m *Manager) dropLeadRefsForClientLocked(clientID string) {
	for ref, record := range m.leadRefs {
		if record.ClientID == clientID {
			delete(m.leadRefs, ref)
		}
	}
}

// onboardingCallLocked evaluates the three opt-in onboarding co-pilot tools.
// The caller holds m.mu.
func (m *Manager) onboardingCallLocked(client domain.Client, action domain.Action, args map[string]any, now time.Time, res domain.CallResult) (domain.CallResult, string, *plan) {
	res.ResultCode = domain.ResultError
	res.Decision = domain.AuditDecisionFailed
	deny := func(code domain.ResultCode, decision domain.AuditDecision, message string) (domain.CallResult, string, *plan) {
		res.ResultCode = code
		res.Decision = decision
		res.Message = message
		return res, "", nil
	}

	if err := m.expireProposalsLocked(now); err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed,
			"the onboarding proposal expiration audit record could not be written")
	}

	switch action {
	case domain.ActionDiscoveredDevices:
		if !client.AllowDiscoveryRead {
			return deny(domain.ResultDeniedScope, domain.AuditDecisionDenied,
				"this client is not authorized to read discovered LAN devices")
		}
		filter := strings.ToLower(strings.TrimSpace(stringArg(args, "filter")))
		if filter == "" {
			filter = "identified"
		}
		if filter != "all" && filter != "identified" && filter != "connectable" {
			return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied,
				"filter must be one of all, identified or connectable")
		}
		query := strings.ToLower(strings.TrimSpace(stringArg(args, "query")))
		leads, proposals, devices, err := m.leadSnapshotLocked()
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "the discovery ledger could not be read")
		}
		statuses := leadOnboardingStatus(leads, proposals, devices)
		entries := make([]map[string]any, 0, len(leads))
		for _, lead := range leads {
			if !leadMatchesFilter(lead, filter) {
				continue
			}
			entry := m.projectedLeadEntryLocked(client, lead, statuses[lead.ID], now)
			if query != "" {
				// The query is matched only against the already-projected,
				// agent-safe fields, never against a raw hostname or name.
				projectedName, _ := entry["device_name"].(string)
				projectedVendor, _ := entry["vendor"].(string)
				haystack := strings.ToLower(projectedName + " " + projectedVendor)
				if !strings.Contains(haystack, query) {
					continue
				}
			}
			entries = append(entries, entry)
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"devices": entries}
		return res, "", nil

	case domain.ActionOnboardingGuide:
		if !client.AllowDiscoveryRead {
			return deny(domain.ResultDeniedScope, domain.AuditDecisionDenied,
				"this client is not authorized to read discovered LAN devices")
		}
		guide, code, message := m.guideLocked(client, args, now)
		if code != domain.ResultOK {
			return deny(code, domain.AuditDecisionDenied, message)
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = guide
		return res, "", nil

	case domain.ActionRequestOnboarding:
		if !client.AllowOnboardingRequest {
			return deny(domain.ResultDeniedScope, domain.AuditDecisionDenied,
				"this client is not authorized to submit onboarding requests")
		}
		username := strings.TrimSpace(stringArg(args, "suggested_username"))
		if domain.IsPrivilegedUsername(username) {
			return deny(domain.ResultDeniedInvalidArgument, domain.AuditDecisionDenied,
				"privileged usernames such as root, administrator, admin and system are refused; use a dedicated non-administrator account instead")
		}
		note := strings.TrimSpace(stringArg(args, "note"))
		if utf8.RuneCountInString(note) > 160 {
			return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied,
				"note must be at most 160 characters")
		}
		leadRef := strings.TrimSpace(stringArg(args, "lead_ref"))
		lead, found := m.resolveLeadRefLocked(client.ID, leadRef, now)
		if !found {
			return deny(domain.ResultNotFound, domain.AuditDecisionDenied, invalidLeadRefMessage)
		}
		if lead.State == domain.LeadUnsupported {
			return deny(domain.ResultDeniedInvalidArgument, domain.AuditDecisionDenied,
				"this discovered device is marked unsupported")
		}
		alias := strings.TrimSpace(stringArg(args, "suggested_alias"))
		if alias == "" {
			alias = audit.SanitizeDiscoveryLabel(lead.DeviceName)
		}
		if alias == "" {
			return deny(domain.ResultDeniedInvalidArgument, domain.AuditDecisionDenied,
				"this discovered device has no safe alias; provide suggested_alias")
		}
		proposal := domain.OnboardingProposal{
			ID:                "prop-" + m.newID(),
			ClientID:          client.ID,
			ClientName:        clientDisplayName(client),
			LeadID:            lead.ID,
			LeadRef:           leadRef,
			DeviceName:        audit.SanitizeDiscoveryLabel(lead.DeviceName),
			Vendor:            redactedText(lead.Vendor),
			DeviceKind:        redactedText(lead.DeviceKind),
			OSHint:            lead.OSHint,
			ProtocolHint:      lead.ProtocolHint,
			Port:              lead.Port,
			SuggestedAlias:    redactedText(alias),
			SuggestedUsername: username,
			Note:              redactedText(note),
			Status:            domain.ProposalPending,
			CreatedAt:         now,
			ExpiresAt:         now.Add(m.propTTL),
		}
		event := domain.AuditEvent{
			ID:            "aud-" + m.newID(),
			Time:          now,
			ClientCode:    client.Code,
			Action:        "onboarding_proposal_request",
			Decision:      domain.AuditDecisionApprovalPending,
			ResultCode:    domain.ResultOK,
			PolicyVersion: m.policyVersion(),
			Note:          fmt.Sprintf("pending onboarding proposal %s was recorded for operator confirmation", proposal.ID),
		}
		if err := m.store.SaveProposalWithAudit(proposal, event); err != nil {
			if errors.Is(err, store.ErrAuditWrite) {
				return deny(domain.ResultAuditUnavailable, domain.AuditDecisionBlocked,
					"the onboarding proposal could not be durably recorded because its audit record could not be written; nothing is pending")
			}
			return deny(domain.ResultError, domain.AuditDecisionFailed,
				"the onboarding proposal could not be durably recorded with its audit event; nothing is pending")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionApprovalPending
		res.Message = "onboarding proposal recorded; waiting for operator confirmation in the local console"
		receipt := map[string]any{
			"proposal_id": proposal.ID,
			"status":      "pending_operator_confirmation",
			"expires_at":  proposal.ExpiresAt.UTC().Format(time.RFC3339),
		}
		// Discovery metadata is only ever returned to a client that also
		// holds the discovery-read permission. A request-only client gets the
		// minimal proposal receipt and nothing about the discovered device.
		if client.AllowDiscoveryRead {
			receipt["device_name"] = audit.SanitizeDiscoveryLabel(lead.DeviceName)
			receipt["os_hint"] = string(proposal.OSHint)
			receipt["protocol_hint"] = string(proposal.ProtocolHint)
			receipt["next_step"] = "Ask the operator to confirm this onboarding proposal in the local HomeTower Console; nothing connects to the device before confirmation."
		}
		res.Data = receipt
		return res, "", nil
	}
	return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
}

func clientDisplayName(client domain.Client) string {
	if trimmed := strings.TrimSpace(client.DisplayName); trimmed != "" {
		return audit.SanitizeText(trimmed)
	}
	return client.Code
}

func (m *Manager) expireProposalsLocked(now time.Time) error {
	codes := map[string]string{}
	if clients, err := m.store.Clients(); err == nil {
		for _, client := range clients {
			codes[client.ID] = client.Code
		}
	}
	version := m.policyVersion()
	_, err := m.store.ExpireProposalsWithAudit(now, func(proposal domain.OnboardingProposal) domain.AuditEvent {
		return domain.AuditEvent{
			ID:            "aud-" + m.newID(),
			Time:          now,
			ClientCode:    codes[proposal.ClientID],
			Action:        "onboarding_proposal_expire",
			Decision:      domain.AuditDecisionBlocked,
			ResultCode:    domain.ResultOK,
			PolicyVersion: version,
			Note:          fmt.Sprintf("pending onboarding proposal %s expired after its 15 minute lifetime", proposal.ID),
		}
	})
	return err
}

// clientCodeFor returns the generated pseudonymous code of a client, or an
// empty string when it cannot be read. A display name is never a substitute.
func (m *Manager) clientCodeFor(clientID string) string {
	client, err := m.store.Client(clientID)
	if err != nil {
		return ""
	}
	return client.Code
}

func (m *Manager) leadSnapshotLocked() ([]domain.DiscoveryLead, []domain.OnboardingProposal, []domain.OnboardDevice, error) {
	leads, err := m.store.Leads()
	if err != nil {
		return nil, nil, nil, err
	}
	proposals, err := m.store.Proposals()
	if err != nil {
		return nil, nil, nil, err
	}
	devices, err := m.store.Devices()
	if err != nil {
		return nil, nil, nil, err
	}
	return leads, proposals, devices, nil
}

func hasService(lead domain.DiscoveryLead, wants ...string) bool {
	for _, service := range lead.Services {
		for _, want := range wants {
			if strings.EqualFold(strings.TrimSpace(service), want) {
				return true
			}
		}
	}
	return false
}

func sshOpen(lead domain.DiscoveryLead) bool {
	if lead.ProtocolHint == domain.ProtocolSSH {
		return true
	}
	if hasService(lead, "SSH", "SFTP") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(lead.ServiceType)) {
	case "_ssh._tcp.local.", "_sftp-ssh._tcp.local.":
		return true
	default:
		return false
	}
}

func adbOpen(lead domain.DiscoveryLead) bool {
	if lead.ProtocolHint == domain.ProtocolADBTLS || lead.ProtocolHint == domain.ProtocolADBTCP {
		return true
	}
	if hasService(lead, "ADB TLS", "ADB Pairing", "ADB TCP") {
		return true
	}
	return strings.Contains(strings.ToLower(strings.TrimSpace(lead.ServiceType)), "_adb-tls-")
}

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

func leadMatchesFilter(lead domain.DiscoveryLead, filter string) bool {
	switch filter {
	case "all":
		return true
	case "connectable":
		return sshOpen(lead) || adbOpen(lead) || lead.ProtocolHint != ""
	default: // identified
		if sshOpen(lead) || adbOpen(lead) || lead.ProtocolHint != "" {
			return true
		}
		if strings.TrimSpace(lead.Hostname) != "" || !isFallbackDiscoveryName(lead.DeviceName) {
			return true
		}
		return strings.TrimSpace(lead.Vendor) != ""
	}
}

func endpointKey(address string, port int) string {
	return strings.ToLower(strings.TrimSpace(address)) + "|" + fmt.Sprint(port)
}

func leadOnboardingStatus(leads []domain.DiscoveryLead, proposals []domain.OnboardingProposal, devices []domain.OnboardDevice) map[string]string {
	pending := map[string]bool{}
	proposalDevice := map[string]string{}
	for _, proposal := range proposals {
		if proposal.Status == domain.ProposalPending {
			pending[proposal.LeadID] = true
		}
		if proposal.DeviceID != "" {
			proposalDevice[proposal.LeadID] = proposal.DeviceID
		}
	}
	byID := make(map[string]domain.OnboardDevice, len(devices))
	byEndpoint := make(map[string]domain.OnboardDevice, len(devices))
	byAddress := make(map[string]domain.OnboardDevice, len(devices))
	for _, device := range devices {
		byID[device.ID] = device
		byEndpoint[endpointKey(device.Address, device.Port)] = device
		address := strings.ToLower(strings.TrimSpace(device.Address))
		if _, exists := byAddress[address]; !exists {
			byAddress[address] = device
		}
	}
	statuses := make(map[string]string, len(leads))
	for _, lead := range leads {
		if pending[lead.ID] {
			statuses[lead.ID] = "proposal_pending"
			continue
		}
		var (
			device domain.OnboardDevice
			ok     bool
		)
		if id := proposalDevice[lead.ID]; id != "" {
			device, ok = byID[id]
		}
		if !ok {
			if candidate, found := byEndpoint[endpointKey(lead.Address, lead.Port)]; found {
				device, ok = candidate, true
			} else if candidate, found := byAddress[strings.ToLower(strings.TrimSpace(lead.Address))]; found {
				device, ok = candidate, true
			}
		}
		switch {
		case ok && device.Adoption == domain.AdoptionUnsupported:
			statuses[lead.ID] = "unsupported"
		case ok && device.Adoption == domain.AdoptionManaged:
			statuses[lead.ID] = "managed"
		case ok && device.HostKeyFingerprint != "":
			statuses[lead.ID] = "confirmed"
		case ok && device.ObservedFingerprint != "":
			statuses[lead.ID] = "probed"
		case ok:
			statuses[lead.ID] = "registered"
		case lead.State == domain.LeadUnsupported:
			statuses[lead.ID] = "unsupported"
		default:
			statuses[lead.ID] = "not_added"
		}
	}
	return statuses
}

func safeServices(lead domain.DiscoveryLead) []string {
	out := make([]string, 0, len(lead.Services))
	for _, service := range lead.Services {
		out = append(out, redactedText(service))
	}
	return out
}

func (m *Manager) projectedLeadEntryLocked(client domain.Client, lead domain.DiscoveryLead, status string, now time.Time) map[string]any {
	return map[string]any{
		"lead_ref":          m.issueLeadRefLocked(client.ID, lead.ID, now),
		"device_name":       audit.SanitizeDiscoveryLabel(lead.DeviceName),
		"vendor":            redactedText(lead.Vendor),
		"device_kind":       redactedText(lead.DeviceKind),
		"os_hint":           string(lead.OSHint),
		"protocol_hint":     string(lead.ProtocolHint),
		"services":          safeServices(lead),
		"ssh_open":          sshOpen(lead),
		"adb_open":          adbOpen(lead),
		"randomized_mac":    lead.RandomizedMAC,
		"onboarding_status": status,
	}
}

func validOSFamilyArg(value string) (domain.OSFamily, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "linux":
		return domain.OSFamilyLinux, true
	case "macos":
		return domain.OSFamilyMacOS, true
	case "windows":
		return domain.OSFamilyWindows, true
	case "android":
		return domain.OSFamilyAndroid, true
	default:
		return "", false
	}
}

func (m *Manager) guideLocked(client domain.Client, args map[string]any, now time.Time) (map[string]any, domain.ResultCode, string) {
	leadRef := strings.TrimSpace(stringArg(args, "lead_ref"))
	deviceName := strings.TrimSpace(stringArg(args, "device_name"))
	osText := strings.TrimSpace(stringArg(args, "os_family"))
	vendorArg := strings.TrimSpace(stringArg(args, "vendor"))
	var osArg domain.OSFamily
	if osText != "" {
		parsed, ok := validOSFamilyArg(osText)
		if !ok {
			return nil, domain.ResultInvalidArgs, "os_family must be one of linux, macos, windows or android"
		}
		osArg = parsed
	}
	leads, proposals, devices, err := m.leadSnapshotLocked()
	if err != nil {
		return nil, domain.ResultError, "the discovery ledger could not be read"
	}
	statuses := leadOnboardingStatus(leads, proposals, devices)

	var chosen *domain.DiscoveryLead
	if leadRef != "" {
		lead, ok := m.resolveLeadRefLocked(client.ID, leadRef, now)
		if !ok {
			return nil, domain.ResultNotFound, invalidLeadRefMessage
		}
		chosen = &lead
	} else if deviceName != "" {
		query := strings.ToLower(deviceName)
		exact := make([]domain.DiscoveryLead, 0, 2)
		partial := make([]domain.DiscoveryLead, 0, 4)
		for _, lead := range leads {
			// Match only the already-projected agent-safe display name, never
			// a raw hostname that may carry personal text. A path-bearing
			// label is replaced as a whole by the neutral label first.
			name := strings.ToLower(audit.SanitizeDiscoveryLabel(lead.DeviceName))
			switch {
			case name != "" && name == query:
				exact = append(exact, lead)
			case name != "" && strings.Contains(name, query):
				partial = append(partial, lead)
			}
		}
		matches := exact
		if len(matches) == 0 {
			matches = partial
		}
		if len(matches) > 1 {
			candidates := make([]map[string]any, 0, len(matches))
			refs := make([]string, 0, len(matches))
			for _, lead := range matches {
				ref := m.issueLeadRefLocked(client.ID, lead.ID, now)
				refs = append(refs, ref)
				candidates = append(candidates, map[string]any{
					"lead_ref":    ref,
					"device_name": audit.SanitizeDiscoveryLabel(lead.DeviceName),
					"vendor":      redactedText(lead.Vendor),
					"os_hint":     string(lead.OSHint),
					"device_kind": redactedText(lead.DeviceKind),
				})
			}
			return map[string]any{"ambiguous": true, "candidates": candidates, "lead_refs": refs}, domain.ResultOK, ""
		}
		if len(matches) == 1 {
			lead := matches[0]
			chosen = &lead
		}
		if len(matches) == 0 {
			return nil, domain.ResultNotFound, "no discovered device matches that name"
		}
	}
	if chosen != nil {
		status := statuses[chosen.ID]
		osHint := chosen.OSHint
		if osHint == "" {
			osHint = osArg
		}
		protocol := chosen.ProtocolHint
		if protocol == "" && osHint != "" {
			if osHint == domain.OSFamilyAndroid {
				protocol = domain.ProtocolADBTLS
			} else {
				protocol = domain.ProtocolSSH
			}
		}
		return buildOnboardingGuide(
			audit.SanitizeDiscoveryLabel(chosen.DeviceName),
			redactedText(chosen.Vendor),
			osHint,
			protocol,
			sshOpen(*chosen),
			adbOpen(*chosen),
			status,
			client.AllowOnboardingRequest,
		), domain.ResultOK, ""
	}
	if osArg == "" {
		return nil, domain.ResultInvalidArgs,
			"provide lead_ref, device_name or os_family to get onboarding guidance"
	}
	protocol := domain.ProtocolSSH
	if osArg == domain.OSFamilyAndroid {
		protocol = domain.ProtocolADBTLS
	}
	status := "not_added"
	if leadRef != "" || deviceName != "" {
		status = "unknown"
	}
	vendor := redactedText(vendorArg)
	return buildOnboardingGuide("", vendor, osArg, protocol, false,
		osArg == domain.OSFamilyAndroid, status, client.AllowOnboardingRequest), domain.ResultOK, ""
}

func buildOnboardingGuide(deviceName, vendor string, osHint domain.OSFamily, protocol domain.DeviceProtocol, sshAvailable, adbAvailable bool, status string, canRequest bool) map[string]any {
	vendorLower := strings.ToLower(strings.TrimSpace(vendor))
	summary := ""
	prerequisites := []string{}
	switch {
	case vendorLower == "synology" || strings.Contains(vendorLower, "synology"):
		if sshAvailable {
			summary = "SSH is already enabled on this Synology NAS, so there is no need to re-enable it. Create a dedicated non-administrator DSM account, then confirm the host key fingerprint in the local HomeTower Console."
		} else {
			summary = "Enable SSH in Synology DSM, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
		}
		if sshAvailable {
			prerequisites = append(prerequisites, "SSH is already enabled on this Synology NAS; keep it on and do not re-enable it.")
		} else {
			prerequisites = append(prerequisites, "On Synology DSM open Control Panel -> Terminal & SNMP and enable SSH on port 22.")
		}
		prerequisites = append(prerequisites,
			"Create a dedicated DSM account that is not an administrator (never root, admin or administrator) and grant it only the shared folders it needs.",
			"Keep the NAS on the same local network and have its SSH host key fingerprint available to compare in person.",
			"Do not type the account password into any chat or agent; only the local HomeTower Console asks for it when you choose the password install.",
		)
		if sshAvailable {
			prerequisites = append(prerequisites,
				"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.")
		}
	case vendorLower == "qnap" || strings.Contains(vendorLower, "qnap"):
		if sshAvailable {
			summary = "SSH is already enabled on this QNAP NAS; create a dedicated non-administrator QTS account, then confirm the host key fingerprint in the local HomeTower Console."
		} else {
			summary = "Enable SSH in QNAP QTS, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
		}
		if sshAvailable {
			prerequisites = append(prerequisites, "SSH is already enabled on this QNAP NAS; keep it on and do not re-enable it.")
		} else {
			prerequisites = append(prerequisites, "On QNAP QTS open Control Panel -> Network & File Services -> Telnet/SSH and enable SSH.")
		}
		prerequisites = append(prerequisites,
			"Create a dedicated QTS account that is not in the administrators group and grant it only the folders it needs.",
			"Keep the NAS on the same local network and have its host key fingerprint ready for in-person comparison.",
			"Never share the account password with the agent; it stays between you and the local HomeTower Console.",
		)
		if sshAvailable {
			prerequisites = append(prerequisites,
				"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.")
		}
	case vendorLower == "truenas":
		if sshAvailable {
			summary = "SSH is already reachable on this TrueNAS system, so there is no need to enable the SSH service again. Create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
		} else {
			summary = "Enable SSH on TrueNAS, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
		}
		if sshAvailable {
			prerequisites = append(prerequisites,
				"SSH is already reachable on TrueNAS; skip enabling the SSH service.",
				"Create a dedicated non-administrator user with only the dataset access it needs.",
				"Keep the device on the same local network and compare the host key fingerprint in person in the console.",
				"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.",
			)
		} else {
			prerequisites = append(prerequisites,
				"On TrueNAS open System Settings -> Services -> SSH and enable the service.",
				"Create a dedicated non-administrator user with only the dataset access it needs.",
				"Keep the device on the same local network and compare the host key fingerprint in person in the console.",
				"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.",
			)
		}
	default:
		switch osHint {
		case domain.OSFamilyWindows:
			if sshAvailable {
				summary = "OpenSSH is already reachable on this Windows device, so there is no need to re-enable the OpenSSH Server feature. Verify or create a dedicated non-administrator Windows account, confirm the host key fingerprint in the local HomeTower Console, and install the restricted public key for that account."
				prerequisites = append(prerequisites,
					"OpenSSH is already reachable on this Windows device; skip enabling the OpenSSH Server optional feature.",
					"Verify or create a dedicated local Windows account that is NOT in the Administrators group; Windows OpenSSH uses the standard user authorized_keys file cleanly for non-administrator accounts.",
					"Compare the host key fingerprint with the device in person before confirming it in the local HomeTower Console.",
					"After confirmation, install the restricted public key generated by the local HomeTower Console in that non-administrator account's authorized_keys file.",
				)
			} else {
				summary = "Enable the Windows OpenSSH Server, create a dedicated local account that is not an administrator, then confirm the host key fingerprint in the local HomeTower Console."
				prerequisites = append(prerequisites,
					"Install the OpenSSH Server optional feature (Settings -> Apps -> Optional features -> OpenSSH Server, or run Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0) and start the service with Start-Service sshd.",
					"Allow inbound SSH (TCP port 22) through the Windows Defender Firewall on the private network.",
					"Create a dedicated local account that is NOT in the Administrators group; Windows OpenSSH ignores profile keys for administrator accounts and uses administrators_authorized_keys.",
					"Keep the device reachable on the local network and compare the host key fingerprint with the device in person before confirming it.",
				)
			}
		case domain.OSFamilyMacOS:
			if sshAvailable {
				summary = "SSH (Remote Login) is already reachable on this Mac, so there is no need to turn Remote Login on again. Create a dedicated non-administrator macOS account, confirm the host key fingerprint in the local HomeTower Console, and install the restricted public key for that account."
				prerequisites = append(prerequisites,
					"SSH is already reachable on this Mac; skip enabling Remote Login.",
					"Create or use a dedicated local macOS account that is not an administrator and is allowed to log in over SSH.",
					"Keep the Mac on the same local network and compare the host key fingerprint in person before confirming it.",
					"After confirmation, install the restricted public key generated by the local HomeTower Console for that account.",
				)
			} else {
				summary = "Turn on macOS Remote Login, use a dedicated local account, then confirm the host key fingerprint in the local HomeTower Console."
				prerequisites = append(prerequisites,
					"On macOS open System Settings -> General -> Sharing and switch Remote Login on.",
					"Use a dedicated local macOS account that is not an administrator and is allowed to log in over SSH.",
					"Keep the Mac on the same local network and compare the host key fingerprint in person.",
					"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.",
				)
			}
		case domain.OSFamilyAndroid:
			summary = "Enable Android 11+ Wireless Debugging, confirm the TLS fingerprint in the local HomeTower Console, then pair there. Never send the pairing code to an agent."
			prerequisites = append(prerequisites,
				"On Android 11+ open Developer Options -> Wireless Debugging and keep the device on the same local network.",
				"Register the debugging address and port from the main screen. Confirm the TLS public key fingerprint over a trusted channel.",
				"Select Pair device with pairing code. Enter the separate pairing port and code only in the local console, then verify the connection.",
				"Choose adb-tls; adb-tcp is an unencrypted plaintext LAN channel and is only for trusted devices such as Android TV or projectors.",
			)
		case domain.OSFamilyLinux:
			if strings.Contains(vendorLower, "raspberry") || strings.Contains(vendorLower, "raspberry pi") {
				if sshAvailable {
					summary = "SSH is already reachable on this Raspberry Pi, so there is no need to install or enable the SSH server again. Create a dedicated non-administrator account, confirm the host key fingerprint in the local HomeTower Console, and install the restricted public key for that account."
				} else {
					summary = "Enable the Raspberry Pi SSH server, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
				}
			} else if sshAvailable {
				summary = "SSH is already reachable on this Linux device, so there is no need to install or enable the SSH server again. Create a dedicated non-administrator account, confirm the host key fingerprint in the local HomeTower Console, and install the restricted public key for that account."
			} else {
				summary = "Enable OpenSSH on the Linux device, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
			}
			if sshAvailable {
				prerequisites = append(prerequisites,
					"SSH is already reachable on the device; skip installing or enabling the SSH server.",
					"Create a dedicated Linux account that is not root and allow public-key authentication; disable password login for that account after setup if possible.",
					"Keep the device on the same local network and have its host key fingerprint ready for in-person comparison.",
					"After confirmation, install the restricted public key generated by the local HomeTower Console for that account.",
				)
			} else {
				prerequisites = append(prerequisites,
					"Install and start the OpenSSH server on the device (for example enable the sshd service).",
					"Create a dedicated Linux account that is not root and allow public-key authentication; disable password login for that account after setup if possible.",
					"Keep the device on the same local network and have its host key fingerprint ready for in-person comparison.",
					"After confirming the host key, install the restricted public key generated by the local HomeTower Console for that account.",
				)
			}
		default:
			summary = "The operating system of this device was not auto-detected. Before onboarding, ask the operator to confirm whether the device runs Linux, macOS, Windows or Android in the local HomeTower Console, then follow the matching platform steps."
			prerequisites = append(prerequisites,
				"Confirm the device operating system in person or in the local HomeTower Console before choosing SSH or ADB onboarding steps; do not assume a platform.",
				"Use a dedicated non-administrator account for the confirmed platform.",
				"Compare the host key or TLS certificate fingerprint in person before confirming it in the console.",
				"After confirmation, install the restricted public key or pair over ADB TLS as appropriate for the confirmed platform.",
			)
		}
		if strings.Contains(vendorLower, "asustor") || strings.Contains(vendorLower, "terramaster") ||
			(strings.Contains(vendorLower, "ugreen") && (sshAvailable || protocol == domain.ProtocolSSH)) {
			if sshAvailable {
				summary = "SSH is already reachable on this Linux-based NAS, so there is no need to enable it again. Create a dedicated non-administrator account, confirm the host key fingerprint in the local HomeTower Console, and install the restricted public key for that account."
				prerequisites = append([]string{"SSH is already reachable on this NAS; skip enabling SSH and use a dedicated non-administrator account instead of the built-in admin."}, prerequisites...)
			} else {
				summary = "Enable SSH on this Linux-based NAS, create a dedicated non-administrator account, then confirm the host key fingerprint in the local HomeTower Console."
				prerequisites = append([]string{"Enable SSH in the NAS control panel; this Linux based appliance does not expose Windows services."}, prerequisites...)
			}
		}
	}
	consoleSteps := []string{
		"In the local HomeTower Console approve the pending onboarding request, or add the device manually, using a dedicated non-administrator username.",
		"Run the host key probe from the console.",
		"Compare the shown host key fingerprint with the device in person over a trusted channel before confirming it.",
		"Confirm the host key so HomeTower generates the restricted public key, then install it in the dedicated account (copy the one-line command, or use the local-only password installer after confirmation).",
		"Run read-only verification; only a verified device becomes managed.",
		"Grant this MCP client explicit per-device permissions in the console before any inspection call.",
	}
	return map[string]any{
		"device_name":            deviceName,
		"vendor":                 vendor,
		"os_hint":                string(osHint),
		"protocol_hint":          string(protocol),
		"ssh_open":               sshAvailable,
		"adb_open":               adbAvailable,
		"onboarding_status":      status,
		"summary":                summary,
		"prerequisites":          prerequisites,
		"console_steps":          consoleSteps,
		"can_request_onboarding": canRequest,
	}
}
