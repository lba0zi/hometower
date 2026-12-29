package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ArgError describes an invalid tool argument.
type ArgError struct {
	Field  string
	Reason string
}

func (e *ArgError) Error() string {
	if e.Field == "" {
		return e.Reason
	}
	return fmt.Sprintf("invalid argument %q: %s", e.Field, e.Reason)
}

// allowedArgs lists the argument keys each action accepts. Anything else is
// rejected, so the code, the JSON schema and the documented contract agree.
var allowedArgs = map[Action][]string{
	ActionRequestAccess: {"device_id", "operation", "purpose"}, ActionAccessStatus: {"request_id"},
	ActionServiceControl:    {"device_id", "service", "operation"},
	ActionProcessTerminate:  {"device_id", "process_handle"},
	ActionCommandRun:        {"device_id", "command_id"},
	ActionDevicesList:       {},
	ActionDeviceProfile:     {"device_id"},
	ActionSystemHealth:      {"device_id"},
	ActionDiskUsage:         {"device_id", "mount"},
	ActionServiceHealth:     {"device_id", "service", "approval_request_id"},
	ActionDiscoveredDevices: {"filter", "query"},
	ActionOnboardingGuide:   {"lead_ref", "device_name", "os_family", "vendor"},
	ActionRequestOnboarding: {"lead_ref", "suggested_username", "suggested_alias", "note"},
	ActionDirectory:         {"device_id"}, ActionHardware: {"device_id"}, ActionProcesses: {"device_id"}, ActionLogs: {"device_id"},
	ActionTaskCreate: {"device_id", "operation"}, ActionTaskStatus: {"task_id"}, ActionTaskCancel: {"task_id"},
	ActionHistory: {"device_id"}, ActionNetwork: {"device_id"}, ActionAlerts: {"device_id"}, ActionServices: {"device_id"},
	ActionConnectionCheck: {}, ActionCapabilities: {"device_id"}, ActionCommandList: {"device_id"}, ActionApprovalStatus: {"request_id"},
	ActionFileRead:     {"device_id", "file_ref"},
	ActionFileDownload: {"device_id", "file_ref"},
	ActionFileUpload:   {"device_id", "name", "content"}, ActionFileDelete: {"device_id", "name"}, ActionFileRestore: {"device_id", "name"},
	ActionConfigUpdate: {"device_id", "file_ref", "content"},
	ActionChangeStatus: {"request_id"},
}

// requiredArgs lists the argument keys each action requires.
var requiredArgs = map[Action][]string{
	ActionRequestAccess: {"device_id", "operation"}, ActionAccessStatus: {"request_id"},
	ActionServiceControl:    {"device_id", "service", "operation"},
	ActionProcessTerminate:  {"device_id", "process_handle"},
	ActionCommandRun:        {"device_id", "command_id"},
	ActionDevicesList:       {},
	ActionDeviceProfile:     {"device_id"},
	ActionSystemHealth:      {"device_id"},
	ActionDiskUsage:         {"device_id"},
	ActionServiceHealth:     {"device_id", "service"},
	ActionDiscoveredDevices: {},
	ActionOnboardingGuide:   {},
	ActionRequestOnboarding: {"lead_ref", "suggested_username"},
	ActionDirectory:         {"device_id"}, ActionHardware: {"device_id"}, ActionProcesses: {"device_id"}, ActionLogs: {"device_id"},
	ActionTaskCreate: {"device_id", "operation"}, ActionTaskStatus: {"task_id"}, ActionTaskCancel: {"task_id"},
	ActionHistory: {"device_id"}, ActionNetwork: {"device_id"}, ActionAlerts: {"device_id"}, ActionServices: {"device_id"},
	ActionConnectionCheck: {}, ActionCapabilities: {"device_id"}, ActionCommandList: {"device_id"}, ActionApprovalStatus: {"request_id"},
	ActionFileRead:     {"device_id", "file_ref"},
	ActionFileDownload: {"device_id", "file_ref"},
	ActionFileUpload:   {"device_id", "name", "content"}, ActionFileDelete: {"device_id", "name"}, ActionFileRestore: {"device_id", "name"},
	ActionConfigUpdate: {"device_id", "file_ref", "content"},
	ActionChangeStatus: {"request_id"},
}

// AllowedArgs returns the accepted argument keys for an action.
func AllowedArgs(a Action) []string { return append([]string(nil), allowedArgs[a]...) }

// NormalizeArgs validates and canonicalizes tool arguments.
//
// Values are trimmed strings and keys are sorted by encoding/json. A key the
// action does not accept is rejected with an *ArgError: every tool schema
// declares additionalProperties false, so silently dropping an unknown key
// would make the code disagree with the contract. The result is the canonical
// JSON text that approvals are bound to, so an approval can never be reused
// for different arguments.
func NormalizeArgs(a Action, args map[string]any) (string, error) {
	if !a.KnownLocal() {
		return "", &ArgError{Reason: "unknown tool"}
	}
	allowed := make(map[string]bool, len(allowedArgs[a]))
	for _, key := range allowedArgs[a] {
		allowed[key] = true
	}
	for key := range args {
		if !allowed[key] {
			// Never echo the caller's arbitrary field name into an error or
			// audit note.
			return "", &ArgError{Reason: "unknown argument field is not allowed"}
		}
	}
	clean := map[string]any{}
	for _, key := range allowedArgs[a] {
		raw, ok := args[key]
		if !ok || raw == nil {
			continue
		}
		text, ok := raw.(string)
		if !ok {
			return "", &ArgError{Field: key, Reason: "must be a string"}
		}
		if key == "purpose" {
			switch text {
			case "inspection", "diagnosis", "maintenance", "verification":
			default:
				return "", &ArgError{Field: key, Reason: "unsupported purpose"}
			}
		}
		if key == "approval_request_id" {
			// The explicit approval selector is never part of the approval
			// binding itself: the same pending request covers both forms.
			continue
		}
		if key == "content" {
			// Never store the configuration body in the normalized approval
			// or in the ledger; bind the approval to the content digest.
			if a != ActionConfigUpdate && a != ActionFileUpload {
				continue
			}
			if err := ValidateConfigContent(text); err != nil {
				return "", &ArgError{Field: "content", Reason: err.Error()}
			}
			clean["content_sha256"] = ContentSHA256(text)
			continue
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if a.FileProposal() && key == "name" {
			clean[key] = ContentSHA256(text)
		} else {
			clean[key] = text
		}
	}
	for _, key := range requiredArgs[a] {
		if (a == ActionConfigUpdate || a == ActionFileUpload) && key == "content" {
			if _, ok := clean["content_sha256"]; !ok {
				return "", &ArgError{Field: key, Reason: "is required"}
			}
			continue
		}
		if _, ok := clean[key]; !ok {
			return "", &ArgError{Field: key, Reason: "is required"}
		}
	}
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// SortedKeys returns the sorted keys of a string map.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
