package mcp

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
)

// projectCallResult applies the final strict agent-safe projection at the MCP
// boundary. Every action is rebuilt from an explicit closed allowlist of
// fields; unknown or undocumented fields are dropped rather than passed
// through. Free-form operator aliases are never returned: alias and label are
// always the pseudonymous device code.
func projectCallResult(action domain.Action, res domain.CallResult) domain.CallResult {
	res.Message = audit.SanitizeText(res.Message)
	res.RequestID = audit.SanitizeText(res.RequestID)
	res.Data = projectData(action, res.Data)
	if res.Approval != nil {
		projected := *res.Approval
		projected.NormalizedArgs = ""
		res.Approval = &projected
	}
	return res
}

// projectCallResultPayload builds the closed JSON envelope encoded by the MCP
// adapter. The approval receipt is a minimal closed set of fields without
// normalized arguments, so caller or policy text can never echo through it.
func projectCallResultPayload(action domain.Action, res domain.CallResult) map[string]any {
	projected := projectCallResult(action, res)
	payload := map[string]any{
		"ok":         projected.OK,
		"action":     audit.SanitizeText(string(projected.Action)),
		"client":     audit.SanitizeText(string(projected.Client)),
		"resultCode": string(projected.ResultCode),
		"decision":   string(projected.Decision),
	}
	if action.Inspection() && projected.OK && projected.SampledAtUnixMS > 0 {
		payload["cached"] = projected.Cached
		payload["sampledAtUnixMs"] = projected.SampledAtUnixMS
	}
	if projected.Outcome != "" {
		payload["outcome"] = string(projected.Outcome)
	}
	if projected.Failure != nil {
		payload["failure"] = map[string]any{
			"code":      audit.SanitizeText(projected.Failure.Code),
			"stage":     audit.SanitizeText(projected.Failure.Stage),
			"message":   audit.SanitizeText(projected.Failure.Message),
			"nextStep":  audit.SanitizeText(projected.Failure.NextStep),
			"outcome":   string(projected.Failure.Outcome),
			"retryable": projected.Failure.Retryable,
		}
	}
	if projected.RequestID != "" {
		payload["requestId"] = projected.RequestID
	}
	if projected.Message != "" {
		payload["message"] = projected.Message
	}
	if projected.Data != nil {
		payload["data"] = projected.Data
	}
	if projected.AuditWritten {
		payload["auditWritten"] = true
	}
	if res.Approval != nil {
		payload["approval"] = projectApprovalReceipt(res.Approval)
	}
	return payload
}

func projectApprovalReceipt(approval *domain.Approval) map[string]any {
	if approval == nil {
		return nil
	}
	deviceCode := approval.DeviceCode
	if strings.TrimSpace(deviceCode) == "" {
		deviceCode = approval.DeviceID
	}
	expires := ""
	if !approval.ExpiresAt.IsZero() {
		expires = approval.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"requestId":  audit.SanitizeText(approval.RequestID),
		"deviceCode": audit.SanitizeText(deviceCode),
		"action":     audit.SanitizeText(string(approval.Action)),
		"decision":   string(approval.Decision),
		"expiresAt":  expires,
		"singleUse":  approval.SingleUse,
	}
}

func normalizedMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func projectData(action domain.Action, raw map[string]any) map[string]any {
	data := normalizedMap(raw)
	if data == nil {
		return nil
	}
	switch action {
	case domain.ActionDevicesList:
		out := map[string]any{}
		if items, ok := data["devices"].([]any); ok {
			devices := make([]any, 0, len(items))
			for _, item := range items {
				if entry, ok := item.(map[string]any); ok {
					devices = append(devices, projectDeviceListEntry(entry))
				}
			}
			out["devices"] = devices
		}
		return out
	case domain.ActionDeviceProfile:
		out := map[string]any{}
		if entry, ok := mapField(data, "device"); ok {
			out["device"] = projectDeviceProfileEntry(entry)
		}
		return out
	case domain.ActionSystemHealth:
		out := map[string]any{}
		putSanitizedString(out, data, "deviceId")
		putSanitizedString(out, data, "code")
		if entry, ok := mapField(data, "health"); ok {
			// Decode into a numeric/boolean schema, including nested links.
			var h domain.SystemHealth
			if b, err := json.Marshal(entry); err == nil && json.Unmarshal(b, &h) == nil && h.CPUCount > 0 && h.SampleSeconds > 0 {
				out["health"] = h
			}
		}
		return out
	case domain.ActionDiskUsage:
		return projectDiskUsageData(data)
	case domain.ActionTaskCreate, domain.ActionTaskStatus, domain.ActionTaskCancel:
		out := map[string]any{}
		for _, k := range []string{"taskId", "status", "operation", "expiresAt", "resultCode"} {
			putSanitizedString(out, data, k)
		}
		op := domain.Action(stringFieldValue(data, "operation"))
		if nested, ok := mapField(data, "data"); ok && action == domain.ActionTaskStatus && (op == domain.ActionSystemHealth || op == domain.ActionDiskUsage) {
			out["data"] = projectData(op, nested)
		}
		return out
	case domain.ActionDirectory:
		rows, _ := data["entries"].([]any)
		entries := []map[string]any{}
		for _, r := range rows {
			row, ok := r.(map[string]any)
			if !ok {
				continue
			}
			name, kind := stringFieldValue(row, "name"), stringFieldValue(row, "kind")
			if !audit.SafeDirectoryName(name) || (kind != "file" && kind != "folder") {
				continue
			}
			entries = append(entries, map[string]any{"name": name, "kind": kind})
			if len(entries) == 100 {
				break
			}
		}
		limited, _ := data["limited"].(bool)
		return map[string]any{"entries": entries, "limited": limited}
	case domain.ActionHardware:
		out := map[string]any{}
		for _, key := range []string{"arch", "cpu", "cores", "ram", "swap"} {
			putSanitizedString(out, data, key)
		}
		return out
	case domain.ActionLogs, domain.ActionProcesses:
		key := "logs"
		if action == domain.ActionProcesses {
			key = "processes"
		}
		rows, _ := data[key].([]any)
		out := []map[string]any{}
		for _, r := range rows {
			row, ok := r.(map[string]any)
			if !ok {
				continue
			}
			v := map[string]any{}
			if action == domain.ActionLogs {
				putSanitizedString(v, row, "text")
				putSanitizedString(v, row, "level")
			} else {
				putSanitizedString(v, row, "name")
				putSanitizedString(v, row, "state")
				putNumber(v, row, "rss")
				putNumber(v, row, "pid")
				putSanitizedString(v, row, "processHandle")
			}
			out = append(out, v)
		}
		return map[string]any{key: out}
	case domain.ActionServices:
		names := []string{}
		rows, _ := data["services"].([]any)
		for _, r := range rows {
			if v, ok := r.(string); ok && v != "" && audit.SanitizeText(v) == v {
				names = append(names, v)
			}
		}
		return map[string]any{"services": names}
	case domain.ActionAlerts:
		events := []map[string]any{}
		rows, _ := data["events"].([]any)
		for _, r := range rows {
			v, _ := r.(map[string]any)
			metric, _ := v["metric"].(string)
			if !domain.AlertMetric(metric) {
				continue
			}
			p := map[string]any{"metric": metric}
			putNumber(p, v, "at")
			putBool(p, v, "raised")
			events = append(events, p)
		}
		return map[string]any{"events": events}
	case domain.ActionHistory, domain.ActionNetwork:
		series := map[string]any{}
		raw, _ := mapField(data, "series")
		for k, rows := range raw {
			if !domain.InsightMetric(k) || action == domain.ActionNetwork && k != "rx" && k != "tx" {
				continue
			}
			pts := []map[string]any{}
			items, _ := rows.([]any)
			for _, r := range items {
				v, ok := r.(map[string]any)
				if !ok {
					continue
				}
				pt := map[string]any{}
				for _, key := range []string{"at", "last", "min", "max", "mean", "count"} {
					putNumber(pt, v, key)
				}
				pts = append(pts, pt)
			}
			series[k] = pts
		}
		result := map[string]any{"series": series}
		putNumber(result, data, "end")
		return result
	case domain.ActionCommandList:
		ids, _ := data["commands"].([]any)
		names := []string{}
		for _, raw := range ids {
			if id, ok := raw.(string); ok && domain.ValidCommandID(id) {
				names = append(names, id)
			}
		}
		return map[string]any{"commands": names}
	case domain.ActionServiceControl, domain.ActionProcessTerminate, domain.ActionApprovalStatus, domain.ActionRequestAccess, domain.ActionAccessStatus:
		out := map[string]any{}
		for _, k := range []string{"requestId", "status", "expiresAt"} {
			putSanitizedString(out, data, k)
		}
		return out
	case domain.ActionCommandRun:
		out := map[string]any{}
		putSanitizedString(out, data, "output")
		putNumber(out, data, "exitCode")
		putBool(out, data, "truncated")
		return out
	case domain.ActionServiceHealth:
		return projectServiceHealthData(data)
	case domain.ActionDiscoveredDevices:
		return projectDiscoveredDevicesData(data)
	case domain.ActionOnboardingGuide:
		return projectOnboardingGuideData(data)
	case domain.ActionRequestOnboarding:
		return projectRequestOnboardingData(data)
	case domain.ActionCapabilities, domain.ActionConnectionCheck:
		return projectConnectionCheckData(data)
	case domain.ActionFileUpload, domain.ActionFileDelete, domain.ActionFileRestore, domain.ActionConfigUpdate, domain.ActionChangeStatus:
		out := map[string]any{}
		for _, key := range []string{"requestId", "status", "resultCode", "expiresAt", "serviceEffect"} {
			if v, ok := stringFieldOf(data, key); ok {
				out[key] = audit.SanitizeText(v)
			}
		}
		if verified, ok := data["readBackVerified"].(bool); ok {
			out["readBackVerified"] = verified
		}
		return out
	case domain.ActionFileRead, domain.ActionFileDownload:
		return projectFileData(data)
	default:
		return map[string]any{}
	}
}

func mapField(entry map[string]any, key string) (map[string]any, bool) {
	value, ok := entry[key].(map[string]any)
	return value, ok
}

func stringFieldOf(entry map[string]any, key string) (string, bool) {
	value, ok := entry[key].(string)
	return value, ok
}

func boolFieldOf(entry map[string]any, key string) (bool, bool) {
	value, ok := entry[key].(bool)
	return value, ok
}

func putSanitizedString(dst map[string]any, src map[string]any, key string) {
	if value, ok := stringFieldOf(src, key); ok {
		dst[key] = audit.SanitizeText(value)
	}
}

func putBool(dst map[string]any, src map[string]any, key string) {
	if value, ok := boolFieldOf(src, key); ok {
		dst[key] = value
	}
}

func putNumber(dst map[string]any, src map[string]any, key string) {
	switch value := src[key].(type) {
	case float64, int, int64, json.Number:
		dst[key] = value
	}
}

func sanitizedStrings(value any) ([]any, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, audit.SanitizeText(text))
		}
	}
	return out, true
}

func projectActions(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			continue
		}
		action := domain.Action(text)
		if action.KnownLocal() {
			out = append(out, text)
		}
	}
	return out, true
}

// projectDeviceIdentity rebuilds the shared agent-safe identity fields of a
// device entry from a closed allowlist. Alias and label always equal the
// device code; raw addresses, hostnames and operator aliases never pass.
func projectDeviceIdentity(entry map[string]any) map[string]any {
	out := map[string]any{}
	if value, ok := stringFieldOf(entry, "deviceId"); ok {
		out["deviceId"] = audit.SanitizeText(value)
	}
	code, _ := stringFieldOf(entry, "code")
	code = audit.SanitizeText(code)
	if code != "" {
		out["code"] = code
		out["alias"] = code
		out["label"] = code
	}
	for _, key := range []string{"platform", "adoption", "reachability"} {
		putSanitizedString(out, entry, key)
	}
	putBool(out, entry, "paused")
	if actions, ok := projectActions(entry["actions"]); ok {
		out["actions"] = actions
	}
	return out
}

// projectDeviceListEntry outputs only the documented devices_list fields.
// Profile-only fields such as allowedServiceCount or readOnly and a local
// hostname are dropped even if a backend injects them.
func projectDeviceListEntry(entry map[string]any) map[string]any {
	return projectDeviceIdentity(entry)
}

// projectDeviceProfileEntry outputs only the documented device_profile fields.
// Raw addresses, hostnames and operator aliases are never returned.
func projectDeviceProfileEntry(entry map[string]any) map[string]any {
	out := projectDeviceIdentity(entry)
	putSanitizedString(out, entry, "lastSeen")
	for _, key := range []string{"volumeCount", "serviceCount", "allowedMountCount", "allowedServiceCount"} {
		putNumber(out, entry, key)
	}
	putBool(out, entry, "readOnly")
	if limits, ok := mapField(entry, "limits"); ok {
		projectedLimits := map[string]any{}
		putNumber(projectedLimits, limits, "maxOutputBytes")
		putNumber(projectedLimits, limits, "timeoutSeconds")
		out["limits"] = projectedLimits
	}
	if files, ok := entry["files"].([]any); ok {
		out["files"] = projectRegisteredFileList(files)
	}
	return out
}

func projectRegisteredFileList(items []any) []any {
	files := make([]any, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		projected := map[string]any{}
		putBool(projected, entry, "canPropose")
		if ref, ok := stringFieldOf(entry, "fileRef"); ok {
			projected["fileRef"] = audit.SanitizeText(ref)
		}
		if label, ok := stringFieldOf(entry, "label"); ok {
			projected["label"] = audit.SanitizeText(label)
		}
		if len(projected) > 0 {
			files = append(files, projected)
		}
	}
	return files
}

func projectConnectionCheckData(data map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"clientCode", "clientState", "policyVersion", "mode", "nextStep"} {
		putSanitizedString(out, data, key)
	}
	if rawChecks, ok := data["checks"].([]any); ok {
		checks := make([]any, 0, len(rawChecks))
		for _, item := range rawChecks {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			projected := map[string]any{}
			for _, key := range []string{"name", "detail"} {
				putSanitizedString(projected, entry, key)
			}
			putBool(projected, entry, "ok")
			checks = append(checks, projected)
		}
		out["checks"] = checks
	}
	if rawDevices, ok := data["devices"].([]any); ok {
		devices := make([]any, 0, len(rawDevices))
		for _, item := range rawDevices {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			device := projectDeviceIdentity(entry)
			if operations, ok := entry["operations"].([]any); ok {
				projectedOps := make([]any, 0, len(operations))
				for _, rawOp := range operations {
					op, ok := rawOp.(map[string]any)
					if !ok {
						continue
					}
					projectedOp := map[string]any{}
					for _, key := range []string{"action", "reason", "nextStep"} {
						putSanitizedString(projectedOp, op, key)
					}
					if ids, ok := op["commands"].([]any); ok && op["action"] == "command_run" {
						names := []string{}
						for _, raw := range ids {
							if id, ok := raw.(string); ok && domain.ValidCommandID(id) {
								names = append(names, id)
							}
						}
						projectedOp["commands"] = names
					}
					putBool(projectedOp, op, "available")
					putBool(projectedOp, op, "approvalRequired")
					putBool(projectedOp, op, "approvalVaries")
					projectedOps = append(projectedOps, projectedOp)
				}
				device["operations"] = projectedOps
			}
			if files, ok := entry["files"].([]any); ok {
				device["files"] = projectRegisteredFileList(files)
			}
			devices = append(devices, device)
		}
		out["devices"] = devices
	}
	return out
}

func projectFileData(data map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"deviceId", "code", "fileRef", "label", "sha256", "encoding", "delivery"} {
		putSanitizedString(out, data, key)
	}
	putNumber(out, data, "sizeBytes")
	for _, key := range []string{"content", "contentBase64"} {
		if value, ok := data[key].(string); ok {
			out[key] = value
		}
	}
	return out
}

func projectDiskUsageData(data map[string]any) map[string]any {
	out := map[string]any{}
	putSanitizedString(out, data, "deviceId")
	putSanitizedString(out, data, "code")
	items, _ := data["volumes"].([]any)
	entries := make([]map[string]any, 0, len(items))
	rawMounts := make([]string, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		entries = append(entries, entry)
		mount, _ := stringFieldOf(entry, "mount")
		rawMounts = append(rawMounts, mount)
	}
	handles := projectMountHandles(rawMounts)
	volumes := make([]any, 0, len(entries))
	for index, entry := range entries {
		volume := map[string]any{"mount": handles[index]}
		filesystem, _ := stringFieldOf(entry, "filesystem")
		volume["filesystem"] = projectFilesystemClass(filesystem)
		putNumber(volume, entry, "totalBytes")
		putNumber(volume, entry, "usedBytes")
		putNumber(volume, entry, "usedPercent")
		volumes = append(volumes, volume)
	}
	out["volumes"] = volumes
	return out
}

func projectServiceHealthData(data map[string]any) map[string]any {
	out := map[string]any{}
	putSanitizedString(out, data, "deviceId")
	putSanitizedString(out, data, "code")
	if service, ok := mapField(data, "service"); ok {
		state := projectServiceState(stringFieldValue(service, "state"))
		projected := map[string]any{
			"name":    audit.SanitizeText(stringFieldValue(service, "name")),
			"state":   state,
			"enabled": boolFieldValue(service, "enabled"),
			"healthy": state == "active",
		}
		out["service"] = projected
	}
	return out
}

func projectDiscoveredDevicesData(data map[string]any) map[string]any {
	out := map[string]any{}
	items, _ := data["devices"].([]any)
	devices := make([]any, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		projected := map[string]any{}
		if value, ok := stringFieldOf(entry, "device_name"); ok {
			projected["device_name"] = audit.SanitizeDiscoveryLabel(value)
		}
		for _, key := range []string{"lead_ref", "vendor", "device_kind", "os_hint", "protocol_hint", "onboarding_status"} {
			putSanitizedString(projected, entry, key)
		}
		if services, ok := sanitizedStrings(entry["services"]); ok {
			projected["services"] = services
		}
		putBool(projected, entry, "ssh_open")
		putBool(projected, entry, "adb_open")
		putBool(projected, entry, "randomized_mac")
		devices = append(devices, projected)
	}
	out["devices"] = devices
	return out
}

func projectOnboardingGuideData(data map[string]any) map[string]any {
	out := map[string]any{}
	if ambiguous, _ := boolFieldOf(data, "ambiguous"); ambiguous {
		out["ambiguous"] = true
		if items, ok := data["candidates"].([]any); ok {
			candidates := make([]any, 0, len(items))
			for _, item := range items {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				projected := map[string]any{}
				if value, ok := stringFieldOf(entry, "device_name"); ok {
					projected["device_name"] = audit.SanitizeDiscoveryLabel(value)
				}
				for _, key := range []string{"lead_ref", "vendor", "os_hint", "device_kind"} {
					putSanitizedString(projected, entry, key)
				}
				candidates = append(candidates, projected)
			}
			out["candidates"] = candidates
		}
		if refs, ok := sanitizedStrings(data["lead_refs"]); ok {
			out["lead_refs"] = refs
		}
		return out
	}
	if value, ok := stringFieldOf(data, "device_name"); ok {
		out["device_name"] = audit.SanitizeDiscoveryLabel(value)
	}
	for _, key := range []string{"vendor", "os_hint", "protocol_hint", "onboarding_status", "summary"} {
		putSanitizedString(out, data, key)
	}
	for _, key := range []string{"ssh_open", "adb_open", "can_request_onboarding"} {
		putBool(out, data, key)
	}
	for _, key := range []string{"prerequisites", "console_steps"} {
		if items, ok := sanitizedStrings(data[key]); ok {
			out[key] = items
		}
	}
	return out
}

func projectRequestOnboardingData(data map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"proposal_id", "status", "expires_at", "os_hint", "protocol_hint", "next_step"} {
		putSanitizedString(out, data, key)
	}
	if value, ok := stringFieldOf(data, "device_name"); ok {
		out["device_name"] = audit.SanitizeDiscoveryLabel(value)
	}
	return out
}

func stringFieldValue(entry map[string]any, key string) string {
	value, _ := entry[key].(string)
	return value
}

func boolFieldValue(entry map[string]any, key string) bool {
	value, _ := entry[key].(bool)
	return value
}

func projectServiceState(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func projectFilesystemClass(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch lower {
	case "local-disk", "network-share", "virtual-fs", "block-device":
		return lower
	}
	switch {
	case lower == "":
		return "local-disk"
	case strings.HasPrefix(lower, "//"), strings.HasPrefix(lower, "\\\\"),
		strings.Contains(lower, ":/"), strings.Contains(lower, "@"),
		strings.HasPrefix(lower, "nfs"), strings.HasPrefix(lower, "cifs"),
		strings.HasPrefix(lower, "smb"), strings.HasPrefix(lower, "afp"):
		return "network-share"
	}
	switch lower {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "overlay", "none", "efivarfs",
		"cgroup", "cgroup2", "mqueue", "devpts", "securityfs", "debugfs",
		"tracefs", "pstore", "bpf", "autofs", "shm", "ramfs", "fusectl",
		"configfs", "hugetlbfs", "binfmt_misc", "nsfs", "rpc_pipefs",
		"selinuxfs", "devfs":
		return "virtual-fs"
	}
	if strings.HasPrefix(lower, "/dev/") || strings.HasPrefix(lower, "block") ||
		strings.HasPrefix(lower, "uuid=") || strings.HasPrefix(lower, "partuuid=") {
		return "block-device"
	}
	return "local-disk"
}

func standardMount(mount string) (string, bool) {
	trimmed := strings.TrimSpace(mount)
	switch trimmed {
	case "/", "/var", "/boot", "/usr", "/opt", "/data", "/srv", "/mnt",
		"/etc", "/home", "/storage", "/sdcard":
		return trimmed, true
	}
	if len(trimmed) == 2 && trimmed[1] == ':' {
		drive := trimmed[0]
		if drive >= 'a' && drive <= 'z' {
			drive -= 'a' - 'A'
		}
		if drive >= 'A' && drive <= 'Z' {
			return string(drive) + ":", true
		}
	}
	if len(trimmed) == 3 && trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/') {
		drive := trimmed[0]
		if drive >= 'a' && drive <= 'z' {
			drive -= 'a' - 'A'
		}
		if drive >= 'A' && drive <= 'Z' {
			return string(drive) + ":", true
		}
	}
	if isOpaqueMount(trimmed) {
		return trimmed, true
	}
	return "", false
}

func isOpaqueMount(value string) bool {
	const prefix = "custom-mount-"
	if !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return false
	}
	for _, r := range value[len(prefix):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func projectMountHandles(rawMounts []string) []string {
	out := make([]string, len(rawMounts))
	unique := map[string]bool{}
	for _, raw := range rawMounts {
		if _, ok := standardMount(raw); ok {
			continue
		}
		unique[strings.TrimSpace(raw)] = true
	}
	ordered := make([]string, 0, len(unique))
	for value := range unique {
		ordered = append(ordered, value)
	}
	sort.Strings(ordered)
	assigned := make(map[string]string, len(ordered))
	for index, value := range ordered {
		assigned[value] = "custom-mount-" + itoa(index+1)
	}
	for index, raw := range rawMounts {
		if standard, ok := standardMount(raw); ok {
			out[index] = standard
		} else {
			out[index] = assigned[strings.TrimSpace(raw)]
		}
	}
	return out
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := make([]byte, 0, 8)
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
