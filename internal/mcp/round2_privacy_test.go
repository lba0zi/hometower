package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

type round2PrivacyBackend struct{}

var (
	round2Backslash     = string([]byte{92})
	round2HomeRoot      = strings.Join([]string{"", "home"}, "/")
	round2HomePath      = round2HomeRoot + "/" + "Ada Lovelace"
	round2HomeMarker    = round2HomeRoot + "/" + "Ada"
	round2LabHome       = "Lab " + round2HomePath
	round2VolumesPath   = strings.Join([]string{"", "Volumes", "Ada Lovelace", "Private", "Journal"}, "/")
	round2DataPath      = strings.Join([]string{"", "data", "Ada Lovelace"}, "/")
	round2MediaPath     = strings.Join([]string{"", "media", "Ada Lovelace"}, "/")
	round2WindowsSecret = "C:" + round2Backslash + "Users" + round2Backslash + "O'Connor" + round2Backslash + "Secret Docs"
)

func (round2PrivacyBackend) Call(_ domain.ClientID, action domain.Action, _ map[string]any) domain.CallResult {
	res := domain.CallResult{OK: true, Action: action, Client: "client-a", ResultCode: domain.ResultOK}
	switch action {
	case domain.ActionDevicesList:
		res.Data = map[string]any{"devices": []any{
			map[string]any{
				"deviceId": "dev-1", "code": "node-1", "alias": "Ada Lovelace", "label": "Ada Lovelace",
				"hostname": "hidden-host", "address": "192.0.2.55", "platform": "Linux",
				"adoption": "managed", "reachability": "online", "actions": []any{"devices_list"},
				"allowedMountCount": 1, "allowedServiceCount": 1, "readOnly": true,
				"limits": map[string]any{"maxOutputBytes": 1024, "timeoutSeconds": 5},
			},
			map[string]any{
				"deviceId": "dev-2", "code": "node-2", "alias": "/Volumes/Ada", "platform": "Linux",
				"adoption": "managed", "reachability": "online", "actions": []any{"devices_list"},
			},
		}}
	case domain.ActionDeviceProfile:
		res.Data = map[string]any{"device": map[string]any{
			"deviceId": "dev-1", "code": "node-1", "alias": "Ada Lovelace", "label": "/Volumes/Ada",
			"address": "192.0.2.55", "hostname": "hidden-host", "platform": "Linux",
			"adoption": "managed", "reachability": "online", "actions": []any{"device_profile"},
			"allowedMountCount": 1, "allowedServiceCount": 1, "readOnly": true,
			"lastSeen": "2026-12-18T12:00:00Z",
			"limits":   map[string]any{"maxOutputBytes": 1024, "timeoutSeconds": 5},
		}}
	case domain.ActionDiskUsage:
		res.Data = map[string]any{"deviceId": "dev-1", "code": "node-1", "volumes": []any{
			map[string]any{"mount": "/data/ada", "filesystem": "/dev/disk/by-id/example", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			map[string]any{"mount": "/", "filesystem": "ext4", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			map[string]any{"mount": "/data/beta", "filesystem": "ext4", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			map[string]any{"mount": "/Volumes/Ada", "filesystem": "apfs", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			map[string]any{"mount": `C:\Users\ada`, "filesystem": "NTFS", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			map[string]any{"mount": "D:", "filesystem": "NTFS", "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
		}}
	case domain.ActionServiceHealth:
		res.Data = map[string]any{"deviceId": "dev-1", "code": "node-1", "service": map[string]any{
			"name": "svc-192.0.2.55", "state": "active", "enabled": true, "detail": "Ada Lovelace " + round2HomeMarker,
		}}
	case domain.ActionDiscoveredDevices:
		names := []string{
			"Lab " + round2VolumesPath,
			round2DataPath,
			round2MediaPath,
			round2WindowsSecret,
		}
		devices := make([]any, 0, len(names))
		for index, name := range names {
			devices = append(devices, map[string]any{
				"lead_ref":    "ref-0123456789abcdef0123456" + string(rune('0'+index)),
				"device_name": name, "vendor": "/Volumes/Ada",
				"device_kind": "server", "os_hint": "linux", "protocol_hint": "ssh",
				"services": []any{"SSH", "/data/ada"}, "ssh_open": true, "adb_open": false,
				"randomized_mac": false, "onboarding_status": "not_added", "hostname": "hidden-host",
			})
		}
		res.Data = map[string]any{"devices": devices}
	case domain.ActionOnboardingGuide:
		res.Data = map[string]any{
			"device_name": "Lab " + round2VolumesPath, "vendor": "/Volumes/Ada",
			"os_hint": "linux", "protocol_hint": "ssh",
			"summary":       "summary " + strings.Join([]string{"", "data", "Ada Lovelace", "Private", "Journal"}, "/"),
			"prerequisites": []any{"Lab " + round2VolumesPath, round2DataPath, round2MediaPath, round2WindowsSecret},
			"console_steps": []any{"safe step"}, "ssh_open": true, "adb_open": false,
			"onboarding_status": "not_added", "can_request_onboarding": true, "extra": "drop me",
		}
	case domain.ActionRequestOnboarding:
		res.Data = map[string]any{
			"proposal_id": "prop-0123456789abcdef", "status": "pending_operator_confirmation",
			"device_name": round2WindowsSecret, "os_hint": "linux", "protocol_hint": "ssh",
			"expires_at": "2026-12-18T12:15:00Z", "next_step": "safe next step", "vendor": "/Volumes/Ada",
			"note": "Ada Lovelace",
		}
	}
	return res
}

func TestRound2MCPProjectionsDropAliasedPathsAndNormalizedApprovalArgs(t *testing.T) {
	markers := []string{
		"Ada Lovelace", "Lovelace", "Journal", "Private", "O'Connor", "Secret",
		"/Volumes/", "/data/", "/media/", "C:" + round2Backslash + "Users",
		"192.0.2.55", "hidden-host", round2HomeMarker,
	}
	srv := NewLocal(round2PrivacyBackend{})
	argsByTool := map[string]map[string]any{
		string(domain.ActionDevicesList):       {},
		string(domain.ActionDeviceProfile):     {"device_id": "dev-1"},
		string(domain.ActionDiskUsage):         {"device_id": "dev-1"},
		string(domain.ActionServiceHealth):     {"device_id": "dev-1", "service": "svc-192.0.2.55"},
		string(domain.ActionDiscoveredDevices): {},
		string(domain.ActionOnboardingGuide):   {"os_family": "linux"},
		string(domain.ActionRequestOnboarding): {"lead_ref": "ref-0123456789abcdef01234567", "suggested_username": "hometower"},
	}
	decodedByTool := map[string]map[string]any{}
	for name, args := range argsByTool {
		decoded, encoded := callPayload(t, srv, name, args)
		assertNoMarkers(t, name, encoded, markers)
		decodedByTool[name] = decoded
	}

	allowedListKeys := map[string]bool{
		"deviceId": true, "code": true, "alias": true, "label": true,
		"platform": true, "adoption": true, "reachability": true, "actions": true,
		"paused": true,
	}
	listDevices := decodedByTool[string(domain.ActionDevicesList)]["data"].(map[string]any)["devices"].([]any)
	if len(listDevices) != 2 {
		t.Fatalf("expected two devices_list entries, got %v", listDevices)
	}
	for _, item := range listDevices {
		entry := item.(map[string]any)
		for key := range entry {
			if !allowedListKeys[key] {
				t.Fatalf("devices_list must not carry profile-only or host field %q: %v", key, entry)
			}
		}
		if entry["alias"] != entry["code"] || entry["label"] != entry["code"] {
			t.Fatalf("alias/label must always be the device code: %v", entry)
		}
	}
	allowedProfileKeys := map[string]bool{
		"deviceId": true, "code": true, "alias": true, "label": true,
		"platform": true, "adoption": true, "reachability": true, "actions": true,
		"paused": true, "files": true,
		"lastSeen": true, "volumeCount": true, "serviceCount": true,
		"allowedMountCount": true, "allowedServiceCount": true,
		"readOnly": true, "limits": true,
	}
	profile := decodedByTool[string(domain.ActionDeviceProfile)]["data"].(map[string]any)["device"].(map[string]any)
	for key := range profile {
		if !allowedProfileKeys[key] {
			t.Fatalf("device_profile must not carry raw field %q: %v", key, profile)
		}
	}
	if _, exists := profile["address"]; exists {
		t.Fatalf("device_profile must drop raw address: %v", profile)
	}
	if _, exists := profile["hostname"]; exists {
		t.Fatalf("device_profile must drop hostname: %v", profile)
	}
	if profile["alias"] != "node-1" || profile["label"] != "node-1" {
		t.Fatalf("profile alias/label must be the device code: %v", profile)
	}
	if profile["readOnly"] != true || profile["allowedServiceCount"] != float64(1) {
		t.Fatalf("documented profile fields must survive: %v", profile)
	}
	if limits, ok := profile["limits"].(map[string]any); !ok || limits["maxOutputBytes"] != float64(1024) {
		t.Fatalf("profile limits must survive: %v", profile)
	}

	discDevices := decodedByTool[string(domain.ActionDiscoveredDevices)]["data"].(map[string]any)["devices"].([]any)
	if len(discDevices) != 4 {
		t.Fatalf("expected four discovered entries, got %v", discDevices)
	}
	for _, item := range discDevices {
		entry := item.(map[string]any)
		if entry["device_name"] != "LAN device" {
			t.Fatalf("path-bearing discovery label must be neutralized: %v", entry)
		}
		if _, exists := entry["hostname"]; exists {
			t.Fatalf("discovered_devices must drop hostname: %v", entry)
		}
	}
	guideDeviceName := decodedByTool[string(domain.ActionOnboardingGuide)]["data"].(map[string]any)["device_name"]
	if guideDeviceName != "LAN device" {
		t.Fatalf("onboarding_guide must neutralize path-bearing device_name, got %v", guideDeviceName)
	}
	requestDeviceName := decodedByTool[string(domain.ActionRequestOnboarding)]["data"].(map[string]any)["device_name"]
	if requestDeviceName != "LAN device" {
		t.Fatalf("request_onboarding must neutralize path-bearing device_name, got %v", requestDeviceName)
	}

	if name := string(domain.ActionDiskUsage); name != "" {
		volumes := decodedByTool[name]["data"].(map[string]any)["volumes"].([]any)
		handles := map[string]bool{}
		for _, item := range volumes {
			mount := item.(map[string]any)["mount"].(string)
			if strings.HasPrefix(mount, "custom-mount-") {
				handles[mount] = true
			} else if mount != "/" && mount != "D:" {
				t.Fatalf("unexpected non-standard mount passed verbatim: %q", mount)
			}
		}
		if !handles["custom-mount-1"] || !handles["custom-mount-2"] || !handles["custom-mount-3"] || !handles["custom-mount-4"] {
			t.Fatalf("custom mounts must map to deterministic opaque handles: %v", volumes)
		}
	}
	if service := decodedByTool[string(domain.ActionServiceHealth)]["data"].(map[string]any)["service"].(map[string]any); true {
		if _, exists := service["detail"]; exists {
			t.Fatalf("service detail must be dropped: %v", service)
		}
	}
}

func TestRound2ApprovalReceiptOmitsNormalizedArgs(t *testing.T) {
	expires := time.Date(2026, 12, 18, 12, 15, 0, 0, time.UTC)
	srv := NewLocal(approvalReceiptBackend{expires: expires})
	decoded, encoded := callPayload(t, srv, string(domain.ActionServiceHealth), map[string]any{
		"device_id": "dev-1", "service": "svc-192.0.2.55",
	})
	assertNoMarkers(t, "approval receipt", encoded, []string{"192.0.2.55", "normalizedArgs", "Ada Lovelace"})
	approval, ok := decoded["approval"].(map[string]any)
	if !ok {
		t.Fatalf("pending result must carry an approval receipt: %v", decoded)
	}
	if len(approval) != 6 {
		t.Fatalf("approval receipt must be the closed minimal shape, got %v", approval)
	}
	if approval["requestId"] != "req-safe" || approval["deviceCode"] != "node-safe" ||
		approval["action"] != "service_health" || approval["decision"] != "pending" ||
		approval["expiresAt"] != expires.Format(time.RFC3339) || approval["singleUse"] != true {
		t.Fatalf("unexpected minimal approval receipt: %v", approval)
	}
}

type approvalReceiptBackend struct {
	expires time.Time
}

func (b approvalReceiptBackend) Call(_ domain.ClientID, action domain.Action, _ map[string]any) domain.CallResult {
	return domain.CallResult{
		OK: false, Action: action, Client: "client-a",
		ResultCode: domain.ResultApprovalPending, Decision: domain.AuditDecisionApprovalPending,
		RequestID: "req-safe",
		Message:   "waiting for a one-time operator approval near 192.0.2.55",
		Approval: &domain.Approval{
			RequestID: "req-safe", Client: domain.ClientA, DeviceID: "dev-1", DeviceCode: "node-safe",
			Action: domain.ActionServiceHealth, NormalizedArgs: `{"service":"svc-192.0.2.55","note":"Ada Lovelace"}`,
			PolicyVersion: "m2-local-1", ExpiresAt: b.expires, SingleUse: true, Decision: domain.DecisionPending,
		},
	}
}

var _ = json.Marshal
