package demo

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

// embeddedFixture is the synthetic demo fixture. The canonical copy lives at
// the repository root in testdata/demo-devices.json and is mirrored here so
// the binaries work without any external file; TestEmbeddedFixtureMatchesCanonical
// keeps the two byte identical.
//
//go:embed testdata/demo-devices.json
var embeddedFixture []byte

type fixtureGrant struct {
	Client   string   `json:"client"`
	DeviceID string   `json:"deviceId"`
	Actions  []string `json:"actions"`
}

type fixture struct {
	SchemaVersion string          `json:"schemaVersion"`
	Note          string          `json:"note"`
	Devices       []domain.Device `json:"devices"`
	Grants        []fixtureGrant  `json:"grants"`
}

// EmbeddedFixture returns a copy of the embedded fixture bytes.
func EmbeddedFixture() []byte { return append([]byte(nil), embeddedFixture...) }

// documentationRanges are the RFC 5737 ranges reserved for documentation.
// A demo fixture may only use addresses from these ranges.
var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

// IsDocumentationAddr reports whether addr is an RFC 5737 documentation
// address, which is the only kind of address a demo fixture may contain.
func IsDocumentationAddr(addr string) bool {
	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, prefix := range documentationRanges {
		if prefix.Contains(parsed) {
			return true
		}
	}
	return false
}

func parseFixture(data []byte) (*fixture, error) {
	var parsed fixture
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFixture, err)
	}
	if parsed.SchemaVersion != PolicyVersion {
		return nil, fmt.Errorf("%w: unsupported schemaVersion %q", ErrInvalidFixture, parsed.SchemaVersion)
	}
	if len(parsed.Devices) == 0 {
		return nil, fmt.Errorf("%w: no devices", ErrInvalidFixture)
	}
	seenID := map[string]bool{}
	seenCode := map[string]bool{}
	for _, device := range parsed.Devices {
		if device.ID == "" || device.Code == "" || device.Hostname == "" {
			return nil, fmt.Errorf("%w: device is missing id, code or hostname", ErrInvalidFixture)
		}
		if seenID[device.ID] || seenCode[device.Code] {
			return nil, fmt.Errorf("%w: duplicate device id or code %q", ErrInvalidFixture, device.ID)
		}
		seenID[device.ID] = true
		seenCode[device.Code] = true
		if !strings.HasSuffix(device.Hostname, ".example") {
			return nil, fmt.Errorf("%w: hostname %q must use the reserved .example TLD", ErrInvalidFixture, device.Hostname)
		}
		if !IsDocumentationAddr(device.Address) {
			return nil, fmt.Errorf("%w: address %q is not an RFC 5737 documentation address", ErrInvalidFixture, device.Address)
		}
		if !device.Adoption.Valid() {
			return nil, fmt.Errorf("%w: device %q has an unknown adoption state", ErrInvalidFixture, device.ID)
		}
		if !device.Reachability.Valid() {
			return nil, fmt.Errorf("%w: device %q has an unknown reachability state", ErrInvalidFixture, device.ID)
		}
	}
	for _, grant := range parsed.Grants {
		if !domain.ClientID(grant.Client).Known() {
			return nil, fmt.Errorf("%w: unknown client %q", ErrInvalidFixture, grant.Client)
		}
		if !seenID[grant.DeviceID] {
			return nil, fmt.Errorf("%w: grant references unknown device %q", ErrInvalidFixture, grant.DeviceID)
		}
		if len(grant.Actions) == 0 {
			return nil, fmt.Errorf("%w: grant for %q has no actions", ErrInvalidFixture, grant.DeviceID)
		}
		for _, action := range grant.Actions {
			if !domain.Action(action).Known() {
				return nil, fmt.Errorf("%w: grant references unknown action %q", ErrInvalidFixture, action)
			}
		}
	}
	return &parsed, nil
}
