package discovery

import (
	"net"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestDefaultQueriesIncludeManagementAndPresenceServices(t *testing.T) {
	queries := DefaultQueries()
	if len(queries) == 0 || queries[0] != DefaultQuery {
		t.Fatalf("the SSH query must stay first, got %v", queries)
	}
	for _, want := range []string{
		DefaultQuery,
		ADBTLSService,
		ADBTLSPairingService,
		SFTPService,
		WorkstationService,
		SMBService,
		RFBService,
		HTTPService,
		DeviceInfoService,
		AirPlayService,
		GoogleCastService,
	} {
		if !hasItem(queries, want) {
			t.Fatalf("default query %q is missing from %v", want, queries)
		}
	}
}

func TestLeadsFromServiceRecordsUsesFriendlyInstanceAndTXT(t *testing.T) {
	const (
		instance = "John's MacBook._airplay._tcp.local."
		target   = "macbook.local."
	)
	records := []record{
		{name: AirPlayService, typ: typePTR, ptr: instance},
		{name: instance, typ: typeSRV, target: target, port: 7000},
		{name: target, typ: typeA, ip: net.IPv4(192, 0, 2, 10)},
		{name: instance, typ: typeTXT, txt: []string{"model=MacBookPro18,3", "os=macOS"}},
	}
	leads := leadsFromServiceRecords([]string{AirPlayService}, records)
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.DeviceName != "John's MacBook" {
		t.Fatalf("friendly instance name not extracted: %q", lead.DeviceName)
	}
	if lead.Hostname != "macbook.local" || lead.Address != "192.0.2.10" || lead.Port != 7000 {
		t.Fatalf("unexpected endpoint: %+v", lead)
	}
	if lead.OSHint != domain.OSFamilyMacOS || lead.DeviceKind != DeviceKindComputer {
		t.Fatalf("TXT OS hint not applied: %+v", lead)
	}
	if !hasItem(lead.Services, "AirPlay") || !hasItem(lead.Sources, SourceMDNS) {
		t.Fatalf("service/source tags missing: %+v", lead)
	}
	if lead.ProtocolHint != "" {
		t.Fatalf("AirPlay is presence only, not a management protocol: %q", lead.ProtocolHint)
	}
}

func TestDecodeRecordParsesTXTLenPrefixedStrings(t *testing.T) {
	rdata := []byte{4, 'o', 's', '=', 'x', 4, 'm', '=', 'o', 'k'}
	item := decodeRecord([]byte{}, "host._device-info._tcp.local.", typeTXT, rdata, 0)
	if len(item.txt) != 2 || item.txt[0] != "os=x" || item.txt[1] != "m=ok" {
		t.Fatalf("unexpected TXT decode %+v", item.txt)
	}
}
