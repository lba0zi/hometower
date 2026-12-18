package discovery

import "testing"

func TestVendorForMACUsesCuratedOUI(t *testing.T) {
	cases := map[string]string{
		"DC:A6:32:01:02:03": "Raspberry Pi",
		"3C:22:FB:01:02:03": "Apple",
		"00:0D:3A:01:02:03": "Microsoft",
		"00:11:32:01:02:03": "Synology",
		"24:5E:BE:01:02:03": "QNAP",
		"B8-27-EB-01-02-03": "Raspberry Pi",
		"b827.eb01.0203":    "Raspberry Pi",
		"00:00:00:00:00:00": "",
		"not-a-mac":         "",
	}
	for mac, want := range cases {
		if got := VendorForMAC(mac); got != want {
			t.Fatalf("VendorForMAC(%q) = %q, want %q", mac, got, want)
		}
	}
}

func TestMACPrefixKeepsOnlyTheOUI(t *testing.T) {
	if got := MACPrefix("b8:27:eb:aa:bb:cc"); got != "B8:27:EB" {
		t.Fatalf("unexpected prefix %q", got)
	}
	if got := MACPrefix("DC-A6-32-11-22-33"); got != "DC:A6:32" {
		t.Fatalf("unexpected prefix %q", got)
	}
	if got := MACPrefix("bad"); got != "" {
		t.Fatalf("an invalid MAC must have no prefix, got %q", got)
	}
}

func TestBroadcastZeroAndMulticastMACsAreRefused(t *testing.T) {
	for _, mac := range []string{
		"FF:FF:FF:FF:FF:FF",
		"00:00:00:00:00:00",
		"01:00:5E:00:00:01",
		"",
		"zz:zz:zz:zz:zz:zz",
	} {
		if !isBroadcastOrZeroMAC(mac) {
			t.Fatalf("%q must be refused", mac)
		}
	}
	if isBroadcastOrZeroMAC("DC:A6:32:11:22:33") {
		t.Fatal("a unicast MAC must be accepted")
	}
}

func TestIsRandomizedMAC(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"E6:60:F4:01:02:03", true},
		{"46:1E:54:AA:BB:CC", true},
		{"e6:60:f4", true},
		{"46-1E-54-01-02-03", true},
		{"7C:10:C9:01:02:03", false},
		{"00:E0:4C:11:22:33", false},
		{"7C:10:C9", false},
		{"00:E0:4C", false},
		{"", false},
		{"not-a-mac", false},
	}
	for _, tc := range cases {
		if got := IsRandomizedMAC(tc.value); got != tc.want {
			t.Fatalf("IsRandomizedMAC(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestRandomizedMACNeverMapsToAVendor(t *testing.T) {
	for _, mac := range []string{
		"E6:60:F4:01:02:03",
		"46:1E:54:AA:BB:CC",
		"02:00:00:00:00:01",
		"06:11:22:33:44:55",
	} {
		if got := LookupVendor(mac); got != "" {
			t.Fatalf("LookupVendor(%q) = %q, a randomized MAC must never be attributed", mac, got)
		}
		if got := VendorForMAC(mac); got != "" {
			t.Fatalf("VendorForMAC(%q) = %q, want empty", mac, got)
		}
	}
}

func TestExpandedOUITableCoversObservedPrefixes(t *testing.T) {
	cases := map[string]string{
		"7C:10:C9:AA:BB:CC": "ASUS",
		"BC:0F:F3:AA:BB:CC": "HP",
		"60:CF:84:AA:BB:CC": "TP-Link",
		"00:E0:4C:AA:BB:CC": "Realtek",
		"2C:D0:66:AA:BB:CC": "Xiaomi",
		"90:09:D0:AA:BB:CC": "Synology",
	}
	for mac, want := range cases {
		if got := LookupVendor(mac); got != want {
			t.Fatalf("LookupVendor(%q) = %q, want %q", mac, got, want)
		}
	}
	if got := LookupVendor("7C:10:C9"); got != "ASUS" {
		t.Fatalf("LookupVendor on a short OUI prefix = %q, want ASUS", got)
	}
}

func TestOUITableHasACuratedBreadth(t *testing.T) {
	if len(ouiVendors) < 450 {
		t.Fatalf("the curated OUI table is too small: %d entries", len(ouiVendors))
	}
	if len(ouiVendors) > 650 {
		t.Fatalf("the curated OUI table is unexpectedly large: %d entries", len(ouiVendors))
	}
	for prefix := range ouiVendors {
		if IsRandomizedMAC(prefix) {
			t.Fatalf("OUI %s has the locally administered bit set", prefix)
		}
	}
}
