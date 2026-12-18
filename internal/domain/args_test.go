package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeArgsCanonical(t *testing.T) {
	got, err := NormalizeArgs(ActionServiceHealth, map[string]any{
		"service":   "  demo-agent  ",
		"device_id": "dev-demo-1",
	})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	want := `{"device_id":"dev-demo-1","service":"demo-agent"}`
	if got != want {
		t.Fatalf("normalized = %s, want %s", got, want)
	}
}

// Every tool schema declares additionalProperties false, so an unknown key
// must be refused instead of being silently dropped. The arbitrary key name
// is never echoed into the error text.
func TestNormalizeArgsRejectsUnknownKey(t *testing.T) {
	cases := []struct {
		action Action
		args   map[string]any
		key    string
	}{
		{ActionServiceHealth, map[string]any{"device_id": "dev-1", "service": "demo-agent", "secret_field_xyz": "x"}, "secret_field_xyz"},
		{ActionDiskUsage, map[string]any{"device_id": "dev-1", "sudo": "true"}, "sudo"},
		{ActionDevicesList, map[string]any{"device_id": "dev-1"}, "device_id"},
		{ActionDeviceProfile, map[string]any{"device_id": "dev-1", "mount": "/var"}, "mount"},
	}
	for _, tc := range cases {
		_, err := NormalizeArgs(tc.action, tc.args)
		var argErr *ArgError
		if !errors.As(err, &argErr) {
			t.Fatalf("%s: an unknown key must be rejected with an *ArgError, got %v", tc.action, err)
		}
		if argErr.Field != "" {
			t.Fatalf("%s: the rejected key must not be echoed, got field %q", tc.action, argErr.Field)
		}
		if argErr.Reason != "unknown argument field is not allowed" {
			t.Fatalf("%s: unexpected reason %q", tc.action, argErr.Reason)
		}
		if err.Error() != argErr.Reason || containsAny(err.Error(), tc.key) {
			t.Fatalf("%s: the error text must not echo %q: %q", tc.action, tc.key, err.Error())
		}
	}
}

func containsAny(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

func TestNormalizeArgsUnknownKeyErrorIsDeterministic(t *testing.T) {
	args := map[string]any{"device_id": "dev-1", "zeta": "1", "alpha": "2"}
	for i := 0; i < 20; i++ {
		_, err := NormalizeArgs(ActionDeviceProfile, args)
		var argErr *ArgError
		if !errors.As(err, &argErr) || argErr.Field != "" ||
			err.Error() != "unknown argument field is not allowed" {
			t.Fatalf("a fixed error reason is required, got %v", err)
		}
	}
}

func TestNormalizeArgsEmpty(t *testing.T) {
	got, err := NormalizeArgs(ActionDevicesList, nil)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if got != "{}" {
		t.Fatalf("normalized = %s, want {}", got)
	}
}

func TestNormalizeArgsRequired(t *testing.T) {
	if _, err := NormalizeArgs(ActionDiskUsage, map[string]any{}); err == nil {
		t.Fatal("device_id must be required")
	}
	if _, err := NormalizeArgs(ActionServiceHealth, map[string]any{"device_id": "dev-1"}); err == nil {
		t.Fatal("service must be required")
	}
}

func TestNormalizeArgsRejectsNonString(t *testing.T) {
	if _, err := NormalizeArgs(ActionDiskUsage, map[string]any{"device_id": 42}); err == nil {
		t.Fatal("non-string argument must be rejected")
	}
}

func TestNormalizeArgsUnknownAction(t *testing.T) {
	if _, err := NormalizeArgs(Action("reboot"), map[string]any{}); err == nil {
		t.Fatal("unknown action must be rejected")
	}
}

func TestNormalizeArgsIsStable(t *testing.T) {
	a, err := NormalizeArgs(ActionDiskUsage, map[string]any{"device_id": "dev-1", "mount": "/var"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	b, err := NormalizeArgs(ActionDiskUsage, map[string]any{"mount": "/var", "device_id": "dev-1"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if a != b {
		t.Fatalf("normalization must be order independent: %s != %s", a, b)
	}
}

func TestSortedKeys(t *testing.T) {
	got := SortedKeys(map[string]string{"b": "", "a": "", "c": ""})
	if len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("unexpected order %v", got)
	}
}

func TestAllowedArgs(t *testing.T) {
	if got := AllowedArgs(ActionServiceHealth); len(got) != 3 {
		t.Fatalf("unexpected allowed args %v", got)
	}
	if got := AllowedArgs(ActionDevicesList); len(got) != 0 {
		t.Fatalf("devices_list takes no arguments, got %v", got)
	}
}
