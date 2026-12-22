package discovery

import (
	"encoding/json"
	"os"
	"testing"
)

// Remove preclassified fields so the comparison exercises inference.
func TestSyntheticInference(t *testing.T) {
	var doc struct {
		Leads []struct {
			Role   string
			Lead   Lead
			Expect struct{ Kind, OS string }
		}
	}
	body, err := os.ReadFile("../../testdata/v0.2.0-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Leads) != 7 {
		t.Fatal("fixture count")
	}
	for _, sample := range doc.Leads {
		lead := sample.Lead
		lead.OSHint = ""
		lead.DeviceKind = ""
		family, kind := inferMetadata(lead)
		t.Logf("%s kind=%s os=%s (expected %s %s)", sample.Role, kind, family, sample.Expect.Kind, sample.Expect.OS)
		if kind != DeviceKindUnknown && kind != sample.Expect.Kind {
			t.Errorf("wrong type for %s", sample.Role)
		}
		if (sample.Role == "router" || sample.Role == "printer") && family == "windows" {
			t.Error("appliance misclassified")
		}
	}
}
