package impressionjson_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/whisk/skadnetwork"
	"github.com/whisk/skadnetwork/internal/impressionjson"
)

func TestParseAndReader(t *testing.T) {
	validJSON := `{
		"version": "4.0",
		"ad_network_id": "example123.skadnetwork",
		"source_identifier": "5239",
		"itunes_item_id": 9007199254740993,
		"nonce": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"source_domain": "example.com",
		"fidelity_type": 1,
		"timestamp": 1672531199000
	}`

	imp, err := impressionjson.ParseString(validJSON)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	if imp.ITunesItemID != 9007199254740993 || imp.SourceDomain == nil || *imp.SourceDomain != "example.com" {
		t.Fatalf("unexpected parsed impression: %+v", imp)
	}

	impFromReader, err := impressionjson.ParseReader(bytes.NewReader([]byte(validJSON)))
	if err != nil || impFromReader.Version != "4.0" {
		t.Fatalf("ParseReader failed: %v", err)
	}

	if _, err := impressionjson.ParseString(`{"version":"2.0"}`); !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion for 2.0, got %v", err)
	}
	if _, err := impressionjson.ParseString(`{"version":"4.0","extra":1}`); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for unknown field, got %v", err)
	}
	if _, err := impressionjson.ParseReader(nil); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for nil reader, got %v", err)
	}
	huge := strings.NewReader(`{"version":"4.0","pad":"` + strings.Repeat("a", 70*1024) + `"}`)
	if _, err := impressionjson.ParseReader(huge); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for oversized reader, got %v", err)
	}

	for _, name := range []string{"example123-4.0.json", "example.com-4.0-webad.json"} {
		data, err := os.ReadFile("../../testdata/impressions/" + name)
		if err != nil {
			t.Fatalf("failed to read testdata/impressions/%s: %v", name, err)
		}
		if _, err := impressionjson.Parse(data); err != nil {
			t.Fatalf("Parse(%s) failed: %v", name, err)
		}
	}
}
