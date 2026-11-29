package skadnetwork_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/whisk/skadnetwork"
)

func intPtr(v int) *int          { return &v }
func int64Ptr(v int64) *int64    { return &v }
func stringPtr(v string) *string { return &v }

func TestImpressionSignAndVerifyAllVersions(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := skadnetwork.PublicKeyFromECDSA(&otherPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		imp          *skadnetwork.Impression
		wantSignable string
	}{
		{
			name: "v2.1 StoreKit-rendered",
			imp: &skadnetwork.Impression{
				Version:      "2.1",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(42),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:  int64Ptr(1234567891),
				Timestamp:    1594406341000,
			},
			wantSignable: "2.1\u2063example123.skadnetwork\u206342\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u20631234567891\u20631594406341000",
		},
		{
			name: "v2.2 view-through",
			imp: &skadnetwork.Impression{
				Version:      "2.2",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(100),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e29",
				SourceAppID:  int64Ptr(0),
				FidelityType: intPtr(skadnetwork.FidelityViewThrough),
				Timestamp:    1594406342000,
			},
			wantSignable: "2.2\u2063example123.skadnetwork\u2063100\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e29\u20630\u20630\u20631594406342000",
		},
		{
			name: "v3.0 StoreKit-rendered",
			imp: &skadnetwork.Impression{
				Version:      "3.0",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(1),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
				SourceAppID:  int64Ptr(1234567891),
				FidelityType: intPtr(skadnetwork.FidelityStoreKitRendered),
				Timestamp:    1594406343000,
			},
			wantSignable: "3.0\u2063example123.skadnetwork\u20631\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e30\u20631234567891\u20631\u20631594406343000",
		},
		{
			name: "v4.0 StoreKit-rendered in-app",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "com.example",
				SourceIdentifier: stringPtr("0042"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e31",
				SourceAppID:      int64Ptr(1234567891),
				FidelityType:     intPtr(skadnetwork.FidelityStoreKitRendered),
				Timestamp:        1672531199000,
			},
			wantSignable: "4.0\u2063com.example\u20630042\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e31\u20631234567891\u20631\u20631672531199000",
		},
		{
			name: "v4.0 view-through in-app",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "com.example",
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e32",
				SourceAppID:      int64Ptr(0),
				FidelityType:     intPtr(skadnetwork.FidelityViewThrough),
				Timestamp:        1672531199000,
			},
			wantSignable: "4.0\u2063com.example\u20635239\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e32\u20630\u20630\u20631672531199000",
		},
		{
			name: "v4.0 attributable web ad",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "com.example",
				SourceIdentifier: stringPtr("7"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e33",
				SourceDomain:     stringPtr("example.com"),
				FidelityType:     intPtr(skadnetwork.FidelityStoreKitRendered),
				Timestamp:        1672531199000,
			},
			wantSignable: "4.0\u2063com.example\u20637\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e33\u2063example.com\u20631\u20631672531199000",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.imp.SignableString(); got != tc.wantSignable {
				t.Fatalf("SignableString() = %q, want %q", got, tc.wantSignable)
			}

			sig, err := signer.Sign(tc.imp)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			// Verify independently with stdlib crypto/ecdsa over wantSignable.
			der, err := base64.StdEncoding.DecodeString(sig)
			if err != nil {
				t.Fatalf("base64 decode failed: %v", err)
			}
			digest := sha256.Sum256([]byte(tc.wantSignable))
			if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], der) {
				t.Fatal("stdlib ecdsa.VerifyASN1 rejected generated signature")
			}

			if err := signer.Verify(tc.imp, sig); err != nil {
				t.Fatalf("signer.Verify failed: %v", err)
			}
			if err := skadnetwork.VerifyImpression(tc.imp, sig, signer.PublicKey()); err != nil {
				t.Fatalf("VerifyImpression failed: %v", err)
			}

			// Wrong public key must fail with ErrInvalidSignature.
			if err := skadnetwork.VerifyImpression(tc.imp, sig, otherPub); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature with wrong key, got %v", err)
			}
		})
	}
}

func TestImpressionValidationErrors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		imp       *skadnetwork.Impression
		wantErr   error
		wantField string
	}{
		{
			name:    "nil impression",
			imp:     nil,
			wantErr: skadnetwork.ErrSchemaViolation,
		},
		{
			name:      "missing version",
			imp:       &skadnetwork.Impression{},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "version",
		},
		{
			name:      "unsupported version 2.0",
			imp:       &skadnetwork.Impression{Version: "2.0"},
			wantErr:   skadnetwork.ErrUnsupportedVersion,
			wantField: "version",
		},
		{
			name:      "unsupported version 1.0",
			imp:       &skadnetwork.Impression{Version: "1.0"},
			wantErr:   skadnetwork.ErrUnsupportedVersion,
			wantField: "version",
		},
		{
			name:      "unsupported version 5.0",
			imp:       &skadnetwork.Impression{Version: "5.0"},
			wantErr:   skadnetwork.ErrUnsupportedVersion,
			wantField: "version",
		},
		{
			name: "uppercase ad-network-id rejected",
			imp: &skadnetwork.Impression{
				Version:      "2.1",
				AdNetworkID:  "Example123.skadnetwork",
				CampaignID:   intPtr(42),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:  int64Ptr(123),
				Timestamp:    1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "ad-network-id",
		},
		{
			name: "uppercase nonce UUID rejected",
			imp: &skadnetwork.Impression{
				Version:      "2.1",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(42),
				ITunesItemID: 525463029,
				Nonce:        "6AAFB7A5-0170-41B5-BBE4-FE71DEDF1E28",
				SourceAppID:  int64Ptr(123),
				Timestamp:    1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "nonce",
		},
		{
			name: "v2.1 forbids fidelity-type",
			imp: &skadnetwork.Impression{
				Version:      "2.1",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(42),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:  int64Ptr(123),
				FidelityType: intPtr(1),
				Timestamp:    1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "fidelity-type",
		},
		{
			name: "v3.0 missing fidelity-type",
			imp: &skadnetwork.Impression{
				Version:      "3.0",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(42),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:  int64Ptr(123),
				Timestamp:    1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "fidelity-type",
		},
		{
			name: "v3.0 campaign-id out of range",
			imp: &skadnetwork.Impression{
				Version:      "3.0",
				AdNetworkID:  "example123.skadnetwork",
				CampaignID:   intPtr(101),
				ITunesItemID: 525463029,
				Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:  int64Ptr(123),
				FidelityType: intPtr(1),
				Timestamp:    1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "campaign-id",
		},
		{
			name: "v4.0 forbids campaign-id",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				CampaignID:       intPtr(42),
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:      int64Ptr(123),
				FidelityType:     intPtr(1),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "campaign-id",
		},
		{
			name: "v4.0 source-identifier 5 digits invalid",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				SourceIdentifier: stringPtr("12345"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:      int64Ptr(123),
				FidelityType:     intPtr(1),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "source-identifier",
		},
		{
			name: "v4.0 missing both source-app-id and source-domain",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				FidelityType:     intPtr(1),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "source-app-id",
		},
		{
			name: "v4.0 both source-app-id and source-domain set",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceAppID:      int64Ptr(123),
				SourceDomain:     stringPtr("example.com"),
				FidelityType:     intPtr(1),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "source-domain",
		},
		{
			name: "v4.0 web ad with fidelity-type 0 invalid",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceDomain:     stringPtr("example.com"),
				FidelityType:     intPtr(0),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "fidelity-type",
		},
		{
			name: "v4.0 uppercase source-domain rejected",
			imp: &skadnetwork.Impression{
				Version:          "4.0",
				AdNetworkID:      "example123.skadnetwork",
				SourceIdentifier: stringPtr("5239"),
				ITunesItemID:     525463029,
				Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
				SourceDomain:     stringPtr("Example.com"),
				FidelityType:     intPtr(1),
				Timestamp:        1594406341000,
			},
			wantErr:   skadnetwork.ErrSchemaViolation,
			wantField: "source-domain",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := signer.Sign(tc.imp)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Sign() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantField != "" {
				var valErr *skadnetwork.ValidationError
				if !errors.As(err, &valErr) {
					t.Fatalf("expected *ValidationError, got %T", err)
				}
				found := false
				for _, issue := range valErr.Issues {
					if issue.Field == tc.wantField {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected issue on field %q, got %v", tc.wantField, valErr.Issues)
				}
			}
		})
	}
}

func TestParseImpressionAndReader(t *testing.T) {
	validJSON := `{
		"version": "4.0",
		"ad-network-id": "example123.skadnetwork",
		"source-identifier": "5239",
		"itunes-item-id": 9007199254740993,
		"nonce": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"source-domain": "example.com",
		"fidelity-type": 1,
		"timestamp": 1672531199000
	}`

	imp, err := skadnetwork.ParseImpressionString(validJSON)
	if err != nil {
		t.Fatalf("ParseImpressionString failed: %v", err)
	}
	if imp.ITunesItemID != 9007199254740993 || imp.SourceDomain == nil || *imp.SourceDomain != "example.com" {
		t.Fatalf("unexpected parsed impression: %+v", imp)
	}

	impFromReader, err := skadnetwork.ParseImpressionReader(bytes.NewReader([]byte(validJSON)))
	if err != nil || impFromReader.Version != "4.0" {
		t.Fatalf("ParseImpressionReader failed: %v", err)
	}

	// Unknown field, v2.0, malformed JSON, oversized reader, nil reader.
	if _, err := skadnetwork.ParseImpressionString(`{"version":"2.0"}`); !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion for 2.0, got %v", err)
	}
	if _, err := skadnetwork.ParseImpressionString(`{"version":"4.0","extra":1}`); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for unknown field, got %v", err)
	}
	if _, err := skadnetwork.ParseImpressionReader(nil); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for nil reader, got %v", err)
	}
	huge := strings.NewReader(`{"version":"4.0","pad":"` + strings.Repeat("a", 70*1024) + `"}`)
	if _, err := skadnetwork.ParseImpressionReader(huge); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for oversized reader, got %v", err)
	}
}

func TestVerifyImpressionEdgeCases(t *testing.T) {
	imp := &skadnetwork.Impression{
		Version:      "2.1",
		AdNetworkID:  "example123.skadnetwork",
		CampaignID:   intPtr(42),
		ITunesItemID: 525463029,
		Nonce:        "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		SourceAppID:  int64Ptr(1234567891),
		Timestamp:    1594406341000,
	}

	p192Pub, err := skadnetwork.ApplePublicKey("2.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := skadnetwork.VerifyImpression(imp, "MEUCIQ==", p192Pub); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for P-192 key, got %v", err)
	}

	p256Pub, err := skadnetwork.ApplePublicKey("4.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := skadnetwork.VerifyImpression(imp, "!!!not-base64!!!", p256Pub); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bad base64, got %v", err)
	}

	if _, err := skadnetwork.NewSigner(nil); err == nil {
		t.Fatal("expected NewSigner(nil) to fail")
	}
}

func TestConcurrentSignAndVerify(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	imp := &skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: stringPtr("5239"),
		ITunesItemID:     525463029,
		Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		SourceDomain:     stringPtr("example.com"),
		FidelityType:     intPtr(1),
		Timestamp:        1672531199000,
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sig, err := signer.Sign(imp)
				if err != nil {
					t.Errorf("concurrent Sign failed: %v", err)
					return
				}
				if err := signer.Verify(imp, sig); err != nil {
					t.Errorf("concurrent Verify failed: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkSign(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		b.Fatal(err)
	}
	imp := &skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: stringPtr("5239"),
		ITunesItemID:     525463029,
		Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		SourceDomain:     stringPtr("example.com"),
		FidelityType:     intPtr(1),
		Timestamp:        1672531199000,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := signer.Sign(imp); err != nil {
			b.Fatal(err)
		}
	}
}
