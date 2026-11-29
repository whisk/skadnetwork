package wasm_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/whisk/skadnetwork/internal/wasm"
)

func TestValidateBridge(t *testing.T) {
	valid40, err := os.ReadFile("../../testdata/com.example-4.0.json")
	if err != nil {
		t.Fatal(err)
	}

	resp := wasm.Validate(wasm.ValidateRequest{
		Payload: string(valid40),
	})
	if !resp.Valid {
		t.Fatalf("expected valid postback, got %+v", resp)
	}
	if resp.Postback == nil || resp.Postback.Version != "4.0" {
		t.Fatalf("unexpected postback: %+v", resp.Postback)
	}
	if resp.SignableString == "" || len(resp.SignableParts) != 10 {
		t.Fatalf("unexpected signable output: %q (%d parts)", resp.SignableString, len(resp.SignableParts))
	}

	// Bad signature must still expose SignableString for debugging.
	badSig, err := os.ReadFile("../../testdata/invalid/bad-signature.json")
	if err != nil {
		t.Fatal(err)
	}
	badResp := wasm.Validate(wasm.ValidateRequest{
		Payload: string(badSig),
	})
	if badResp.Valid || badResp.ErrorKind != "invalid_signature" {
		t.Fatalf("expected invalid_signature, got %+v", badResp)
	}
	if badResp.SignableString == "" {
		t.Fatal("expected SignableString to be populated when only signature fails")
	}

	// Custom invalid public key returns invalid_public_key.
	keyResp := wasm.Validate(wasm.ValidateRequest{
		Payload:   string(valid40),
		PublicKey: "not-a-key",
	})
	if keyResp.Valid || keyResp.ErrorKind != "invalid_public_key" {
		t.Fatalf("expected invalid_public_key, got %+v", keyResp)
	}
}

func TestSignTestPostbackRoundTrip(t *testing.T) {
	draft := `{
		"version": "4.0",
		"ad-network-id": "example.skadnetwork",
		"source-identifier": "4201",
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"redownload": false,
		"source-domain": "ads.example.com",
		"fidelity-type": 1,
		"did-win": true,
		"conversion-value": 19,
		"postback-sequence-index": 0,
		"custom-field": "kept-in-permissive"
	}`

	signed := wasm.SignTestPostback(draft, true)
	if !signed.OK {
		t.Fatalf("SignTestPostback failed: %+v", signed)
	}

	verified := wasm.Validate(wasm.ValidateRequest{
		Payload:    signed.SignedPayload,
		Permissive: true,
		PublicKey:  signed.PublicKeyPEM,
	})
	if !verified.Valid || !verified.UsingCustomKey {
		t.Fatalf("expected signed test postback to validate, got %+v", verified)
	}
	if string(verified.Extra["custom-field"]) != `"kept-in-permissive"` {
		t.Fatalf("expected custom-field in Extra, got %+v", verified.Extra)
	}
}

func TestSignAndVerifyImpressionRoundTrip(t *testing.T) {
	kp := wasm.GenerateKeypair()
	if !kp.OK || kp.PrivateKeyPEM == "" || kp.PublicKeyPEM == "" || kp.PublicKeyBase64 == "" {
		t.Fatalf("GenerateKeypair failed: %+v", kp)
	}

	impJSON, err := os.ReadFile("../../testdata/impressions/example.com-4.0-webad.json")
	if err != nil {
		t.Fatal(err)
	}

	signed := wasm.SignImpression(wasm.SignImpressionRequest{
		Payload:    string(impJSON),
		PrivateKey: kp.PrivateKeyPEM,
	})
	if !signed.Valid || signed.Signature == "" || signed.WebAdResponse == nil || len(signed.SignableParts) != 8 {
		t.Fatalf("SignImpression(webad) failed: %+v", signed)
	}

	verified := wasm.VerifyImpression(wasm.VerifyImpressionRequest{
		Payload:   string(impJSON),
		Signature: signed.Signature,
		PublicKey: kp.PublicKeyBase64,
	})
	if !verified.Valid {
		t.Fatalf("VerifyImpression failed: %+v", verified)
	}

	// Tampered signature must fail while keeping SignableString populated.
	otherKP := wasm.GenerateKeypair()
	wrongKey := wasm.VerifyImpression(wasm.VerifyImpressionRequest{
		Payload:   string(impJSON),
		Signature: signed.Signature,
		PublicKey: otherKP.PublicKeyPEM,
	})
	if wrongKey.Valid || wrongKey.ErrorKind != "invalid_signature" || wrongKey.SignableString == "" {
		t.Fatalf("expected invalid_signature with SignableString, got %+v", wrongKey)
	}

	// Schema violation (uppercase nonce) must report schema_violation.
	badImp := `{
		"version": "4.0",
		"ad_network_id": "example123.skadnetwork",
		"source_identifier": "5239",
		"itunes_item_id": 525463029,
		"nonce": "6AAFB7A5-0170-41B5-BBE4-FE71DEDF1E30",
		"source_domain": "example.com",
		"fidelity_type": 1,
		"timestamp": 1672531199000
	}`
	badRes := wasm.SignImpression(wasm.SignImpressionRequest{
		Payload:    badImp,
		PrivateKey: kp.PrivateKeyPEM,
	})
	if badRes.Valid || badRes.ErrorKind != "schema_violation" || len(badRes.Issues) == 0 {
		t.Fatalf("expected schema_violation for uppercase nonce, got %+v", badRes)
	}
}

func TestWebAdRequestSignAndVerifyRoundTrip(t *testing.T) {
	kp := wasm.GenerateKeypair()
	if !kp.OK {
		t.Fatalf("GenerateKeypair failed: %+v", kp)
	}

	reqJSON, err := os.ReadFile("../../testdata/impressions/example.com-4.0-request.json")
	if err != nil {
		t.Fatal(err)
	}

	signed := wasm.SignWebAd(wasm.SignWebAdRequest{
		RequestPayload:   string(reqJSON),
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: "3120",
		ITunesItemID:     525463029,
		Timestamp:        1676057605705,
		PrivateKey:       kp.PrivateKeyPEM,
	})
	if !signed.Valid || signed.WebAdResponse == nil || signed.DecodedNonce == "" {
		t.Fatalf("SignWebAd failed: %+v", signed)
	}
	if signed.WebAdResponse.SourceIdentifier != 3120 {
		t.Fatalf("got source_identifier %d, want 3120", signed.WebAdResponse.SourceIdentifier)
	}

	respBytes, err := json.Marshal(signed.WebAdResponse)
	if err != nil {
		t.Fatal(err)
	}

	verified := wasm.VerifyWebAd(wasm.VerifyWebAdRequest{
		Payload:   string(respBytes),
		PublicKey: kp.PublicKeyBase64,
	})
	if !verified.Valid {
		t.Fatalf("VerifyWebAd failed: %+v", verified)
	}

	// Leading-zero source_identifier must fail SignWebAd schema validation.
	leadingZero := wasm.SignWebAd(wasm.SignWebAdRequest{
		RequestPayload:   string(reqJSON),
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: "0042",
		ITunesItemID:     525463029,
		Timestamp:        1676057605705,
		PrivateKey:       kp.PrivateKeyPEM,
	})
	if leadingZero.Valid || leadingZero.ErrorKind != "schema_violation" {
		t.Fatalf("expected schema_violation for leading-zero source_identifier, got %+v", leadingZero)
	}
}
