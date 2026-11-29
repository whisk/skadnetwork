package wasm_test

import (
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

	impJSON := `{
		"version": "4.0",
		"ad-network-id": "example123.skadnetwork",
		"source-identifier": "5239",
		"itunes-item-id": 525463029,
		"nonce": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"source-domain": "ads.example.com",
		"fidelity-type": 1,
		"timestamp": 1672531199000
	}`

	signed := wasm.SignImpression(wasm.SignImpressionRequest{
		Payload:    impJSON,
		PrivateKey: kp.PrivateKeyPEM,
	})
	if !signed.Valid || signed.Signature == "" || len(signed.SignableParts) != 8 {
		t.Fatalf("SignImpression failed: %+v", signed)
	}

	verified := wasm.VerifyImpression(wasm.VerifyImpressionRequest{
		Payload:   impJSON,
		Signature: signed.Signature,
		PublicKey: kp.PublicKeyBase64,
	})
	if !verified.Valid {
		t.Fatalf("VerifyImpression failed: %+v", verified)
	}

	// Tampered signature must fail while keeping SignableString populated.
	otherKP := wasm.GenerateKeypair()
	wrongKey := wasm.VerifyImpression(wasm.VerifyImpressionRequest{
		Payload:   impJSON,
		Signature: signed.Signature,
		PublicKey: otherKP.PublicKeyPEM,
	})
	if wrongKey.Valid || wrongKey.ErrorKind != "invalid_signature" || wrongKey.SignableString == "" {
		t.Fatalf("expected invalid_signature with SignableString, got %+v", wrongKey)
	}

	// Schema violation (uppercase nonce) must report schema_violation.
	badImp := `{
		"version": "4.0",
		"ad-network-id": "example123.skadnetwork",
		"source-identifier": "5239",
		"itunes-item-id": 525463029,
		"nonce": "6AAFB7A5-0170-41B5-BBE4-FE71DEDF1E30",
		"source-domain": "ads.example.com",
		"fidelity-type": 1,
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
