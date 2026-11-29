package skadnetwork_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/whisk/skadnetwork"
)

func TestWebAdNonceRoundTripAppleVector(t *testing.T) {
	// Official Apple SKAdNetwork for Web Ads documentation example:
	// source_nonce "t8naKxXHTzuTJhNfljADPQ" <-> UUID "b7c9da2b-15c7-4f3b-9326-135f9630033d".
	const (
		appleSourceNonce = "t8naKxXHTzuTJhNfljADPQ"
		appleUUID        = "b7c9da2b-15c7-4f3b-9326-135f9630033d"
	)

	gotUUID, err := skadnetwork.DecodeWebAdNonce(appleSourceNonce)
	if err != nil {
		t.Fatalf("DecodeWebAdNonce(%q) failed: %v", appleSourceNonce, err)
	}
	if gotUUID != appleUUID {
		t.Fatalf("DecodeWebAdNonce = %q, want %q", gotUUID, appleUUID)
	}

	// Padded base64url must also decode to the same UUID.
	gotPadded, err := skadnetwork.DecodeWebAdNonce(appleSourceNonce + "==")
	if err != nil || gotPadded != appleUUID {
		t.Fatalf("DecodeWebAdNonce(padded) = (%q, %v), want (%q, nil)", gotPadded, err, appleUUID)
	}

	encoded, err := skadnetwork.EncodeWebAdNonce(appleUUID)
	if err != nil {
		t.Fatalf("EncodeWebAdNonce(%q) failed: %v", appleUUID, err)
	}
	if encoded != appleSourceNonce {
		t.Fatalf("EncodeWebAdNonce = %q, want %q", encoded, appleSourceNonce)
	}

	for _, bad := range []string{"", "!!!", "AAAA", "t8naKxXHTzuTJhNfljADPQAA"} {
		if _, err := skadnetwork.DecodeWebAdNonce(bad); err == nil {
			t.Errorf("expected DecodeWebAdNonce(%q) to fail", bad)
		}
	}
	if _, err := skadnetwork.EncodeWebAdNonce("not-a-uuid"); err == nil {
		t.Error("expected EncodeWebAdNonce to fail on invalid UUID")
	}
}

func TestWebAdRequestSignResponseAndVerify(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	reqBytes, err := os.ReadFile("testdata/impressions/example.com-4.0-request.json")
	if err != nil {
		t.Fatalf("failed to read testdata/impressions/example.com-4.0-request.json: %v", err)
	}

	req, err := skadnetwork.ParseWebAdRequestReader(bytes.NewReader(reqBytes))
	if err != nil {
		t.Fatalf("ParseWebAdRequestReader failed: %v", err)
	}
	if req.SourceEngagementType != skadnetwork.WebAdEngagementClickToAppStore {
		t.Fatalf("unexpected engagement type: %q", req.SourceEngagementType)
	}
	if req.Nonce != "b7c9da2b-15c7-4f3b-9326-135f9630033d" {
		t.Fatalf("unexpected decoded req.Nonce: %q", req.Nonce)
	}

	// SignWebAd defaults FidelityType to 1 without mutating caller's Impression.
	sourceID := "3120"
	imp := &skadnetwork.Impression{
		Version:          req.Version,
		AdNetworkID:      "com.apple.test-1",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            req.Nonce,
		SourceDomain:     &req.SourceDomain,
		Timestamp:        1676057605705,
	}

	resp, err := signer.SignWebAd(imp)
	if err != nil {
		t.Fatalf("SignWebAd failed: %v", err)
	}
	if imp.FidelityType != nil {
		t.Fatal("SignWebAd mutated caller's Impression.FidelityType")
	}

	// Marshal to JSON and verify exact Apple AdImpressionResponse wire schema.
	wireBytes, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("json.Marshal(WebAdResponse) failed: %v", err)
	}

	var wireMap map[string]any
	if err := json.Unmarshal(wireBytes, &wireMap); err != nil {
		t.Fatalf("failed to unmarshal wire JSON: %v", err)
	}
	if _, hasFidelity := wireMap["fidelity_type"]; hasFidelity {
		t.Fatalf("AdImpressionResponse JSON must not contain fidelity_type: %s", wireBytes)
	}
	if _, hasKebab := wireMap["ad-network-id"]; hasKebab {
		t.Fatalf("AdImpressionResponse JSON must use snake_case: %s", wireBytes)
	}
	if gotSID, ok := wireMap["source_identifier"].(float64); !ok || gotSID != 3120 {
		t.Fatalf("expected integer source_identifier=3120, got %#v (%s)", wireMap["source_identifier"], wireBytes)
	}

	// Parse back from wire JSON and verify signature.
	parsedResp, err := skadnetwork.ParseWebAdResponseReader(bytes.NewReader(wireBytes))
	if err != nil {
		t.Fatalf("ParseWebAdResponseReader failed: %v", err)
	}
	if err := signer.VerifyWebAd(parsedResp); err != nil {
		t.Fatalf("VerifyWebAd failed: %v", err)
	}
	if err := skadnetwork.VerifyWebAdResponse(parsedResp, signer.PublicKey()); err != nil {
		t.Fatalf("VerifyWebAdResponse failed: %v", err)
	}
	if err := signer.Verify(parsedResp.Impression(), parsedResp.Signature); err != nil {
		t.Fatalf("signer.Verify(resp.Impression(), resp.Signature) failed: %v", err)
	}

	// Verify with wrong key fails with ErrInvalidSignature.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPub, _ := skadnetwork.PublicKeyFromECDSA(&otherPriv.PublicKey)
	if err := skadnetwork.VerifyWebAdResponse(parsedResp, otherPub); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong key, got %v", err)
	}
}

func TestWebAdHTTPHandlerEndToEnd(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := skadnetwork.ParseWebAdRequestReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sourceID := "0"
		resp, err := signer.SignWebAd(&skadnetwork.Impression{
			Version:          req.Version,
			AdNetworkID:      "example123.skadnetwork",
			SourceIdentifier: &sourceID,
			ITunesItemID:     525463029,
			Nonce:            req.Nonce,
			SourceDomain:     &req.SourceDomain,
			Timestamp:        1676057605705,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	req := httptest.NewRequest(http.MethodPost, "/.well-known/skadnetwork/get-signed-payload", strings.NewReader(`{
		"version": "4.0",
		"source_domain": "example.com",
		"source_engagement_type": "click_to_App_Store",
		"source_nonce": "t8naKxXHTzuTJhNfljADPQ"
	}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	parsed, err := skadnetwork.ParseWebAdResponse(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseWebAdResponse failed: %v", err)
	}
	if err := signer.VerifyWebAd(parsed); err != nil {
		t.Fatalf("VerifyWebAd failed: %v", err)
	}
}

func TestWebAdErrors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}

	// Leading zeros in source_identifier must be rejected by SignWebAd so signature matches JSON int.
	leadingZero := "0042"
	domain := "example.com"
	if _, err := signer.SignWebAd(&skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: &leadingZero,
		ITunesItemID:     525463029,
		Nonce:            "b7c9da2b-15c7-4f3b-9326-135f9630033d",
		SourceDomain:     &domain,
		Timestamp:        1676057605705,
	}); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for leading-zero source_identifier, got %v", err)
	}

	// Missing source_domain in SignWebAd must flag source_domain without a contradictory source_app_id issue.
	sourceID := "5239"
	_, missingDomErr := signer.SignWebAd(&skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            "b7c9da2b-15c7-4f3b-9326-135f9630033d",
		Timestamp:        1676057605705,
	})
	var valErr *skadnetwork.ValidationError
	if !errors.As(missingDomErr, &valErr) || len(valErr.Issues) != 1 || valErr.Issues[0].Field != "source_domain" {
		t.Fatalf("expected single source_domain issue when missing source_domain, got %v", missingDomErr)
	}

	// In-app view-through impression (SourceAppID + FidelityType=0) in SignWebAd must flag source_app_id, source_domain, and fidelity_type.
	appID := int64(123456)
	viewThrough := skadnetwork.FidelityViewThrough
	_, inAppErr := signer.SignWebAd(&skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            "b7c9da2b-15c7-4f3b-9326-135f9630033d",
		SourceAppID:      &appID,
		FidelityType:     &viewThrough,
		Timestamp:        1676057605705,
	})
	if !errors.As(inAppErr, &valErr) {
		t.Fatalf("expected *ValidationError for in-app impression in SignWebAd, got %v", inAppErr)
	}
	gotFields := map[string]bool{}
	for _, iss := range valErr.Issues {
		gotFields[iss.Field] = true
	}
	for _, wantField := range []string{"source_app_id", "source_domain", "fidelity_type"} {
		if !gotFields[wantField] {
			t.Fatalf("expected issue on %q in SignWebAd, got %v", wantField, valErr.Issues)
		}
	}

	// Version 3.0 must return ErrUnsupportedVersion in SignWebAd, ParseWebAdRequest, and ParseWebAdResponse.
	if _, err := signer.SignWebAd(&skadnetwork.Impression{Version: "3.0"}); !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion in SignWebAd, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdRequestString(`{"version":"3.0"}`); !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion in ParseWebAdRequest, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdResponseString(`{"version":"3.0"}`); !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion in ParseWebAdResponse, got %v", err)
	}

	// Unknown field, bad JSON, nil reader, oversized reader.
	if _, err := skadnetwork.ParseWebAdRequestString(`{"version":"4.0","extra":1}`); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for unknown request field, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdResponseString(`{"version":"4.0","fidelity_type":1}`); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for fidelity_type in response, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdRequestReader(nil); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for nil request reader, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdResponseReader(nil); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for nil response reader, got %v", err)
	}
	huge := strings.Repeat("a", 70*1024)
	if _, err := skadnetwork.ParseWebAdRequestReader(strings.NewReader(`{"version":"4.0","pad":"` + huge + `"}`)); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for oversized request reader, got %v", err)
	}
	if _, err := skadnetwork.ParseWebAdResponseReader(strings.NewReader(`{"version":"4.0","pad":"` + huge + `"}`)); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for oversized response reader, got %v", err)
	}
}
