package skadnetwork_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/whisk/skadnetwork"
)

func ExampleValidate() {
	payload := []byte(`{
		"version": "4.0",
		"ad-network-id": "com.example",
		"source-identifier": "5239",
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"redownload": false,
		"source-domain": "example.com",
		"fidelity-type": 1,
		"did-win": true,
		"conversion-value": 63,
		"postback-sequence-index": 0,
		"attribution-signature": "MEUCIGRmSMrqedNu6uaHyhVcifs118R5z/AB6cvRaKrRRHWRAiEAv96ne3dKQ5kJpbsfk4eYiePmrZUU6sQmo+7zfP/1Bxo="
	}`)

	postback, err := skadnetwork.Validate(payload)
	if err != nil {
		fmt.Println("invalid:", err)
		return
	}

	fmt.Printf("version=%s network=%s app=%d cv=%d\n",
		postback.Version, postback.AdNetworkID, postback.AppID, *postback.ConversionValue)
	// Output:
	// version=4.0 network=com.example app=525463029 cv=63
}

func ExampleValidationError() {
	// Non-winning SKAdNetwork 3.0 postbacks must not carry a conversion-value,
	// and campaign-id must be between 1 and 100.
	payload := `{
		"version": "3.0",
		"ad-network-id": "example123.skadnetwork",
		"campaign-id": 0,
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		"redownload": false,
		"fidelity-type": 1,
		"did-win": false,
		"conversion-value": 20,
		"attribution-signature": "MEUCIQ=="
	}`

	_, err := skadnetwork.ValidateString(payload)
	fmt.Println("schema violation:", errors.Is(err, skadnetwork.ErrSchemaViolation))

	var valErr *skadnetwork.ValidationError
	if errors.As(err, &valErr) {
		for _, issue := range valErr.Issues {
			fmt.Println("-", issue)
		}
	}
	// Output:
	// schema violation: true
	// - campaign-id: must be between 1 and 100
	// - conversion-value: must not be present when did-win is false
}

func ExampleNewValidator_permissive() {
	validator := skadnetwork.NewValidator(
		skadnetwork.WithMode(skadnetwork.ModePermissive),
	)

	// Unknown fields are rejected in ModeStrict, or preserved in Postback.Extra in ModePermissive.
	payload := []byte(`{
		"version": "4.0",
		"ad-network-id": "com.example",
		"source-identifier": "5239",
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"redownload": false,
		"source-domain": "example.com",
		"fidelity-type": 1,
		"did-win": true,
		"conversion-value": 63,
		"postback-sequence-index": 0,
		"future-apple-field": "preview",
		"attribution-signature": "MEUCIGRmSMrqedNu6uaHyhVcifs118R5z/AB6cvRaKrRRHWRAiEAv96ne3dKQ5kJpbsfk4eYiePmrZUU6sQmo+7zfP/1Bxo="
	}`)

	postback, err := validator.Validate(payload)
	if err != nil {
		fmt.Println("invalid:", err)
		return
	}

	fmt.Printf("extra=%s\n", postback.Extra["future-apple-field"])
	// Output:
	// extra="preview"
}

func ExampleNewValidator_customPublicKey() {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	// Build a synthetic postback and sign its canonical SignableString in tests.
	draft := &skadnetwork.Postback{
		Version:       "2.1",
		AdNetworkID:   "example123.skadnetwork",
		AppID:         525463029,
		TransactionID: "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		Redownload:    false,
	}
	campaign := 42
	draft.CampaignID = &campaign

	digest := sha256.Sum256([]byte(draft.SignableString()))
	sig, err := ecdsa.SignASN1(rand.Reader, privKey, digest[:])
	if err != nil {
		panic(err)
	}
	draft.AttributionSignature = base64.StdEncoding.EncodeToString(sig)

	jsonBytes, _ := json.Marshal(draft)

	validator := skadnetwork.NewValidator(
		skadnetwork.WithECDSAPublicKey(&privKey.PublicKey),
	)
	postback, err := validator.Validate(jsonBytes)
	fmt.Println("valid:", err == nil, "campaign:", *postback.CampaignID)
	// Output:
	// valid: true campaign: 42
}

func ExampleValidator_ValidateReader() {
	validator := skadnetwork.NewValidator()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		postback, err := validator.ValidateReader(r.Body)
		if err != nil {
			// Acknowledge invalid postbacks with 200 OK so they are not retried.
			w.WriteHeader(http.StatusOK)
			return
		}
		fmt.Fprintf(w, "accepted %s", postback.TransactionID)
	})

	body := `{
		"version": "4.0",
		"ad-network-id": "com.example",
		"source-identifier": "5239",
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"redownload": false,
		"source-domain": "example.com",
		"fidelity-type": 1,
		"did-win": true,
		"conversion-value": 63,
		"postback-sequence-index": 0,
		"attribution-signature": "MEUCIGRmSMrqedNu6uaHyhVcifs118R5z/AB6cvRaKrRRHWRAiEAv96ne3dKQ5kJpbsfk4eYiePmrZUU6sQmo+7zfP/1Bxo="
	}`

	req := httptest.NewRequest(http.MethodPost, "/skadnetwork/postback", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	fmt.Println(rec.Code, rec.Body.String())
	// Output:
	// 200 accepted 6aafb7a5-0170-41b5-bbe4-fe71dedf1e30
}

func ExampleParsePublicKey() {
	// Parse a NIST P-192 (prime192v1) or NIST P-256 public key from Base64 SPKI DER or PEM.
	const p192Base64 = "MEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAEMyHD625uvsmGq4C43cQ9BnfN2xslVT5V1nOmAMP6qaRRUll3PB1JYmgSm+62sosG"

	pubKey, err := skadnetwork.ParsePublicKey(p192Base64)
	fmt.Println("parsed:", err == nil && pubKey != nil)
	// Output:
	// parsed: true
}

func ExamplePostback_SignableString() {
	campaign := 42
	p := &skadnetwork.Postback{
		Version:       "2.1",
		AdNetworkID:   "com.example",
		CampaignID:    &campaign,
		AppID:         525463029,
		TransactionID: "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		Redownload:    true,
	}

	// Apple joins signed parameters with U+2063 (INVISIBLE SEPARATOR).
	fmt.Printf("%q\n", p.SignableString())
	// Output:
	// "2.1\u2063com.example\u206342\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063true"
}

func ExampleSigner_Sign() {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(privKey)
	if err != nil {
		panic(err)
	}

	sourceID := "5239"
	sourceAppID := int64(1234567891)
	fidelity := skadnetwork.FidelityStoreKitRendered

	imp := &skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		SourceAppID:      &sourceAppID,
		FidelityType:     &fidelity,
		Timestamp:        1672531199000,
	}

	sig, err := signer.Sign(imp)
	if err != nil {
		panic(err)
	}

	fmt.Println("verified:", signer.Verify(imp, sig) == nil)
	// Output:
	// verified: true
}

func ExampleImpression_SignableString() {
	sourceID := "5239"
	domain := "example.com"
	fidelity := skadnetwork.FidelityStoreKitRendered

	imp := &skadnetwork.Impression{
		Version:          "4.0",
		AdNetworkID:      "com.example",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		SourceDomain:     &domain,
		FidelityType:     &fidelity,
		Timestamp:        1672531199000,
	}

	fmt.Printf("%q\n", imp.SignableString())
	// Output:
	// "4.0\u2063com.example\u20635239\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e30\u2063example.com\u20631\u20631672531199000"
}

func ExampleSigner_SignWebAd() {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(privKey)
	if err != nil {
		panic(err)
	}

	reqJSON := `{
		"version": "4.0",
		"source_domain": "example.com",
		"source_engagement_type": "click_to_App_Store",
		"source_nonce": "t8naKxXHTzuTJhNfljADPQ"
	}`
	req, err := skadnetwork.ParseWebAdRequestString(reqJSON)
	if err != nil {
		panic(err)
	}

	sourceID := "3120"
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
		panic(err)
	}

	fmt.Println("nonce:", resp.Nonce, "source_identifier:", resp.SourceIdentifier, "verified:", signer.VerifyWebAd(resp) == nil)
	// Output:
	// nonce: b7c9da2b-15c7-4f3b-9326-135f9630033d source_identifier: 3120 verified: true
}
