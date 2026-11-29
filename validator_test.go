package skadnetwork_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/whisk/skadnetwork"
)

func TestReferencePostbacks(t *testing.T) {
	files, err := filepath.Glob("testdata/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("failed to glob testdata/*.json: %v", err)
	}

	strict := skadnetwork.NewValidator()
	permissive := skadnetwork.NewValidator(skadnetwork.WithMode(skadnetwork.ModePermissive))

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("failed to read %s: %v", file, err)
			}

			p, err := strict.Validate(data)
			if err != nil {
				t.Fatalf("strict.Validate(%s) failed: %v", file, err)
			}
			if p == nil || p.Version == "" || p.TransactionID == "" || p.AppID <= 0 {
				t.Fatalf("unexpected parsed postback: %+v", p)
			}

			p2, err := permissive.Validate(data)
			if err != nil {
				t.Fatalf("permissive.Validate(%s) failed: %v", file, err)
			}
			if p2.Version != p.Version || p2.TransactionID != p.TransactionID {
				t.Fatalf("permissive mismatch: got %+v, want %+v", p2, p)
			}
		})
	}
}

func TestVersion20OpenSSLVector(t *testing.T) {
	// Generated with: openssl ecparam -name prime192v1 -genkey && openssl dgst -sha256 -sign
	const pubB64 = "MEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAEt8fVIkC1D8BMRe/ptxNCM2NkL+BmiMgLuUi7R9YbM/fGozqSF7YP2Yl+jCVOkDeD"
	pub, err := skadnetwork.ParsePublicKey(pubB64)
	if err != nil {
		t.Fatalf("ParsePublicKey(P-192) failed: %v", err)
	}

	payload := `{
		"version": "2.0",
		"ad-network-id": "com.example",
		"campaign-id": 42,
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		"redownload": true,
		"source-app-id": 1234567891,
		"conversion-value": 20,
		"attribution-signature": "MDUCGBIjPC8bpCRqD+6NN9glSvEQpXeWWntJ2wIZAMECrFWgupbG6syizQcr0274kvyw2RMoqg=="
	}`

	v := skadnetwork.NewValidator(skadnetwork.WithPublicKey(pub))
	p, err := v.ValidateString(payload)
	if err != nil {
		t.Fatalf("v2.0 OpenSSL vector failed: %v", err)
	}
	if p.Version != "2.0" || p.CampaignID == nil || *p.CampaignID != 42 {
		t.Fatalf("unexpected v2.0 postback: %+v", p)
	}
	if p.SourceAppID == nil || *p.SourceAppID != 1234567891 {
		t.Fatalf("unexpected source-app-id: %+v", p.SourceAppID)
	}

	// Default Apple key must reject signature signed by our OpenSSL test key.
	if _, err := skadnetwork.ValidateString(payload); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with Apple key, got %v", err)
	}
}

func TestTestdataInvalidAndErrFixtures(t *testing.T) {
	t.Run("version-from-future", func(t *testing.T) {
		data, err := os.ReadFile("testdata/err/version-from-future.json")
		if err != nil {
			t.Fatal(err)
		}
		_, err = skadnetwork.Validate(data)
		if !errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
			t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
		}
	})

	t.Run("bad-signature", func(t *testing.T) {
		data, err := os.ReadFile("testdata/invalid/bad-signature.json")
		if err != nil {
			t.Fatal(err)
		}
		_, err = skadnetwork.Validate(data)
		if !errors.Is(err, skadnetwork.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("no-required-params", func(t *testing.T) {
		data, err := os.ReadFile("testdata/invalid/no-required-params.json")
		if err != nil {
			t.Fatal(err)
		}
		_, err = skadnetwork.Validate(data)
		if !errors.Is(err, skadnetwork.ErrSchemaViolation) {
			t.Fatalf("expected ErrSchemaViolation, got %v", err)
		}
		var valErr *skadnetwork.ValidationError
		if !errors.As(err, &valErr) || len(valErr.Issues) < 5 {
			t.Fatalf("expected multiple FieldIssues, got %v", err)
		}
	})
}

func TestJSONEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"empty", "", skadnetwork.ErrInvalidJSON},
		{"malformed", `{"version":`, skadnetwork.ErrInvalidJSON},
		{"null", `null`, skadnetwork.ErrInvalidJSON},
		{"array", `[]`, skadnetwork.ErrInvalidJSON},
		{"trailing garbage", `{"version":"4.0"} trailing`, skadnetwork.ErrInvalidJSON},
		{"duplicate key", `{"version":"4.0","version":"3.0"}`, skadnetwork.ErrInvalidJSON},
		{"missing version", `{"ad-network-id":"com.example"}`, skadnetwork.ErrSchemaViolation},
		{"non-string version", `{"version":4}`, skadnetwork.ErrSchemaViolation},
		{"unsupported v1.0", `{"version":"1.0"}`, skadnetwork.ErrUnsupportedVersion},
		{"case-mismatched key", `{"Version":"4.0"}`, skadnetwork.ErrSchemaViolation},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := skadnetwork.ValidateString(tc.input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate(%s) = %v, want %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestSignedEdgeCasesAndTampering(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	strict := skadnetwork.NewValidator(skadnetwork.WithECDSAPublicKey(&priv.PublicKey))
	permissive := skadnetwork.NewValidator(
		skadnetwork.WithECDSAPublicKey(&priv.PublicKey),
		skadnetwork.WithMode(skadnetwork.ModePermissive),
	)

	signMap := func(m map[string]any, signable string) []byte {
		t.Helper()
		h := sha256.Sum256([]byte(signable))
		sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		m["attribution-signature"] = base64.StdEncoding.EncodeToString(sig)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("campaign-id 100 valid and 0 invalid", func(t *testing.T) {
		valid30 := signMap(map[string]any{
			"version":        "3.0",
			"ad-network-id":  "example.skadnetwork",
			"campaign-id":    100,
			"app-id":         525463029,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"redownload":     false,
			"fidelity-type":  1,
			"did-win":        true,
		}, "3.0\u2063example.skadnetwork\u2063100\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063false\u20631\u2063true")

		p, err := strict.Validate(valid30)
		if err != nil {
			t.Fatalf("campaign-id 100 should be valid, got %v", err)
		}
		if *p.CampaignID != 100 {
			t.Fatalf("got campaign-id %d, want 100", *p.CampaignID)
		}

		invalidZero := signMap(map[string]any{
			"version":        "3.0",
			"ad-network-id":  "example.skadnetwork",
			"campaign-id":    0,
			"app-id":         525463029,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"redownload":     false,
			"fidelity-type":  1,
			"did-win":        true,
		}, "3.0\u2063example.skadnetwork\u20630\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063false\u20631\u2063true")

		if _, err := strict.Validate(invalidZero); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
			t.Fatalf("campaign-id 0 should fail schema, got %v", err)
		}
	})

	t.Run("tampered unsigned conversion-value on non-winning v3.0 rejected in both modes", func(t *testing.T) {
		tampered := signMap(map[string]any{
			"version":          "3.0",
			"ad-network-id":    "example.skadnetwork",
			"campaign-id":      42,
			"app-id":           525463029,
			"transaction-id":   "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"redownload":       true,
			"fidelity-type":    1,
			"did-win":          false,
			"conversion-value": 63,
		}, "3.0\u2063example.skadnetwork\u206342\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063true\u20631\u2063false")

		for _, v := range []*skadnetwork.Validator{strict, permissive} {
			if _, err := v.Validate(tampered); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
				t.Fatalf("expected ErrSchemaViolation for tampered non-winning postback, got %v", err)
			}
		}
	})

	t.Run("v4.0 Tier 3 with country-code and source-app-id 0 (test mode)", func(t *testing.T) {
		valid40 := signMap(map[string]any{
			"version":                 "4.0",
			"ad-network-id":           "example.skadnetwork",
			"source-identifier":       "5239",
			"app-id":                  525463029,
			"transaction-id":          "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
			"redownload":              false,
			"source-app-id":           0,
			"fidelity-type":           1,
			"did-win":                 true,
			"conversion-value":        63,
			"postback-sequence-index": 0,
			"country-code":            "US",
		}, "4.0\u2063example.skadnetwork\u20635239\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e30\u2063false\u20630\u20631\u2063true\u20630")

		p, err := strict.Validate(valid40)
		if err != nil {
			t.Fatalf("expected valid v4.0 Tier 3 with country-code, got %v", err)
		}
		if p.CountryCode == nil || *p.CountryCode != "US" {
			t.Fatalf("expected country-code US, got %v", p.CountryCode)
		}
	})

	t.Run("v4.0 second window (sequence 1) rules", func(t *testing.T) {
		validSeq1 := signMap(map[string]any{
			"version":                 "4.0",
			"ad-network-id":           "example.skadnetwork",
			"source-identifier":       "39",
			"app-id":                  525463029,
			"transaction-id":          "6aafb7a5-0170-41b5-bbe4-fe71dedf1e31",
			"redownload":              false,
			"fidelity-type":           1,
			"did-win":                 true,
			"coarse-conversion-value": "medium",
			"postback-sequence-index": 1,
		}, "4.0\u2063example.skadnetwork\u206339\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e31\u2063false\u20631\u2063true\u20631")

		if _, err := strict.Validate(validSeq1); err != nil {
			t.Fatalf("expected valid v4.0 seq 1, got %v", err)
		}

		// Fine conversion-value and country-code forbidden in sequence 1.
		badSeq1 := signMap(map[string]any{
			"version":                 "4.0",
			"ad-network-id":           "example.skadnetwork",
			"source-identifier":       "39",
			"app-id":                  525463029,
			"transaction-id":          "6aafb7a5-0170-41b5-bbe4-fe71dedf1e31",
			"redownload":              false,
			"fidelity-type":           1,
			"did-win":                 true,
			"conversion-value":        12,
			"country-code":            "US",
			"postback-sequence-index": 1,
		}, "4.0\u2063example.skadnetwork\u206339\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e31\u2063false\u20631\u2063true\u20631")

		if _, err := strict.Validate(badSeq1); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
			t.Fatalf("expected ErrSchemaViolation for fine CV & country-code in seq 1, got %v", err)
		}
	})

	t.Run("v4.0 mutual exclusion: source-app-id + source-domain and fine + coarse", func(t *testing.T) {
		bothSources := signMap(map[string]any{
			"version":                 "4.0",
			"ad-network-id":           "example.skadnetwork",
			"source-identifier":       "5239",
			"app-id":                  525463029,
			"transaction-id":          "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
			"redownload":              false,
			"source-app-id":           123456,
			"source-domain":           "example.com",
			"fidelity-type":           1,
			"did-win":                 true,
			"conversion-value":        10,
			"coarse-conversion-value": "high",
			"postback-sequence-index": 0,
		}, "4.0\u2063example.skadnetwork\u20635239\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e30\u2063false\u2063123456\u20631\u2063true\u20630")

		for _, v := range []*skadnetwork.Validator{strict, permissive} {
			_, err := v.Validate(bothSources)
			if !errors.Is(err, skadnetwork.ErrSchemaViolation) {
				t.Fatalf("expected ErrSchemaViolation, got %v", err)
			}
			var valErr *skadnetwork.ValidationError
			if !errors.As(err, &valErr) || len(valErr.Issues) < 2 {
				t.Fatalf("expected at least 2 mutual exclusion issues, got %v", err)
			}
		}
	})

	t.Run("strict vs permissive extra fields", func(t *testing.T) {
		withExtra := signMap(map[string]any{
			"version":                 "4.0",
			"ad-network-id":           "example.skadnetwork",
			"source-identifier":       "5239",
			"app-id":                  525463029,
			"transaction-id":          "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
			"redownload":              false,
			"source-domain":           "example.com",
			"fidelity-type":           1,
			"did-win":                 true,
			"conversion-value":        63,
			"postback-sequence-index": 0,
			"custom-extra":            "hello",
		}, "4.0\u2063example.skadnetwork\u20635239\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e30\u2063false\u2063example.com\u20631\u2063true\u20630")

		if _, err := strict.Validate(withExtra); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
			t.Fatalf("strict mode must reject extra field, got %v", err)
		}

		p, err := permissive.Validate(withExtra)
		if err != nil {
			t.Fatalf("permissive mode must allow extra field, got %v", err)
		}
		if string(p.Extra["custom-extra"]) != `"hello"` {
			t.Fatalf("expected Extra[custom-extra] = \"hello\", got %q", string(p.Extra["custom-extra"]))
		}
	})

	t.Run("invalid base64 signature returns ErrInvalidSignature", func(t *testing.T) {
		raw := `{
			"version": "2.1",
			"ad-network-id": "com.example",
			"campaign-id": 42,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"app-id": 525463029,
			"redownload": true,
			"attribution-signature": "!!!not-base64!!!"
		}`
		if _, err := strict.ValidateString(raw); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for bad base64, got %v", err)
		}
	})

	t.Run("skip signature verification option", func(t *testing.T) {
		noSig := skadnetwork.NewValidator(skadnetwork.WithSkipSignatureVerification())
		raw := `{
			"version": "2.1",
			"ad-network-id": "com.example",
			"campaign-id": 42,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"app-id": 525463029,
			"redownload": true,
			"attribution-signature": "dummy"
		}`
		if _, err := noSig.ValidateString(raw); err != nil {
			t.Fatalf("expected WithSkipSignatureVerification to pass, got %v", err)
		}
	})

	t.Run("float integer and large int64 precision", func(t *testing.T) {
		floatCampaign := `{
			"version": "2.1",
			"ad-network-id": "com.example",
			"campaign-id": 42.2,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"app-id": 525463029,
			"redownload": true,
			"attribution-signature": "dummy"
		}`
		if _, err := strict.ValidateString(floatCampaign); !errors.Is(err, skadnetwork.ErrSchemaViolation) {
			t.Fatalf("expected float campaign-id to fail schema, got %v", err)
		}

		// app-id > 2^53 (9007199254740993) must not lose precision.
		largeAppID := int64(9007199254740993)
		signedLarge := signMap(map[string]any{
			"version":        "2.1",
			"ad-network-id":  "com.example",
			"campaign-id":    42,
			"app-id":         largeAppID,
			"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
			"redownload":     true,
		}, "2.1\u2063com.example\u206342\u20639007199254740993\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063true")

		p, err := strict.Validate(signedLarge)
		if err != nil {
			t.Fatalf("expected large int64 app-id to verify without precision loss, got %v", err)
		}
		if p.AppID != largeAppID {
			t.Fatalf("got AppID %d, want %d", p.AppID, largeAppID)
		}
	})
}

func TestValidateReader(t *testing.T) {
	data, err := os.ReadFile("testdata/com.example-4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := skadnetwork.ValidateReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("ValidateReader failed: %v", err)
	}
	if p.Version != "4.0" {
		t.Fatalf("got version %q, want 4.0", p.Version)
	}

	// Oversized input (>64 KiB) must be rejected cleanly.
	huge := strings.NewReader(`{"version":"4.0","pad":"` + strings.Repeat("a", 70*1024) + `"}`)
	if _, err := skadnetwork.ValidateReader(huge); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for oversized reader, got %v", err)
	}

	if _, err := skadnetwork.ValidateReader(nil); !errors.Is(err, skadnetwork.ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON for nil reader, got %v", err)
	}

	var nilPostback *skadnetwork.Postback
	if got := nilPostback.SignableString(); got != "" {
		t.Fatalf("expected empty SignableString on nil Postback, got %q", got)
	}
}

func TestConcurrentValidate(t *testing.T) {
	dataValid, err := os.ReadFile("testdata/com.example-4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	dataInvalid, err := os.ReadFile("testdata/invalid/bad-signature.json")
	if err != nil {
		t.Fatal(err)
	}

	v := skadnetwork.NewValidator()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if (id+j)%2 == 0 {
					if _, err := v.Validate(dataValid); err != nil {
						t.Errorf("valid postback failed under concurrency: %v", err)
					}
				} else {
					if _, err := v.Validate(dataInvalid); !errors.Is(err, skadnetwork.ErrInvalidSignature) {
						t.Errorf("invalid postback unexpected err under concurrency: %v", err)
					}
				}
			}
		}(i)
	}
	wg.Wait()
}

func BenchmarkValidate(b *testing.B) {
	data, err := os.ReadFile("testdata/com.example-4.0.json")
	if err != nil {
		b.Fatal(err)
	}
	v := skadnetwork.NewValidator()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.Validate(data); err != nil {
			b.Fatal(err)
		}
	}
}
