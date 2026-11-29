package skadnetwork_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisk/skadnetwork"
)

func FuzzValidate(f *testing.F) {
	// Seed with all testdata files.
	for _, pattern := range []string{"testdata/*.json", "testdata/*/*.json"} {
		files, _ := filepath.Glob(pattern)
		for _, file := range files {
			if data, err := os.ReadFile(file); err == nil {
				f.Add(data)
			}
		}
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"version":"2.0"}`))

	strict := skadnetwork.NewValidator()
	permissive := skadnetwork.NewValidator(skadnetwork.WithMode(skadnetwork.ModePermissive))

	f.Fuzz(func(t *testing.T, data []byte) {
		p1, err1 := strict.Validate(data)
		p2, err2 := permissive.Validate(data)

		// Invariant: anything valid in strict mode must also be valid in permissive mode.
		if err1 == nil && err2 != nil {
			t.Fatalf("strict accepted payload that permissive rejected: %v (strict=%+v)", err2, p1)
		}
		if err1 == nil && p1 == nil {
			t.Fatal("strict returned nil error with nil Postback")
		}
		if err2 == nil && p2 == nil {
			t.Fatal("permissive returned nil error with nil Postback")
		}
	})
}

func FuzzParseWebAdRequest(f *testing.F) {
	f.Add([]byte(`{"version":"4.0","source_domain":"example.com","source_engagement_type":"click_to_App_Store","source_nonce":"t8naKxXHTzuTJhNfljADPQ"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":"3.0"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := skadnetwork.ParseWebAdRequest(data)
		if err != nil {
			return
		}
		if req == nil {
			t.Fatal("ParseWebAdRequest returned nil error with nil WebAdRequest")
		}
		if err := req.Validate(); err != nil {
			t.Fatalf("Validate failed on parsed WebAdRequest %+v: %v", req, err)
		}
		if req.Nonce == "" {
			t.Fatalf("ParseWebAdRequest returned empty Nonce for %+v", req)
		}
	})
}

func FuzzParseWebAdResponse(f *testing.F) {
	f.Add([]byte(`{"version":"4.0","ad_network_id":"example123.skadnetwork","source_identifier":3120,"itunes_item_id":525463029,"nonce":"b7c9da2b-15c7-4f3b-9326-135f9630033d","source_domain":"example.com","timestamp":1676057605705,"signature":"MEUCIQ=="}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":"2.0"}`))

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	signer, err := skadnetwork.NewSignerFromECDSA(priv)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		resp, err := skadnetwork.ParseWebAdResponse(data)
		if err != nil {
			return
		}
		if resp == nil {
			t.Fatal("ParseWebAdResponse returned nil error with nil WebAdResponse")
		}
		signed, err := signer.SignWebAd(resp.Impression())
		if err != nil {
			t.Fatalf("SignWebAd failed on parsed response %+v: %v", resp, err)
		}
		if err := signer.VerifyWebAd(signed); err != nil {
			t.Fatalf("VerifyWebAd failed on signed response %+v: %v", signed, err)
		}
	})
}
