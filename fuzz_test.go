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

func FuzzParseImpression(f *testing.F) {
	f.Add([]byte(`{"version":"2.1","ad-network-id":"com.example","campaign-id":42,"itunes-item-id":525463029,"nonce":"6aafb7a5-0170-41b5-bbe4-fe71dedf1e28","source-app-id":123,"timestamp":1594406341000}`))
	f.Add([]byte(`{"version":"3.0","ad-network-id":"com.example","campaign-id":42,"itunes-item-id":525463029,"nonce":"6aafb7a5-0170-41b5-bbe4-fe71dedf1e28","source-app-id":0,"fidelity-type":0,"timestamp":1594406341000}`))
	f.Add([]byte(`{"version":"4.0","ad-network-id":"com.example","source-identifier":"5239","itunes-item-id":525463029,"nonce":"6aafb7a5-0170-41b5-bbe4-fe71dedf1e30","source-domain":"example.com","fidelity-type":1,"timestamp":1672531199000}`))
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
		imp, err := skadnetwork.ParseImpression(data)
		if err != nil {
			return
		}
		if imp == nil {
			t.Fatal("ParseImpression returned nil error with nil Impression")
		}
		sig, err := signer.Sign(imp)
		if err != nil {
			t.Fatalf("Sign failed on parsed impression %+v: %v", imp, err)
		}
		if err := signer.Verify(imp, sig); err != nil {
			t.Fatalf("Verify failed on signed impression %+v: %v", imp, err)
		}
	})
}
