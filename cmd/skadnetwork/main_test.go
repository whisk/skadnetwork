package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisk/skadnetwork"
	"github.com/whisk/skadnetwork/internal/impressionjson"
)

func TestCLITopLevelDispatchAndHelp(t *testing.T) {
	var out, errOut bytes.Buffer

	// Missing subcommand -> exitError (2)
	if code := run(nil, nil, &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d with no args, got %d", exitError, code)
	}
	if !strings.Contains(errOut.String(), "validate") || !strings.Contains(errOut.String(), "sign") {
		t.Fatalf("expected top-level usage on stderr, got %q", errOut.String())
	}

	// Unknown subcommand -> exitError (2)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"unknown"}, nil, &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d for unknown command, got %d", exitError, code)
	}

	// Passing a postback file without subcommand -> exitError (2)
	samplePath := filepath.Join("..", "..", "testdata", "com.example-4.0.json")
	out.Reset()
	errOut.Reset()
	if code := run([]string{samplePath}, nil, &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d without explicit subcommand, got %d", exitError, code)
	}

	// Top-level -h and help -> exitOK (0)
	for _, helpArgs := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		out.Reset()
		errOut.Reset()
		if code := run(helpArgs, nil, &out, &errOut); code != exitOK {
			t.Fatalf("expected exit 0 for %v, got %d", helpArgs, code)
		}
		if !strings.Contains(out.String(), "validate") || !strings.Contains(out.String(), "sign") {
			t.Fatalf("expected subcommands in %v output, got %q", helpArgs, out.String())
		}
	}

	// Distinct exit code descriptions in validate vs sign help
	out.Reset()
	errOut.Reset()
	if code := run([]string{"help", "validate"}, nil, &out, &errOut); code != exitOK {
		t.Fatalf("expected exit 0 for help validate, got %d", code)
	}
	validateHelp := out.String()
	if !strings.Contains(validateHelp, "all postbacks are valid") || !strings.Contains(validateHelp, "bad signature") {
		t.Fatalf("expected validate exit codes in help validate, got %q", validateHelp)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"help", "sign"}, nil, &out, &errOut); code != exitOK {
		t.Fatalf("expected exit 0 for help sign, got %d", code)
	}
	signHelp := out.String()
	if !strings.Contains(signHelp, "all impressions were signed successfully") || strings.Contains(signHelp, "bad signature") {
		t.Fatalf("expected sign-specific exit codes in help sign, got %q", signHelp)
	}
}

func TestCLIValidateFileAndStdin(t *testing.T) {
	samplePath := filepath.Join("..", "..", "testdata", "com.example-4.0.json")
	data, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatal(err)
	}

	// File argument
	var out, errOut bytes.Buffer
	code := run([]string{"validate", samplePath}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Postback is valid (version 4.0)") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// Stdin with no file args + -json
	out.Reset()
	errOut.Reset()
	code = run([]string{"validate", "-json"}, bytes.NewReader(data), &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0 for stdin, got %d (stderr=%s)", code, errOut.String())
	}
	var parsed cliResult
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse JSON output: %v (raw=%s)", err, out.String())
	}
	if !parsed.Valid || parsed.Version != "4.0" || parsed.Postback == nil {
		t.Fatalf("unexpected JSON result: %+v", parsed)
	}
}

func TestCLIValidateExitCodesAndFlags(t *testing.T) {
	badSigPath := filepath.Join("..", "..", "testdata", "invalid", "bad-signature.json")
	futureVerPath := filepath.Join("..", "..", "testdata", "err", "version-from-future.json")

	var out, errOut bytes.Buffer
	if code := run([]string{"validate", badSigPath}, nil, &out, &errOut); code != exitInvalid {
		t.Fatalf("expected exit %d for bad signature, got %d", exitInvalid, code)
	}
	if errOut.Len() == 0 {
		t.Fatal("expected validation failure message on stderr")
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "-skip-signature", badSigPath}, nil, &out, &errOut); code != exitOK {
		t.Fatalf("expected exit 0 with -skip-signature, got %d (stderr=%s)", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", futureVerPath}, nil, &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d for unsupported version, got %d", exitError, code)
	}

	// Permissive flag with extra field
	extraPayload := `{
		"version": "2.1",
		"ad-network-id": "com.example",
		"campaign-id": 42,
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		"redownload": true,
		"source-app-id": 1234567891,
		"conversion-value": 20,
		"attribution-signature": "MEUCID6rbq3qt4GvFaAaynh5/LAcvn1d8CQTRhrZhLIxLKntAiEAo7IrvoMw6u2qDg6Tr5vIsEHXjlLkPlCOL0ojJcEh3Qw=",
		"extra-field": 123
	}`
	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "-quiet"}, strings.NewReader(extraPayload), &out, &errOut); code != exitInvalid {
		t.Fatalf("expected strict stdin to reject extra field with exit %d, got %d", exitInvalid, code)
	}
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("expected quiet mode to suppress output, got out=%q err=%q", out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "-permissive"}, strings.NewReader(extraPayload), &out, &errOut); code != exitOK {
		t.Fatalf("expected permissive stdin to accept extra field, got %d (stderr=%s)", code, errOut.String())
	}

	// Custom P-192 public key via -public-key flag
	const p192Pub = "MEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAEt8fVIkC1D8BMRe/ptxNCM2NkL+BmiMgLuUi7R9YbM/fGozqSF7YP2Yl+jCVOkDeD"
	v20Payload := `{
		"version": "2.0",
		"ad-network-id": "com.example",
		"campaign-id": 42,
		"app-id": 525463029,
		"transaction-id": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e28",
		"redownload": true,
		"source-app-id": 1234567891,
		"attribution-signature": "MDUCGBIjPC8bpCRqD+6NN9glSvEQpXeWWntJ2wIZAMECrFWgupbG6syizQcr0274kvyw2RMoqg=="
	}`
	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "-public-key", p192Pub}, strings.NewReader(v20Payload), &out, &errOut); code != exitOK {
		t.Fatalf("expected custom P-192 key to verify v2.0, got %d (stderr=%s)", code, errOut.String())
	}
}

func TestCLIValidateMultipleFilesJSON(t *testing.T) {
	f1 := filepath.Join("..", "..", "testdata", "com.example-2.1.json")
	f2 := filepath.Join("..", "..", "testdata", "com.example-4.0.json")

	var out, errOut bytes.Buffer
	code := run([]string{"validate", "-json", f1, f2}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errOut.String())
	}

	var results []cliResult
	if err := json.Unmarshal(out.Bytes(), &results); err != nil {
		t.Fatalf("failed to parse JSON array output: %v", err)
	}
	if len(results) != 2 || !results[0].Valid || !results[1].Valid {
		t.Fatalf("unexpected multi-file results: %+v", results)
	}
}

func TestCLISignSubcommand(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "private.pem")
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	impJSON := `{
		"version": "4.0",
		"ad_network_id": "example123.skadnetwork",
		"source_identifier": "5239",
		"itunes_item_id": 525463029,
		"nonce": "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
		"source_domain": "example.com",
		"fidelity_type": 1,
		"timestamp": 1672531199000
	}`
	impPath := filepath.Join(tmpDir, "impression.json")
	if err := os.WriteFile(impPath, []byte(impJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	pubKey, err := skadnetwork.PublicKeyFromECDSA(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedImp, err := impressionjson.ParseString(impJSON)
	if err != nil {
		t.Fatal(err)
	}

	// Sign from file using @keyPath (plain signature output)
	var out, errOut bytes.Buffer
	code := run([]string{"sign", "-private-key", "@" + keyPath, impPath}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errOut.String())
	}
	sig := strings.TrimSpace(out.String())
	if err := skadnetwork.VerifyImpression(parsedImp, sig, pubKey); err != nil {
		t.Fatalf("CLI generated invalid signature %q: %v", sig, err)
	}

	// Sign from stdin with -json
	out.Reset()
	errOut.Reset()
	code = run([]string{"sign", "-private-key", string(privPEM), "-json"}, strings.NewReader(impJSON), &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0 for stdin sign -json, got %d (stderr=%s)", code, errOut.String())
	}
	var signRes cliSignResult
	if err := json.Unmarshal(out.Bytes(), &signRes); err != nil {
		t.Fatalf("failed to parse JSON sign output: %v", err)
	}
	if !signRes.Valid || signRes.Version != "4.0" || signRes.Signature == "" {
		t.Fatalf("unexpected JSON sign result: %+v", signRes)
	}
	if err := skadnetwork.VerifyImpression(signRes.Impression, signRes.Signature, pubKey); err != nil {
		t.Fatalf("JSON sign output failed verification: %v", err)
	}
	if signRes.WebAdResponse == nil {
		t.Fatalf("expected web_ad_response in JSON sign output for web ad: %+v", signRes)
	}
	if signRes.WebAdResponse.Signature != signRes.Signature || signRes.WebAdResponse.SourceIdentifier != 5239 {
		t.Fatalf("unexpected web_ad_response: %+v", signRes.WebAdResponse)
	}
	if err := skadnetwork.VerifyWebAdResponse(signRes.WebAdResponse, pubKey); err != nil {
		t.Fatalf("JSON web_ad_response failed verification: %v", err)
	}

	// Web ad fixture with -json includes verified web_ad_response
	webAdPath := filepath.Join("..", "..", "testdata", "impressions", "example.com-4.0-webad.json")
	out.Reset()
	errOut.Reset()
	code = run([]string{"sign", "-private-key", "@" + keyPath, "-json", webAdPath}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0 for web ad sign -json, got %d (stderr=%s)", code, errOut.String())
	}
	var webAdRes cliSignResult
	if err := json.Unmarshal(out.Bytes(), &webAdRes); err != nil {
		t.Fatalf("failed to parse web ad JSON sign output: %v", err)
	}
	if !webAdRes.Valid || webAdRes.WebAdResponse == nil || webAdRes.WebAdResponse.SourceIdentifier != 3120 {
		t.Fatalf("unexpected web ad JSON sign result: %+v", webAdRes)
	}
	if err := skadnetwork.VerifyWebAdResponse(webAdRes.WebAdResponse, pubKey); err != nil {
		t.Fatalf("web ad fixture web_ad_response failed verification: %v", err)
	}

	// In-app impression with -json omits web_ad_response
	inAppPath := filepath.Join("..", "..", "testdata", "impressions", "example123-4.0.json")
	out.Reset()
	errOut.Reset()
	code = run([]string{"sign", "-private-key", "@" + keyPath, "-json", inAppPath}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0 for in-app sign -json, got %d (stderr=%s)", code, errOut.String())
	}
	var inAppRes cliSignResult
	if err := json.Unmarshal(out.Bytes(), &inAppRes); err != nil {
		t.Fatalf("failed to parse in-app JSON sign output: %v", err)
	}
	if !inAppRes.Valid || inAppRes.WebAdResponse != nil {
		t.Fatalf("expected valid in-app result without web_ad_response, got %+v", inAppRes)
	}

	// Missing -private-key -> exitError (2)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sign", impPath}, nil, &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d without -private-key, got %d", exitError, code)
	}

	// Invalid schema (uppercase nonce) -> exitInvalid (1)
	badImp := strings.ReplaceAll(impJSON, "6aafb7a5", "6AAFB7A5")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sign", "-private-key", "@" + keyPath}, strings.NewReader(badImp), &out, &errOut); code != exitInvalid {
		t.Fatalf("expected exit %d for invalid impression schema, got %d", exitInvalid, code)
	}

	// Unsupported version 2.0 -> exitError (2)
	v20Imp := `{"version":"2.0"}`
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sign", "-private-key", "@" + keyPath}, strings.NewReader(v20Imp), &out, &errOut); code != exitError {
		t.Fatalf("expected exit %d for unsupported version 2.0, got %d", exitError, code)
	}
}
