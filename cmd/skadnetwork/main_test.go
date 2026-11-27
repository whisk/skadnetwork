package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIValidFileAndStdin(t *testing.T) {
	samplePath := filepath.Join("..", "..", "testdata", "com.example-4.0.json")
	data, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatal(err)
	}

	// File argument
	var out, errOut bytes.Buffer
	code := run([]string{samplePath}, nil, &out, &errOut)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Postback is valid (version 4.0)") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// Stdin with no args + -json
	out.Reset()
	errOut.Reset()
	code = run([]string{"-json"}, bytes.NewReader(data), &out, &errOut)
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

func TestCLIExitCodesAndFlags(t *testing.T) {
	badSigPath := filepath.Join("..", "..", "testdata", "invalid", "bad-signature.json")
	futureVerPath := filepath.Join("..", "..", "testdata", "err", "version-from-future.json")

	var out, errOut bytes.Buffer
	if code := run([]string{badSigPath}, nil, &out, &errOut); code != exitInvalid {
		t.Fatalf("expected exit %d for bad signature, got %d", exitInvalid, code)
	}
	if errOut.Len() == 0 {
		t.Fatal("expected validation failure message on stderr")
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"-skip-signature", badSigPath}, nil, &out, &errOut); code != exitOK {
		t.Fatalf("expected exit 0 with -skip-signature, got %d (stderr=%s)", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{futureVerPath}, nil, &out, &errOut); code != exitError {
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
	if code := run([]string{"-quiet"}, strings.NewReader(extraPayload), &out, &errOut); code != exitInvalid {
		t.Fatalf("expected strict stdin to reject extra field with exit %d, got %d", exitInvalid, code)
	}
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("expected quiet mode to suppress output, got out=%q err=%q", out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"-permissive"}, strings.NewReader(extraPayload), &out, &errOut); code != exitOK {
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
	if code := run([]string{"-public-key", p192Pub}, strings.NewReader(v20Payload), &out, &errOut); code != exitOK {
		t.Fatalf("expected custom P-192 key to verify v2.0, got %d (stderr=%s)", code, errOut.String())
	}
}

func TestCLIMultipleFilesJSON(t *testing.T) {
	f1 := filepath.Join("..", "..", "testdata", "com.example-2.1.json")
	f2 := filepath.Join("..", "..", "testdata", "com.example-4.0.json")

	var out, errOut bytes.Buffer
	code := run([]string{"-json", f1, f2}, nil, &out, &errOut)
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
