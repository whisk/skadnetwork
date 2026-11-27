# skadnetwork

A zero-dependency Go library and CLI for parsing, validating, and cryptographically verifying [Apple SKAdNetwork](https://developer.apple.com/documentation/storekit/skadnetwork) install-validation postbacks across versions **2.0**, **2.1**, **2.2**, **3.0**, and **4.0**.

## Features

* **Zero external runtime dependencies** — pure Go standard library (`go 1.22+`).
* **Full version coverage (`2.0`–`4.0`)** — including pure-Go NIST P-192 ECDSA-SHA256 verification for SKAdNetwork `2.0` and NIST P-256 ECDSA-SHA256 verification for `2.1`–`4.0`.
* **Spec-compliant structural & cross-field validation** — enforces version-specific required/optional fields, exact JSON types (no `float64` rounding or duplicate keys), numeric bounds (`campaign-id` `1..100`, `conversion-value` `0..63`), SKAN 4 `country-code`, and unsigned-field anti-tampering rules (such as rejecting `conversion-value` when `did-win` is `false` or in sequence windows `1`/`2`, and enforcing mutual exclusion of `source-app-id`/`source-domain` and `conversion-value`/`coarse-conversion-value`).
* **`Strict` and `Permissive` modes** — `ModeStrict` (default) rejects unknown JSON keys; `ModePermissive` allows extra unknown keys (captured in `Postback.Extra`) while enforcing all other checks identically.
* **Custom public key override** — inject Base64, PEM, DER, or `*ecdsa.PublicKey` keys (both P-256 and P-192) to override Apple's built-in keys across all versions for sandbox/unit testing.
* **Goroutine-safe & fast** — immutable `*Validator` safe to share across HTTP handlers, with `ValidateReader` (64 KiB body cap) for direct `r.Body` ingestion.

## Installation

Library:

```bash
go get github.com/whisk/skadnetwork
```

CLI:

```bash
go install github.com/whisk/skadnetwork/cmd/skadnetwork@latest
```

## Library Usage

### Quick Start (Default Strict Mode)

```go
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/whisk/skadnetwork"
)

func main() {
	postback, err := skadnetwork.Validate(jsonBytes)
	if err != nil {
		switch {
		case errors.Is(err, skadnetwork.ErrUnsupportedVersion):
			// Unknown/future SKAdNetwork version (e.g. alert or queue for inspection)
			fmt.Fprintf(os.Stderr, "Unsupported version: %v\n", err)
		case errors.Is(err, skadnetwork.ErrInvalidSignature):
			fmt.Fprintf(os.Stderr, "Signature verification failed: %v\n", err)
		default:
			var valErr *skadnetwork.ValidationError
			if errors.As(err, &valErr) {
				for _, issue := range valErr.Issues {
					fmt.Fprintf(os.Stderr, "  - %s\n", issue)
				}
			}
		}
		os.Exit(1)
	}

	fmt.Printf("Valid SKAdNetwork %s postback (tx=%s, app=%d)\n",
		postback.Version, postback.TransactionID, postback.AppID)
}
```

### Reusable Validator for HTTP Ingestion

A `*Validator` is immutable after construction and safe to share concurrently across HTTP handlers:

```go
validator := skadnetwork.NewValidator(
	skadnetwork.WithMode(skadnetwork.ModePermissive), // allow unknown extra keys (stored in postback.Extra)
)

http.HandleFunc("/skadnetwork/postback", func(w http.ResponseWriter, r *http.Request) {
	postback, err := validator.ValidateReader(r.Body)
	if err != nil {
		// Per Apple guidelines, log/discard invalid postbacks and return 200 OK
		// unless you intentionally want device retries (HTTP 500).
		log.Printf("invalid postback: %v", err)
		w.WriteHeader(http.StatusOK)
		return
	}
	processConversion(postback)
	w.WriteHeader(http.StatusOK)
})
```

### Custom Public Keys

A custom key overrides Apple's built-in keys across all versions (`2.0`–`4.0`):

```go
pubKey, err := skadnetwork.ParsePublicKey(base64OrPEMKey) // supports P-256 and P-192
if err != nil {
	log.Fatal(err)
}
validator := skadnetwork.NewValidator(skadnetwork.WithPublicKey(pubKey))

// Or wrap a standard library *ecdsa.PublicKey directly:
validator = skadnetwork.NewValidator(skadnetwork.WithECDSAPublicKey(&privKey.PublicKey))
```

## CLI Usage

```bash
# Validate one or more files
skadnetwork testdata/com.example-4.0.json testdata/example123-3.0.json

# Read from stdin
cat testdata/com.example-4.0.json | skadnetwork

# Allow extra unknown JSON fields and emit JSON output
skadnetwork -permissive -json postback.json

# Override Apple's public key (inline Base64/PEM or @/path/to/key.pem)
skadnetwork -public-key @key.pem postback.json

# Validate structure only without signature verification
skadnetwork -skip-signature postback.json
```

**Exit codes:**
* `0` — all postbacks are valid
* `1` — one or more postbacks failed JSON, schema, or signature validation
* `2` — CLI usage error, I/O error, bad `-public-key`, or unsupported SKAdNetwork version

## Official Apple SKAdNetwork Specifications

Validation rules and cryptographic parameters follow Apple's official documentation:

* [SKAdNetwork Documentation](https://developer.apple.com/documentation/storekit/skadnetwork)
* [Identifying the Parameters in Install-Validation Postbacks](https://developer.apple.com/documentation/storekit/identifying-the-parameters-in-install-validation-postbacks)
* [Verifying an Install-Validation Postback](https://developer.apple.com/documentation/storekit/verifying-an-install-validation-postback)
* [Combining Parameters for Previous SKAdNetwork Postback Versions](https://developer.apple.com/documentation/storekit/combining-parameters-for-previous-skadnetwork-postback-versions)
* [Receiving Postbacks in Multiple Conversion Windows (SKAdNetwork 4)](https://developer.apple.com/documentation/storekit/receiving-postbacks-in-multiple-conversion-windows)
* [SKAdNetwork Release Notes (`2.0`–`4.0`)](https://developer.apple.com/documentation/storekit/skadnetwork-release-notes)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
