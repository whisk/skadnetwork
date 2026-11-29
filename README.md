# skadnetwork

[![Go Reference](https://pkg.go.dev/badge/github.com/whisk/skadnetwork.svg)](https://pkg.go.dev/github.com/whisk/skadnetwork)

Go library and command-line tool for validating [Apple SKAdNetwork](https://developer.apple.com/documentation/storekit/skadnetwork) install-validation postbacks (versions 2.0, 2.1, 2.2, 3.0, and 4.0) and signing ad impressions (versions 2.1, 2.2, 3.0, and 4.0).

Try it in the browser with the [online playground](https://whisk.github.io/skadnetwork/) (runs locally via WebAssembly).

## Features

* Validates Apple's postback signature for versions 2.0–4.0 (including NIST P-192 for 2.0).
* Signs and verifies ad network impressions (StoreKit-rendered, view-through, and web ads) for versions 2.1–4.0 using NIST P-256 keys (PKCS#8 or SEC 1, PEM or Base64 DER).
* Verifies schemas, value ranges, lowercase UUID/identifier rules, and mutually exclusive fields.
* Strict (default) and permissive postback validation modes.
* Supports custom public keys for testing.
* No external dependencies. Requires Go 1.22 or newer.

## Limitations

* Unsigned postback fields (`conversion-value`, `coarse-conversion-value`, and `country-code`) are not covered by Apple's `attribution-signature`, so only their schema and cross-field rules can be verified, not their authenticity.
* SKAdNetwork 1.0 postbacks and SKAdNetwork 1.0–2.0 ad impressions (which used NIST P-192) are not supported.
* `source-domain` (postbacks) and `source_domain` (impressions and web ads) are validated syntactically as DNS hostnames rather than checked against the Public Suffix List (`eTLD+1`).
* [AdAttributionKit](https://developer.apple.com/documentation/adattributionkit) is not supported.

## Installation

Library:

```bash
go get github.com/whisk/skadnetwork
```

Command-line tool:

```bash
go install github.com/whisk/skadnetwork/cmd/skadnetwork@latest
```

## Library usage

### Validating a postback

`skadnetwork.Validate` checks a postback in strict mode with Apple's keys:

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
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			for _, issue := range valErr.Issues {
				fmt.Fprintf(os.Stderr, "  - %s\n", issue)
			}
		}
		os.Exit(1)
	}

	fmt.Printf("Valid postback: version %s, transaction %s, app %d\n",
		postback.Version, postback.TransactionID, postback.AppID)

	if postback.ConversionValue != nil {
		fmt.Printf("Conversion value: %d\n", *postback.ConversionValue)
	}
}
```

On success you get a `*Postback` with one field per postback parameter. Fields that a postback may not have, such as `ConversionValue` or `DidWin`, are pointers and are `nil` when the parameter is missing.

#### Validation errors

Every validation error returned by `Validate`, `ValidateString`, or `ValidateReader` (other than underlying `io.Reader` I/O errors) is a `*ValidationError`. Its `Issues` field lists the problems found, each with the field name and a message. Use `errors.Is` to match the category:

* `ErrInvalidJSON`: the input is not a single JSON object or has duplicate keys.
* `ErrUnsupportedVersion`: the `version` field is not supported. This can mean that Apple released a new version, so you may want to keep such postbacks instead of dropping them.
* `ErrSchemaViolation`: one or more fields are missing, have the wrong type or value, or appear in a combination Apple doesn't send.
* `ErrInvalidSignature`: `attribution-signature` is not valid Base64 or doesn't match the postback.

```go
switch {
case errors.Is(err, skadnetwork.ErrUnsupportedVersion):
	// store for later
case errors.Is(err, skadnetwork.ErrInvalidSignature):
	// not signed by Apple, or modified
}
```

#### Validator options

To change postback validation defaults, create a validator with `NewValidator`:

```go
validator := skadnetwork.NewValidator(
	skadnetwork.WithMode(skadnetwork.ModePermissive),
)
postback, err := validator.Validate(jsonBytes)
```

Available options:

* `WithMode(ModePermissive)` accepts unknown fields and puts them into `postback.Extra`.
* `WithPublicKey(key)` and `WithECDSAPublicKey(key)` set your own public key. It replaces Apple's keys, so every postback is checked against this key regardless of its version. `ParsePublicKey` reads a P-256 or P-192 key in Base64 DER or PEM format.
* `WithSkipSignatureVerification()` turns off the signature check. Use it only in tests.

A validator can't be changed after it is created and is safe for concurrent use across goroutines, so you can create one at startup and share it.

#### HTTP handler

```go
validator := skadnetwork.NewValidator()

http.HandleFunc("/skadnetwork/postback", func(w http.ResponseWriter, r *http.Request) {
	postback, err := validator.ValidateReader(r.Body)
	if err != nil {
		log.Printf("invalid postback: %v", err)
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := store(postback); err != nil {
		// Not 200, so Apple will send the postback again later.
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
})
```

If Apple doesn't get a 200 response, it resends the postback up to nine times over nine days. Sending it again won't make an invalid postback valid, so the example responds with 200 to invalid postbacks and asks for a resend only when storing a valid postback fails.

### Signing an ad impression

`skadnetwork.NewSigner` creates an immutable, goroutine-safe signer from your ad network's NIST P-256 private key (`PRIVATE KEY` PKCS#8 or `EC PRIVATE KEY` SEC 1, PEM or Base64 DER). `Signer.Sign` validates every field of `*Impression` before signing:

```go
privKey, err := skadnetwork.ParsePrivateKey(privateKeyPEM)
if err != nil {
	log.Fatal(err)
}
signer, err := skadnetwork.NewSigner(privKey)
if err != nil {
	log.Fatal(err)
}

sourceID := "5239"
sourceAppID := int64(1234567891)
fidelity := skadnetwork.FidelityStoreKitRendered

sig, err := signer.Sign(&skadnetwork.Impression{
	Version:          "4.0",
	AdNetworkID:      "example123.skadnetwork",
	SourceIdentifier: &sourceID,
	ITunesItemID:     525463029,
	Nonce:            "6aafb7a5-0170-41b5-bbe4-fe71dedf1e30",
	SourceAppID:      &sourceAppID,
	FidelityType:     &fidelity,
	Timestamp:        time.Now().UnixMilli(),
})
if err != nil {
	log.Fatal(err)
}
```

Use `signer.Verify(imp, sig)` or `skadnetwork.VerifyImpression(imp, sig, pubKey)` to verify an impression signature.

#### Attributable web ads (SKAdNetwork 4.0)

When a user taps an attributable web ad in Safari, the device POSTs an `AdImpressionRequest` JSON payload (see [testdata/impressions/example.com-4.0-request.json](testdata/impressions/example.com-4.0-request.json)) to `/.well-known/skadnetwork/get-signed-payload`:

```json
{
  "version": "4.0",
  "source_domain": "example.com",
  "source_engagement_type": "click_to_App_Store",
  "source_nonce": "t8naKxXHTzuTJhNfljADPQ"
}
```

Use `ParseWebAdRequestReader` to parse the request (which validates and decodes its Base64URL `source_nonce` into the lowercase UUID `req.Nonce`), and `signer.SignWebAd` to produce an Apple-compliant `*WebAdResponse` (`snake_case` JSON with integer `source_identifier` and `signature`, ready for `encoding/json`):

```go
http.HandleFunc("/.well-known/skadnetwork/get-signed-payload", func(w http.ResponseWriter, r *http.Request) {
	req, err := skadnetwork.ParseWebAdRequestReader(r.Body)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	sourceID := "3120"
	resp, err := signer.SignWebAd(&skadnetwork.Impression{
		Version:          req.Version,
		AdNetworkID:      "example123.skadnetwork",
		SourceIdentifier: &sourceID,
		ITunesItemID:     525463029,
		Nonce:            req.Nonce,
		SourceDomain:     &req.SourceDomain,
		Timestamp:        time.Now().UnixMilli(),
	})
	if err != nil {
		http.Error(w, "signing failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
})
```

Use `ParseWebAdResponse*` and `signer.VerifyWebAd(resp)` / `skadnetwork.VerifyWebAdResponse(resp, pubKey)` to parse and verify a signed web ad response.

#### Signing errors

Key, signer setup, and standalone nonce encoding/decoding errors from `ParsePrivateKey`, `ParseDERPrivateKey`, `PrivateKeyFromECDSA`, `NewSigner`, `NewSignerFromECDSA`, `DecodeWebAdNonce`, and `EncodeWebAdNonce` are returned as standard errors (for example, malformed PEM/DER, a non-P-256 curve, or a malformed UUID/Base64URL nonce).

Impression and web ad validation, parsing, signing, and verification errors from `Impression.Validate`, `WebAdRequest.Validate`, `WebAdResponse.Validate`, `ParseWebAdRequest*`, `ParseWebAdResponse*`, `Signer.Sign`, `Signer.SignWebAd`, `Signer.Verify`, `Signer.VerifyWebAd`, `VerifyImpression`, and `VerifyWebAdResponse` (other than underlying `io.Reader` I/O errors from `*Reader` functions, `nil` signer errors, or ECDSA signing failures) return a `*ValidationError` with field-level `Issues`. Use `errors.Is` to match the category:

* `ErrInvalidJSON`: (from `ParseWebAdRequest*` or `ParseWebAdResponse*`) the input is not a single JSON object or has duplicate keys.
* `ErrUnsupportedVersion`: `version` is not one of `2.1`, `2.2`, `3.0`, or `4.0` (or `4.0` for web ads).
* `ErrSchemaViolation`: one or more fields are missing, invalid (such as an uppercase `nonce` or `ad_network_id`, a leading-zero `source_identifier` in `SignWebAd`, or an out-of-range `campaign_id`), or disallowed for the version or ad type.
* `ErrInvalidSignature`: (from `Signer.Verify`, `Signer.VerifyWebAd`, `VerifyImpression`, or `VerifyWebAdResponse`) the signature is not valid Base64, the public key is not NIST P-256, or signature verification failed.

```go
sig, err := signer.Sign(imp)
if err != nil {
	var valErr *skadnetwork.ValidationError
	if errors.As(err, &valErr) {
		for _, issue := range valErr.Issues {
			log.Printf("invalid impression field: %s", issue)
		}
	} else {
		log.Printf("signing failed: %v", err)
	}
}
```

## Command-line usage

The `skadnetwork` CLI provides two commands: `validate` (for install-validation postbacks) and `sign` (for ad impressions). Run `skadnetwork help <command>` for flags and exit codes.

### `skadnetwork validate`

Validates Apple SKAdNetwork install-validation postbacks (versions 2.0–4.0) from files or stdin:

```bash
# Validate one or more files
skadnetwork validate testdata/com.example-4.0.json testdata/example123-3.0.json

# Read from stdin
cat testdata/com.example-4.0.json | skadnetwork validate

# Allow unknown fields
skadnetwork validate -permissive postback.json

# Print the result as JSON, including the parsed postback
skadnetwork validate -json postback.json

# Print nothing, only set the exit code
skadnetwork validate -quiet postback.json

# Use your own public key (Base64 or PEM string, or @path/to/key.pem)
skadnetwork validate -public-key @key.pem postback.json

# Check fields only, skip the signature check
skadnetwork validate -skip-signature postback.json
```

Normally, valid postbacks are reported to stdout and problems to stderr. With `-json`, all validation results go to stdout.

Exit codes for `validate`:

* `0`: all postbacks are valid
* `1`: at least one postback is invalid (bad JSON, schema violation, or bad signature)
* `2`: wrong arguments, a file can't be read, the public key can't be parsed, or the postback version isn't supported

### `skadnetwork sign`

Signs Apple SKAdNetwork ad impressions (versions 2.1–4.0) from JSON files or stdin using a NIST P-256 private key (see [testdata/impressions/example123-4.0.json](testdata/impressions/example123-4.0.json) for the CLI input format):

```bash
# Sign an impression JSON file and print the Base64 signature
skadnetwork sign -private-key @company_private_key.pem testdata/impressions/example123-4.0.json

# Sign from stdin and output JSON (including the parsed impression, signature, and for 4.0 web ads, web_ad_response)
cat testdata/impressions/example.com-4.0-webad.json | skadnetwork sign -private-key @company_private_key.pem -json
```

Normally, Base64 signatures are printed to stdout and problems to stderr. With `-json`, all signing results go to stdout.

Exit codes for `sign`:

* `0`: all impressions were signed successfully
* `1`: at least one impression is invalid (bad JSON or schema violation)
* `2`: wrong arguments, missing or invalid private key, a file can't be read, signing failed, or the impression version isn't supported

## Apple documentation references

* [SKAdNetwork](https://developer.apple.com/documentation/storekit/skadnetwork)
* [Generating the signature to validate StoreKit-rendered ads](https://developer.apple.com/documentation/storekit/generating-the-signature-to-validate-storekit-rendered-ads)
* [Generating the signature to validate view-through ads](https://developer.apple.com/documentation/storekit/generating-the-signature-to-validate-view-through-ads)
* [Generating a signature for attributable web ads](https://developer.apple.com/documentation/skadnetworkforwebads/generating-a-signature-for-attributable-web-ads)
* [Identifying the parameters in install-validation postbacks](https://developer.apple.com/documentation/storekit/identifying-the-parameters-in-install-validation-postbacks)
* [Verifying an install-validation postback](https://developer.apple.com/documentation/storekit/verifying-an-install-validation-postback)
* [Combining parameters for previous SKAdNetwork postback versions](https://developer.apple.com/documentation/storekit/combining-parameters-for-previous-skadnetwork-postback-versions)
* [Receiving postbacks in multiple conversion windows](https://developer.apple.com/documentation/storekit/receiving-postbacks-in-multiple-conversion-windows)
* [SKAdNetwork release notes](https://developer.apple.com/documentation/storekit/skadnetwork-release-notes)

## License

Apache License 2.0, see [LICENSE](LICENSE).
