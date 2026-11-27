# skadnetwork

[![Go Reference](https://pkg.go.dev/badge/github.com/whisk/skadnetwork.svg)](https://pkg.go.dev/github.com/whisk/skadnetwork)

Go library and command-line tool for validating [Apple SKAdNetwork](https://developer.apple.com/documentation/storekit/skadnetwork) install-validation postbacks, versions 2.0, 2.1, 2.2, 3.0 and 4.0.

A postback is a JSON message that Apple sends to an ad network after an ad leads to an app install. This package checks that a postback was signed by Apple and that its contents comply with Apple's standards.

## Features

* Verifies Apple's signature for all supported versions, including 2.0.
* Verifies the schema, value ranges, and mutually exclusive fields.
* Strict (default) and permissive validation modes.
* Supports custom public keys for testing.
* No external dependencies. Requires Go 1.22 or newer.

## Limitations

* Unsigned fields (for example, `conversion-value`) are verified only for format and range, not for authenticity.
* SKAdNetwork 1.0 is not supported.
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

### Errors

Every error returned by `Validate` is a `*ValidationError`. Its `Issues` field lists the problems found, each with the field name and a message. To find out what kind of problem it is, use `errors.Is` with one of these values:

* `ErrInvalidJSON`: the input is not a single JSON object, has duplicate keys, or is too large.
* `ErrUnsupportedVersion`: the `version` field has a value this package doesn't support. This can mean that Apple released a new version, so you may want to keep such postbacks instead of dropping them.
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

### Options

To change the defaults, create a validator with `NewValidator`:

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

A validator can't be changed after it is created and can be used from multiple goroutines, so you can create one at startup and share it.

### HTTP handler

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

`ValidateReader` reads at most 64 KiB. Larger input is rejected with `ErrInvalidJSON`.

## Command-line usage

```bash
# Validate one or more files
skadnetwork testdata/com.example-4.0.json testdata/example123-3.0.json

# Read from stdin
cat testdata/com.example-4.0.json | skadnetwork

# Allow unknown fields
skadnetwork -permissive postback.json

# Print the result as JSON, including the parsed postback
skadnetwork -json postback.json

# Print nothing, only set the exit code
skadnetwork -quiet postback.json

# Use your own public key (Base64 or PEM string, or @path/to/key.pem)
skadnetwork -public-key @key.pem postback.json

# Check fields only, skip the signature check
skadnetwork -skip-signature postback.json
```

Normally, valid postbacks are reported to stdout and problems to stderr. With `-json`, all validation results go to stdout.

Exit codes:

* `0`: all postbacks are valid
* `1`: at least one postback is invalid (bad JSON, bad fields or bad signature)
* `2`: wrong arguments, a file can't be read, the public key can't be parsed, or the version isn't supported

## Apple documentation references

* [SKAdNetwork](https://developer.apple.com/documentation/storekit/skadnetwork)
* [Identifying the parameters in install-validation postbacks](https://developer.apple.com/documentation/storekit/identifying-the-parameters-in-install-validation-postbacks)
* [Verifying an install-validation postback](https://developer.apple.com/documentation/storekit/verifying-an-install-validation-postback)
* [Combining parameters for previous SKAdNetwork postback versions](https://developer.apple.com/documentation/storekit/combining-parameters-for-previous-skadnetwork-postback-versions)
* [Receiving postbacks in multiple conversion windows](https://developer.apple.com/documentation/storekit/receiving-postbacks-in-multiple-conversion-windows)
* [SKAdNetwork release notes](https://developer.apple.com/documentation/storekit/skadnetwork-release-notes)

## License

Apache License 2.0, see [LICENSE](LICENSE).
