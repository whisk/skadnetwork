// Package skadnetwork validates [Apple SKAdNetwork] (SKAN) install-validation
// postbacks for versions 2.0, 2.1, 2.2, 3.0, and 4.0.
//
// It verifies Apple's cryptographic ECDSA signature (NIST P-256 for versions
// 2.1–4.0 and NIST P-192 / prime192v1 for version 2.0) and checks every field
// against Apple's version-specific schema, type, range, format, and cross-field
// rules, with zero external dependencies.
//
// # Validating Postbacks
//
// For default strict validation with Apple's built-in public keys, call
// [Validate], [ValidateString], or [ValidateReader]:
//
//	postback, err := skadnetwork.Validate(jsonBytes)
//	if err != nil {
//		// handle invalid postback
//	}
//
// In HTTP servers, [ValidateReader] caps request bodies at 64 KiB before
// parsing.
//
// # Error Handling
//
// Validation failures return a [*ValidationError]. Use [errors.Is] to match the
// error category—[ErrInvalidJSON], [ErrUnsupportedVersion],
// [ErrSchemaViolation], or [ErrInvalidSignature]—and [errors.As] to inspect
// individual field problems in [ValidationError.Issues].
//
// # Custom Configuration
//
// Use [NewValidator] to configure validation behavior:
//
//   - [WithMode] with [ModePermissive] preserves unknown JSON fields in
//     [Postback.Extra] while enforcing all other schema and signature rules.
//   - [WithPublicKey] and [WithECDSAPublicKey] replace Apple's keys with a
//     custom key (for example, in unit or integration tests). Use
//     [ParsePublicKey] or [ParsePKIXPublicKey] to load P-256 or P-192 keys.
//   - [WithSkipSignatureVerification] disables signature verification in tests.
//
// A [Validator] is immutable after creation and safe for concurrent use across
// goroutines.
//
// [Apple SKAdNetwork]: https://developer.apple.com/documentation/storekit/skadnetwork
package skadnetwork
