// Package skadnetwork validates [Apple SKAdNetwork] (SKAN) install-validation
// postbacks (versions 2.0, 2.1, 2.2, 3.0, and 4.0) and signs ad impressions
// (versions 2.1, 2.2, 3.0, and 4.0) with zero external dependencies.
//
// For postbacks, it verifies Apple's cryptographic ECDSA signature (NIST P-256
// for versions 2.1–4.0 and NIST P-192 / prime192v1 for version 2.0) and checks
// every field against Apple's version-specific schema, type, range, format, and
// cross-field rules.
//
// For ad impressions, it validates StoreKit-rendered, view-through, and
// attributable web ad parameters and signs them with an ad network's NIST P-256
// ECDSA private key.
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
// In HTTP servers, [ValidateReader] reads from an [io.Reader] and returns
// underlying I/O errors directly.
//
// Validation failures return a [*ValidationError]. Use [errors.Is] to match
// [ErrInvalidJSON], [ErrUnsupportedVersion], [ErrSchemaViolation], or
// [ErrInvalidSignature], and [errors.As] to inspect field-level
// [ValidationError.Issues].
//
// Use [NewValidator] to configure postback validation behavior:
//
//   - [WithMode] with [ModePermissive] preserves unknown JSON fields in
//     [Postback.Extra] while enforcing all other schema and signature rules.
//   - [WithPublicKey] and [WithECDSAPublicKey] replace Apple's keys with a
//     custom key (for example, in unit or integration tests). Use
//     [ParsePublicKey] or [ParsePKIXPublicKey] to load P-256 or P-192 keys.
//   - [WithSkipSignatureVerification] disables signature verification in tests.
//
// # Signing Ad Impressions
//
// Load your ad network's NIST P-256 private key with [ParsePrivateKey] (PEM or
// Base64 DER, PKCS#8 or SEC 1) and create a [Signer] with [NewSigner]:
//
//	privKey, err := skadnetwork.ParsePrivateKey(pemString)
//	if err != nil {
//		// handle key error
//	}
//	signer, err := skadnetwork.NewSigner(privKey)
//	if err != nil {
//		// handle signer error
//	}
//	sig, err := signer.Sign(impression)
//
// [Signer.Sign] validates every field of [Impression] before signing, returning
// a [*ValidationError] wrapping [ErrUnsupportedVersion] or [ErrSchemaViolation]
// on invalid parameters. [Signer.Verify] and [VerifyImpression] return
// [ErrInvalidSignature] when signature verification fails.
//
// For Apple's SKAdNetwork for Web Ads HTTP JSON endpoint, use
// [ParseWebAdRequest] / [ParseWebAdRequestReader] to decode Apple's
// AdImpressionRequest and its Base64URL source_nonce, [Signer.SignWebAd] to
// produce an Apple-compliant [*WebAdResponse] ready for encoding/json, and
// [ParseWebAdResponse] / [ParseWebAdResponseReader] together with
// [Signer.VerifyWebAd] or [VerifyWebAdResponse] to parse and verify a response
// signature. The *Reader functions return underlying [io.Reader] I/O errors
// directly.
//
// Both [Validator] and [Signer] are immutable after creation and safe for
// concurrent use across goroutines.
//
// [Apple SKAdNetwork]: https://developer.apple.com/documentation/storekit/skadnetwork
package skadnetwork
