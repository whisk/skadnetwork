package skadnetwork

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// WebAdEngagementClickToAppStore is the standard source_engagement_type value
// sent by Safari in SKAdNetwork 4.0 attributable web ad requests.
const WebAdEngagementClickToAppStore = "click_to_App_Store"

// WebAdRequest represents Apple's SKAdNetwork for Web Ads AdImpressionRequest
// JSON payload sent by a device to an ad network's signing endpoint
// (/.well-known/skadnetwork/get-signed-payload).
type WebAdRequest struct {
	// Version is the SKAdNetwork version (currently "4.0").
	Version string `json:"version"`

	// SourceDomain is the lowercase registrable web domain (eTLD+1) serving the ad ("source_domain").
	SourceDomain string `json:"source_domain"`

	// SourceEngagementType describes the user interaction ("source_engagement_type",
	// for example [WebAdEngagementClickToAppStore]).
	SourceEngagementType string `json:"source_engagement_type"`

	// SourceNonce is the Base64URL-encoded 16-byte UUID from the web ad link ("source_nonce").
	SourceNonce string `json:"source_nonce"`

	// Nonce is the lowercase hyphenated UUID decoded from SourceNonce.
	// Populated automatically by [ParseWebAdRequest], [ParseWebAdRequestString],
	// and [ParseWebAdRequestReader]; use [DecodeWebAdNonce] when decoding SourceNonce manually.
	Nonce string `json:"-"`
}

// WebAdResponse represents Apple's SKAdNetwork for Web Ads AdImpressionResponse
// JSON payload returned by an ad network's signing endpoint.
//
// Marshal a *WebAdResponse directly with encoding/json to produce the exact
// snake_case JSON payload expected by Safari.
type WebAdResponse struct {
	// Version is the SKAdNetwork version ("4.0").
	Version string `json:"version"`

	// AdNetworkID is the registered lowercase ad network identifier ("ad_network_id").
	AdNetworkID string `json:"ad_network_id"`

	// SourceIdentifier is the 0–9999 hierarchical source identifier ("source_identifier").
	SourceIdentifier int `json:"source_identifier"`

	// ITunesItemID is the App Store item identifier of the advertised app ("itunes_item_id").
	ITunesItemID int64 `json:"itunes_item_id"`

	// Nonce is the lowercase hyphenated UUID decoded from [WebAdRequest.SourceNonce] ("nonce").
	Nonce string `json:"nonce"`

	// SourceDomain is the lowercase registrable web domain matching the request ("source_domain").
	SourceDomain string `json:"source_domain"`

	// Timestamp is the Unix time in milliseconds when the response was generated ("timestamp").
	Timestamp int64 `json:"timestamp"`

	// Signature is the Base64-encoded ASN.1 DER ECDSA-SHA256 signature ("signature").
	Signature string `json:"signature"`
}

var (
	allowedWebAdRequestFields = fieldSet(
		"version", "source_domain", "source_engagement_type", "source_nonce",
	)
	allowedWebAdResponseFields = fieldSet(
		"version", "ad_network_id", "source_identifier", "itunes_item_id",
		"nonce", "source_domain", "timestamp", "signature",
	)
)

// DecodeWebAdNonce decodes a Base64URL-encoded 16-byte SKAdNetwork web ad
// source_nonce (or attributionSourceNonce) into a lowercase hyphenated UUID string.
func DecodeWebAdNonce(sourceNonce string) (string, error) {
	if sourceNonce == "" {
		return "", errors.New("skadnetwork: empty source_nonce")
	}
	var raw []byte
	var err error
	if strings.ContainsRune(sourceNonce, '=') {
		raw, err = base64.URLEncoding.DecodeString(sourceNonce)
	} else {
		raw, err = base64.RawURLEncoding.DecodeString(sourceNonce)
	}
	if err != nil {
		return "", fmt.Errorf("skadnetwork: invalid base64url source_nonce: %w", err)
	}
	if len(raw) != 16 {
		return "", fmt.Errorf("skadnetwork: source_nonce must decode to 16 bytes, got %d", len(raw))
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

// EncodeWebAdNonce encodes a hyphenated UUID string into the unpadded 22-character
// Base64URL representation used in web ad attributionSourceNonce and source_nonce fields.
func EncodeWebAdNonce(uuid string) (string, error) {
	if !isValidUUID(uuid) {
		return "", errors.New("skadnetwork: invalid UUID")
	}
	compact := strings.ReplaceAll(uuid, "-", "")
	raw, err := hex.DecodeString(compact)
	if err != nil || len(raw) != 16 {
		return "", errors.New("skadnetwork: invalid UUID")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Validate checks that r satisfies Apple's SKAdNetwork 4.0 AdImpressionRequest rules.
// It validates the wire JSON fields and neither populates nor checks [WebAdRequest.Nonce].
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion] or
// [ErrSchemaViolation].
func (r *WebAdRequest) Validate() error {
	if r == nil {
		return newValidationError(ErrSchemaViolation, FieldIssue{Message: "nil web ad request"})
	}
	if r.Version == "" {
		return newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	if r.Version != "4.0" {
		return newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork web ad version %q (supported: 4.0)", r.Version),
		})
	}

	var issues []FieldIssue
	if r.SourceDomain == "" {
		issues = append(issues, FieldIssue{Field: "source_domain", Message: "missing required field"})
	} else if !isValidLowercaseHostname(r.SourceDomain) {
		issues = append(issues, FieldIssue{Field: "source_domain", Message: "must be a valid lowercase hostname"})
	}

	if r.SourceEngagementType == "" {
		issues = append(issues, FieldIssue{Field: "source_engagement_type", Message: "missing required field"})
	} else if !isValidAdNetworkID(r.SourceEngagementType) {
		issues = append(issues, FieldIssue{Field: "source_engagement_type", Message: "must be a non-empty identifier without whitespace"})
	}

	if r.SourceNonce == "" {
		issues = append(issues, FieldIssue{Field: "source_nonce", Message: "missing required field"})
	} else if _, err := DecodeWebAdNonce(r.SourceNonce); err != nil {
		issues = append(issues, FieldIssue{Field: "source_nonce", Message: "must be a valid base64url-encoded 16-byte UUID"})
	}

	if len(issues) > 0 {
		return newValidationError(ErrSchemaViolation, issues...)
	}
	return nil
}

// ParseWebAdRequest parses and validates an Apple SKAdNetwork for Web Ads
// AdImpressionRequest JSON payload.
//
// On failure it returns a [*ValidationError] wrapping [ErrInvalidJSON],
// [ErrUnsupportedVersion], or [ErrSchemaViolation].
func ParseWebAdRequest(data []byte) (*WebAdRequest, error) {
	rawFields, err := decodeRawObject(data)
	if err != nil {
		return nil, err
	}
	return parseAndValidateWebAdRequest(rawFields)
}

// ParseWebAdRequestString parses and validates an Apple SKAdNetwork for Web Ads
// AdImpressionRequest JSON string.
func ParseWebAdRequestString(s string) (*WebAdRequest, error) {
	return ParseWebAdRequest([]byte(s))
}

// ParseWebAdRequestReader reads and validates an Apple SKAdNetwork for Web Ads
// AdImpressionRequest JSON payload from r. Underlying reader I/O errors are
// returned directly.
func ParseWebAdRequestReader(r io.Reader) (*WebAdRequest, error) {
	if r == nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "nil reader"})
	}
	data, err := io.ReadAll(io.LimitReader(r, defaultMaxPostbackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > defaultMaxPostbackBytes {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{
			Message: fmt.Sprintf("web ad request exceeds maximum allowed size of %d bytes", defaultMaxPostbackBytes),
		})
	}
	return ParseWebAdRequest(data)
}

func parseAndValidateWebAdRequest(rawFields map[string]json.RawMessage) (*WebAdRequest, error) {
	rawVer, hasVer := rawFields["version"]
	if !hasVer {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	version, err := parseJSONString(rawVer)
	if err != nil {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: err.Error()})
	}
	if version != "4.0" {
		return nil, newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork web ad version %q (supported: 4.0)", version),
		})
	}

	req := &WebAdRequest{Version: version}
	var issues []FieldIssue

	var unknownKeys []string
	for k := range rawFields {
		if _, ok := allowedWebAdRequestFields[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		for _, k := range unknownKeys {
			issues = append(issues, FieldIssue{
				Field:   k,
				Message: "unknown or disallowed field for web ad request",
			})
		}
	}

	if v, ok := requireString(rawFields, "source_domain", &issues); ok {
		if !isValidLowercaseHostname(v) {
			issues = append(issues, FieldIssue{Field: "source_domain", Message: "must be a valid lowercase hostname"})
		} else {
			req.SourceDomain = v
		}
	}

	if v, ok := requireString(rawFields, "source_engagement_type", &issues); ok {
		if !isValidAdNetworkID(v) {
			issues = append(issues, FieldIssue{Field: "source_engagement_type", Message: "must be a non-empty identifier without whitespace"})
		} else {
			req.SourceEngagementType = v
		}
	}

	if v, ok := requireString(rawFields, "source_nonce", &issues); ok {
		if decoded, err := DecodeWebAdNonce(v); err != nil {
			issues = append(issues, FieldIssue{Field: "source_nonce", Message: "must be a valid base64url-encoded 16-byte UUID"})
		} else {
			req.SourceNonce = v
			req.Nonce = decoded
		}
	}

	if len(issues) > 0 {
		return nil, newValidationError(ErrSchemaViolation, issues...)
	}
	return req, nil
}

// Impression converts r into the corresponding SKAdNetwork 4.0 web ad [*Impression]
// (with FidelityType set to [FidelityStoreKitRendered]), or nil if r is nil.
func (r *WebAdResponse) Impression() *Impression {
	if r == nil {
		return nil
	}
	sourceID := strconv.Itoa(r.SourceIdentifier)
	domain := r.SourceDomain
	fidelity := FidelityStoreKitRendered
	return &Impression{
		Version:          r.Version,
		AdNetworkID:      r.AdNetworkID,
		SourceIdentifier: &sourceID,
		ITunesItemID:     r.ITunesItemID,
		Nonce:            r.Nonce,
		SourceDomain:     &domain,
		FidelityType:     &fidelity,
		Timestamp:        r.Timestamp,
	}
}

// SignableString returns the U+2063-joined UTF-8 parameter string signed by
// [WebAdResponse.Signature] (with fidelity_type fixed to 1), or "" if r is nil.
func (r *WebAdResponse) SignableString() string {
	if r == nil {
		return ""
	}
	return r.Impression().SignableString()
}

// Validate checks that r satisfies Apple's SKAdNetwork 4.0 AdImpressionResponse rules.
// It does not verify the cryptographic signature; use [Signer.VerifyWebAd] or
// [VerifyWebAdResponse] for signature verification.
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion] or
// [ErrSchemaViolation].
func (r *WebAdResponse) Validate() error {
	if r == nil {
		return newValidationError(ErrSchemaViolation, FieldIssue{Message: "nil web ad response"})
	}
	if r.Version == "" {
		return newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	if r.Version != "4.0" {
		return newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork web ad version %q (supported: 4.0)", r.Version),
		})
	}

	var issues []FieldIssue
	if r.AdNetworkID == "" {
		issues = append(issues, FieldIssue{Field: "ad_network_id", Message: "missing required field"})
	} else if !isValidLowercaseAdNetworkID(r.AdNetworkID) {
		issues = append(issues, FieldIssue{Field: "ad_network_id", Message: "must be a lowercase non-empty identifier without whitespace"})
	}

	if r.SourceIdentifier < 0 || r.SourceIdentifier > 9999 {
		issues = append(issues, FieldIssue{Field: "source_identifier", Message: "must be between 0 and 9999"})
	}

	if r.ITunesItemID < 1 {
		issues = append(issues, FieldIssue{Field: "itunes_item_id", Message: "must be >= 1"})
	}

	if r.Nonce == "" {
		issues = append(issues, FieldIssue{Field: "nonce", Message: "missing required field"})
	} else if !isValidLowercaseUUID(r.Nonce) {
		issues = append(issues, FieldIssue{Field: "nonce", Message: "must be a valid lowercase UUID"})
	}

	if r.SourceDomain == "" {
		issues = append(issues, FieldIssue{Field: "source_domain", Message: "missing required field"})
	} else if !isValidLowercaseHostname(r.SourceDomain) {
		issues = append(issues, FieldIssue{Field: "source_domain", Message: "must be a valid lowercase hostname"})
	}

	if r.Timestamp < 1 {
		issues = append(issues, FieldIssue{Field: "timestamp", Message: "must be >= 1"})
	}

	if r.Signature == "" {
		issues = append(issues, FieldIssue{Field: "signature", Message: "missing required field"})
	}

	if len(issues) > 0 {
		return newValidationError(ErrSchemaViolation, issues...)
	}
	return nil
}

// ParseWebAdResponse parses and validates an Apple SKAdNetwork for Web Ads
// AdImpressionResponse JSON payload. It checks JSON and schema rules without
// verifying the cryptographic signature; pass the result to [Signer.VerifyWebAd]
// or [VerifyWebAdResponse] to verify the signature.
//
// On failure it returns a [*ValidationError] wrapping [ErrInvalidJSON],
// [ErrUnsupportedVersion], or [ErrSchemaViolation].
func ParseWebAdResponse(data []byte) (*WebAdResponse, error) {
	rawFields, err := decodeRawObject(data)
	if err != nil {
		return nil, err
	}
	return parseAndValidateWebAdResponse(rawFields)
}

// ParseWebAdResponseString parses and validates an Apple SKAdNetwork for Web Ads
// AdImpressionResponse JSON string.
func ParseWebAdResponseString(s string) (*WebAdResponse, error) {
	return ParseWebAdResponse([]byte(s))
}

// ParseWebAdResponseReader reads and validates an Apple SKAdNetwork for Web Ads
// AdImpressionResponse JSON payload from r. Underlying reader I/O errors are
// returned directly.
func ParseWebAdResponseReader(r io.Reader) (*WebAdResponse, error) {
	if r == nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "nil reader"})
	}
	data, err := io.ReadAll(io.LimitReader(r, defaultMaxPostbackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > defaultMaxPostbackBytes {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{
			Message: fmt.Sprintf("web ad response exceeds maximum allowed size of %d bytes", defaultMaxPostbackBytes),
		})
	}
	return ParseWebAdResponse(data)
}

func parseAndValidateWebAdResponse(rawFields map[string]json.RawMessage) (*WebAdResponse, error) {
	rawVer, hasVer := rawFields["version"]
	if !hasVer {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	version, err := parseJSONString(rawVer)
	if err != nil {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: err.Error()})
	}
	if version != "4.0" {
		return nil, newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork web ad version %q (supported: 4.0)", version),
		})
	}

	resp := &WebAdResponse{Version: version}
	var issues []FieldIssue

	var unknownKeys []string
	for k := range rawFields {
		if _, ok := allowedWebAdResponseFields[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		for _, k := range unknownKeys {
			issues = append(issues, FieldIssue{
				Field:   k,
				Message: "unknown or disallowed field for web ad response",
			})
		}
	}

	if v, ok := requireString(rawFields, "ad_network_id", &issues); ok {
		if !isValidLowercaseAdNetworkID(v) {
			issues = append(issues, FieldIssue{Field: "ad_network_id", Message: "must be a lowercase non-empty identifier without whitespace"})
		} else {
			resp.AdNetworkID = v
		}
	}

	if v, ok := requireInt(rawFields, "source_identifier", &issues); ok {
		if v < 0 || v > 9999 {
			issues = append(issues, FieldIssue{Field: "source_identifier", Message: "must be between 0 and 9999"})
		} else {
			resp.SourceIdentifier = v
		}
	}

	if v, ok := requireInt64(rawFields, "itunes_item_id", &issues); ok {
		if v < 1 {
			issues = append(issues, FieldIssue{Field: "itunes_item_id", Message: "must be >= 1"})
		} else {
			resp.ITunesItemID = v
		}
	}

	if v, ok := requireString(rawFields, "nonce", &issues); ok {
		if !isValidLowercaseUUID(v) {
			issues = append(issues, FieldIssue{Field: "nonce", Message: "must be a valid lowercase UUID"})
		} else {
			resp.Nonce = v
		}
	}

	if v, ok := requireString(rawFields, "source_domain", &issues); ok {
		if !isValidLowercaseHostname(v) {
			issues = append(issues, FieldIssue{Field: "source_domain", Message: "must be a valid lowercase hostname"})
		} else {
			resp.SourceDomain = v
		}
	}

	if v, ok := requireInt64(rawFields, "timestamp", &issues); ok {
		if v < 1 {
			issues = append(issues, FieldIssue{Field: "timestamp", Message: "must be >= 1"})
		} else {
			resp.Timestamp = v
		}
	}

	if v, ok := requireString(rawFields, "signature", &issues); ok {
		if v == "" {
			issues = append(issues, FieldIssue{Field: "signature", Message: "must not be empty"})
		} else {
			resp.Signature = v
		}
	}

	if len(issues) > 0 {
		return nil, newValidationError(ErrSchemaViolation, issues...)
	}
	return resp, nil
}

// SignWebAd validates imp as an SKAdNetwork 4.0 attributable web ad impression,
// signs it with s's NIST P-256 private key, and returns an Apple-compliant
// [*WebAdResponse] ready to marshal directly to JSON.
//
// If imp.FidelityType is nil, SignWebAd signs with [FidelityStoreKitRendered] (1)
// without mutating imp. Because Apple's AdImpressionResponse encodes
// source_identifier as a JSON integer, imp.SourceIdentifier must not have leading
// zeros (for example, "0042" is rejected so the signed string matches the JSON integer).
//
// On validation failure it returns nil and a [*ValidationError] wrapping
// [ErrUnsupportedVersion] or [ErrSchemaViolation].
func (s *Signer) SignWebAd(imp *Impression) (*WebAdResponse, error) {
	if s == nil || s.key == nil {
		return nil, errors.New("skadnetwork: nil signer")
	}
	if imp == nil {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Message: "nil impression"})
	}
	if imp.Version == "" {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	if imp.Version != "4.0" {
		return nil, newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork web ad version %q (supported: 4.0)", imp.Version),
		})
	}

	// Copy imp so we can default FidelityType to 1 without mutating the caller's struct.
	copyImp := *imp
	if copyImp.FidelityType == nil {
		fidelity := FidelityStoreKitRendered
		copyImp.FidelityType = &fidelity
	}

	var issues []FieldIssue
	if err := copyImp.Validate(); err != nil {
		var valErr *ValidationError
		if errors.As(err, &valErr) {
			for _, iss := range valErr.Issues {
				// SignWebAd enforces web-ad-specific rules for source_app_id,
				// missing/mutually-exclusive source_domain, and fidelity_type below.
				if iss.Field == "source_app_id" || iss.Field == "fidelity_type" {
					continue
				}
				if iss.Field == "source_domain" && copyImp.SourceAppID != nil && copyImp.SourceDomain != nil &&
					iss.Message == "source_domain and source_app_id are mutually exclusive" {
					continue
				}
				issues = append(issues, iss)
			}
		} else {
			return nil, err
		}
	}

	if copyImp.SourceAppID != nil {
		issues = append(issues, FieldIssue{Field: "source_app_id", Message: "not allowed for web ads; set source_domain instead"})
	}
	if copyImp.SourceDomain == nil {
		issues = append(issues, FieldIssue{Field: "source_domain", Message: "missing required field for web ads"})
	}
	if *copyImp.FidelityType != FidelityStoreKitRendered {
		issues = append(issues, FieldIssue{Field: "fidelity_type", Message: "must be 1 for web ads"})
	}

	var sourceIDInt int
	if copyImp.SourceIdentifier != nil && isValidSourceIdentifier(*copyImp.SourceIdentifier, 1, 4) {
		sid := *copyImp.SourceIdentifier
		if len(sid) > 1 && sid[0] == '0' {
			issues = append(issues, FieldIssue{
				Field:   "source_identifier",
				Message: "must not have leading zeros in WebAdResponse (JSON integer)",
			})
		} else {
			sourceIDInt, _ = strconv.Atoi(sid)
		}
	}

	if len(issues) > 0 {
		return nil, newValidationError(ErrSchemaViolation, issues...)
	}

	sig, err := s.Sign(&copyImp)
	if err != nil {
		return nil, err
	}

	return &WebAdResponse{
		Version:          copyImp.Version,
		AdNetworkID:      copyImp.AdNetworkID,
		SourceIdentifier: sourceIDInt,
		ITunesItemID:     copyImp.ITunesItemID,
		Nonce:            copyImp.Nonce,
		SourceDomain:     *copyImp.SourceDomain,
		Timestamp:        copyImp.Timestamp,
		Signature:        sig,
	}, nil
}

// VerifyWebAd validates resp and verifies its cryptographic signature against s's public key.
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion],
// [ErrSchemaViolation], or [ErrInvalidSignature] (or a non-nil error if s is nil).
func (s *Signer) VerifyWebAd(resp *WebAdResponse) error {
	if s == nil || s.key == nil {
		return errors.New("skadnetwork: nil signer")
	}
	return VerifyWebAdResponse(resp, s.key.PublicKey())
}

// VerifyWebAdResponse validates resp and verifies its Base64-encoded ASN.1 DER
// ECDSA-SHA256 signature against pub (which must be a NIST P-256 public key).
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion],
// [ErrSchemaViolation], or [ErrInvalidSignature].
func VerifyWebAdResponse(resp *WebAdResponse, pub *PublicKey) error {
	if err := resp.Validate(); err != nil {
		return err
	}
	if pub == nil || pub.ecdsa == nil || pub.ecdsa.Curve != elliptic.P256() {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "signature",
			Message: "public key must be NIST P-256",
		})
	}
	sigBytes, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil || len(sigBytes) == 0 {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "signature",
			Message: "invalid base64 encoding",
		})
	}
	if !pub.VerifyASN1([]byte(resp.SignableString()), sigBytes) {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "signature",
			Message: "signature verification failed",
		})
	}
	return nil
}
