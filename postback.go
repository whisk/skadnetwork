package skadnetwork

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

const invisibleSeparator = "\u2063"

// CoarseConversionValue represents the SKAdNetwork 4.0 coarse-conversion-value field.
type CoarseConversionValue string

// Allowed SKAdNetwork 4.0 coarse conversion values.
const (
	CoarseConversionLow    CoarseConversionValue = "low"
	CoarseConversionMedium CoarseConversionValue = "medium"
	CoarseConversionHigh   CoarseConversionValue = "high"
)

// Postback represents a parsed and validated Apple SKAdNetwork install-validation postback
// across versions 2.0, 2.1, 2.2, 3.0, and 4.0.
//
// Optional and version-dependent fields are pointers and are nil when omitted
// from the JSON payload.
type Postback struct {
	// Version is the SKAdNetwork version ("2.0", "2.1", "2.2", "3.0", or "4.0").
	Version string `json:"version"`

	// AdNetworkID is the registered ad network identifier ("ad-network-id").
	AdNetworkID string `json:"ad-network-id"`

	// CampaignID is the campaign identifier from 1 to 100 ("campaign-id", versions 2.0–3.0).
	CampaignID *int `json:"campaign-id,omitempty"`

	// SourceIdentifier is the 2- to 4-digit hierarchical source identifier ("source-identifier", version 4.0).
	SourceIdentifier *string `json:"source-identifier,omitempty"`

	// AppID is the App Store item identifier of the advertised app ("app-id").
	AppID int64 `json:"app-id"`

	// TransactionID is the unique UUID for this install validation ("transaction-id").
	TransactionID string `json:"transaction-id"`

	// Redownload reports whether the user previously downloaded the app ("redownload").
	Redownload bool `json:"redownload"`

	// SourceAppID is the App Store item identifier of the app that displayed the ad ("source-app-id").
	// Mutually exclusive with SourceDomain in version 4.0.
	SourceAppID *int64 `json:"source-app-id,omitempty"`

	// SourceDomain is the registrable web domain that displayed the web ad ("source-domain", version 4.0).
	// Mutually exclusive with SourceAppID.
	SourceDomain *string `json:"source-domain,omitempty"`

	// FidelityType indicates view-through (0) or StoreKit-rendered / web ad (1)
	// attribution ("fidelity-type", versions 2.2–4.0).
	FidelityType *int `json:"fidelity-type,omitempty"`

	// DidWin reports whether this ad impression won attribution ("did-win", versions 3.0–4.0).
	DidWin *bool `json:"did-win,omitempty"`

	// ConversionValue is the fine conversion value from 0 to 63 ("conversion-value",
	// not covered by attribution-signature).
	// Mutually exclusive with CoarseConversionValue in version 4.0.
	ConversionValue *int `json:"conversion-value,omitempty"`

	// CoarseConversionValue is the coarse conversion value ("coarse-conversion-value",
	// version 4.0, not covered by attribution-signature).
	// Mutually exclusive with ConversionValue.
	CoarseConversionValue *CoarseConversionValue `json:"coarse-conversion-value,omitempty"`

	// PostbackSequenceIndex is the conversion window index: 0, 1, or 2 ("postback-sequence-index", version 4.0).
	PostbackSequenceIndex *int `json:"postback-sequence-index,omitempty"`

	// CountryCode is the two-letter uppercase ISO 3166-1 alpha-2 country code
	// ("country-code", version 4.0, not covered by attribution-signature).
	CountryCode *string `json:"country-code,omitempty"`

	// AttributionSignature is Apple's Base64-encoded ASN.1 DER ECDSA signature ("attribution-signature").
	AttributionSignature string `json:"attribution-signature"`

	// Extra holds unparsed unknown JSON fields when validated with [ModePermissive].
	// It is nil in [ModeStrict] or when no unknown fields are present, and is omitted
	// when marshaling Postback to JSON.
	Extra map[string]json.RawMessage `json:"-"`
}

// SignableString constructs the UTF-8 parameter string joined by the Unicode invisible
// separator (U+2063, '\u2063') in Apple's version-specific field order for ECDSA verification,
// or "" if p is nil.
func (p *Postback) SignableString() string {
	if p == nil {
		return ""
	}
	var parts []string
	switch p.Version {
	case "4.0":
		parts = make([]string, 0, 10)
		parts = append(parts, p.Version, p.AdNetworkID)
		if p.SourceIdentifier != nil {
			parts = append(parts, *p.SourceIdentifier)
		}
		parts = append(parts,
			strconv.FormatInt(p.AppID, 10),
			p.TransactionID,
			strconv.FormatBool(p.Redownload),
		)
		if p.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*p.SourceAppID, 10))
		} else if p.SourceDomain != nil {
			parts = append(parts, *p.SourceDomain)
		}
		if p.FidelityType != nil {
			parts = append(parts, strconv.Itoa(*p.FidelityType))
		}
		if p.DidWin != nil {
			parts = append(parts, strconv.FormatBool(*p.DidWin))
		}
		if p.PostbackSequenceIndex != nil {
			parts = append(parts, strconv.Itoa(*p.PostbackSequenceIndex))
		}
	case "3.0":
		parts = make([]string, 0, 9)
		parts = append(parts, p.Version, p.AdNetworkID)
		if p.CampaignID != nil {
			parts = append(parts, strconv.Itoa(*p.CampaignID))
		}
		parts = append(parts,
			strconv.FormatInt(p.AppID, 10),
			p.TransactionID,
			strconv.FormatBool(p.Redownload),
		)
		if p.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*p.SourceAppID, 10))
		}
		if p.FidelityType != nil {
			parts = append(parts, strconv.Itoa(*p.FidelityType))
		}
		if p.DidWin != nil {
			parts = append(parts, strconv.FormatBool(*p.DidWin))
		}
	case "2.2":
		parts = make([]string, 0, 8)
		parts = append(parts, p.Version, p.AdNetworkID)
		if p.CampaignID != nil {
			parts = append(parts, strconv.Itoa(*p.CampaignID))
		}
		parts = append(parts,
			strconv.FormatInt(p.AppID, 10),
			p.TransactionID,
			strconv.FormatBool(p.Redownload),
		)
		if p.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*p.SourceAppID, 10))
		}
		if p.FidelityType != nil {
			parts = append(parts, strconv.Itoa(*p.FidelityType))
		}
	case "2.1", "2.0":
		parts = make([]string, 0, 7)
		parts = append(parts, p.Version, p.AdNetworkID)
		if p.CampaignID != nil {
			parts = append(parts, strconv.Itoa(*p.CampaignID))
		}
		parts = append(parts,
			strconv.FormatInt(p.AppID, 10),
			p.TransactionID,
			strconv.FormatBool(p.Redownload),
		)
		if p.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*p.SourceAppID, 10))
		}
	}
	return strings.Join(parts, invisibleSeparator)
}

var allowedFieldsByVersion = map[string]map[string]struct{}{
	"2.0": fieldSet(
		"version", "ad-network-id", "campaign-id", "app-id",
		"transaction-id", "redownload", "source-app-id",
		"conversion-value", "attribution-signature",
	),
	"2.1": fieldSet(
		"version", "ad-network-id", "campaign-id", "app-id",
		"transaction-id", "redownload", "source-app-id",
		"conversion-value", "attribution-signature",
	),
	"2.2": fieldSet(
		"version", "ad-network-id", "campaign-id", "app-id",
		"transaction-id", "redownload", "source-app-id",
		"fidelity-type", "conversion-value", "attribution-signature",
	),
	"3.0": fieldSet(
		"version", "ad-network-id", "campaign-id", "app-id",
		"transaction-id", "redownload", "source-app-id",
		"fidelity-type", "did-win", "conversion-value", "attribution-signature",
	),
	"4.0": fieldSet(
		"version", "ad-network-id", "source-identifier", "app-id",
		"transaction-id", "redownload", "source-app-id", "source-domain",
		"fidelity-type", "did-win", "conversion-value", "coarse-conversion-value",
		"postback-sequence-index", "country-code", "attribution-signature",
	),
}

func fieldSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

// decodeRawObject parses a top-level JSON object strictly:
// rejects non-objects (including null/arrays/primitives), duplicate keys, and trailing tokens.
func decodeRawObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))

	tok, err := dec.Token()
	if err != nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: fmt.Sprintf("malformed JSON: %v", err)})
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "must be a JSON object"})
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: fmt.Sprintf("malformed JSON key: %v", err)})
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "JSON object key must be a string"})
		}
		if _, exists := fields[key]; exists {
			return nil, newValidationError(ErrInvalidJSON, FieldIssue{Field: key, Message: "duplicate JSON key"})
		}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, newValidationError(ErrInvalidJSON, FieldIssue{Field: key, Message: fmt.Sprintf("malformed JSON value: %v", err)})
		}
		fields[key] = raw
	}

	// Consume closing '}'.
	if _, err := dec.Token(); err != nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: fmt.Sprintf("malformed JSON object closing: %v", err)})
	}

	// Ensure no trailing tokens exist.
	if _, err := dec.Token(); err != io.EOF {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "unexpected trailing data after JSON object"})
	}

	return fields, nil
}

func parseAndValidateFields(rawFields map[string]json.RawMessage, mode Mode) (*Postback, error) {
	rawVer, hasVer := rawFields["version"]
	if !hasVer {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	version, err := parseJSONString(rawVer)
	if err != nil {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: err.Error()})
	}

	allowed, supported := allowedFieldsByVersion[version]
	if !supported {
		return nil, newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork version %q", version),
		})
	}

	p := &Postback{Version: version}
	var issues []FieldIssue

	// Check unknown / disallowed keys in deterministic sorted order.
	var unknownKeys []string
	for k := range rawFields {
		if _, ok := allowed[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		if mode == ModeStrict {
			for _, k := range unknownKeys {
				issues = append(issues, FieldIssue{
					Field:   k,
					Message: fmt.Sprintf("unknown or disallowed field for version %s", version),
				})
			}
		} else {
			p.Extra = make(map[string]json.RawMessage, len(unknownKeys))
			for _, k := range unknownKeys {
				cp := make(json.RawMessage, len(rawFields[k]))
				copy(cp, rawFields[k])
				p.Extra[k] = cp
			}
		}
	}

	// Common required fields across all supported versions (2.0–4.0).
	if v, ok := requireString(rawFields, "ad-network-id", &issues); ok {
		if !isValidAdNetworkID(v) {
			issues = append(issues, FieldIssue{Field: "ad-network-id", Message: "must be a non-empty identifier without whitespace"})
		} else {
			p.AdNetworkID = v
		}
	}

	if v, ok := requireInt64(rawFields, "app-id", &issues); ok {
		if v < 1 {
			issues = append(issues, FieldIssue{Field: "app-id", Message: "must be >= 1"})
		} else {
			p.AppID = v
		}
	}

	if v, ok := requireString(rawFields, "transaction-id", &issues); ok {
		if !isValidUUID(v) {
			issues = append(issues, FieldIssue{Field: "transaction-id", Message: "must be a valid UUID"})
		} else {
			p.TransactionID = v
		}
	}

	if v, ok := requireBool(rawFields, "redownload", &issues); ok {
		p.Redownload = v
	}

	if v, ok := requireString(rawFields, "attribution-signature", &issues); ok {
		if v == "" {
			issues = append(issues, FieldIssue{Field: "attribution-signature", Message: "must not be empty"})
		} else {
			p.AttributionSignature = v
		}
	}

	// Common optional fields across all supported versions (2.0–4.0).
	if raw, exists := rawFields["source-app-id"]; exists {
		v, err := parseJSONInt64(raw)
		if err != nil {
			issues = append(issues, FieldIssue{Field: "source-app-id", Message: err.Error()})
		} else if v < 0 {
			issues = append(issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
		} else {
			p.SourceAppID = &v
		}
	}

	if raw, exists := rawFields["conversion-value"]; exists {
		v, err := parseJSONInt(raw)
		if err != nil {
			issues = append(issues, FieldIssue{Field: "conversion-value", Message: err.Error()})
		} else if v < 0 || v > 63 {
			issues = append(issues, FieldIssue{Field: "conversion-value", Message: "must be between 0 and 63"})
		} else {
			p.ConversionValue = &v
		}
	}

	// Version-specific required and optional fields.
	switch version {
	case "2.0", "2.1":
		parseCampaignID(rawFields, p, &issues)

	case "2.2":
		parseCampaignID(rawFields, p, &issues)
		parseFidelityType(rawFields, p, &issues)

	case "3.0":
		parseCampaignID(rawFields, p, &issues)
		parseFidelityType(rawFields, p, &issues)
		parseDidWin(rawFields, p, &issues)

		// Cross-field rules for 3.0.
		if p.DidWin != nil && !*p.DidWin {
			if p.SourceAppID != nil {
				issues = append(issues, FieldIssue{Field: "source-app-id", Message: "must not be present when did-win is false"})
			}
			if p.ConversionValue != nil {
				issues = append(issues, FieldIssue{Field: "conversion-value", Message: "must not be present when did-win is false"})
			}
		}

	case "4.0":
		if v, ok := requireString(rawFields, "source-identifier", &issues); ok {
			if !isValidSourceIdentifier(v, 2, 4) {
				issues = append(issues, FieldIssue{Field: "source-identifier", Message: "must be 2 to 4 ASCII digits"})
			} else {
				p.SourceIdentifier = &v
			}
		}
		parseFidelityType(rawFields, p, &issues)
		parseDidWin(rawFields, p, &issues)

		if v, ok := requireInt(rawFields, "postback-sequence-index", &issues); ok {
			if v < 0 || v > 2 {
				issues = append(issues, FieldIssue{Field: "postback-sequence-index", Message: "must be 0, 1, or 2"})
			} else {
				p.PostbackSequenceIndex = &v
			}
		}

		if raw, exists := rawFields["source-domain"]; exists {
			v, err := parseJSONString(raw)
			if err != nil {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: err.Error()})
			} else if !isValidHostname(v) {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: "must be a valid hostname"})
			} else {
				p.SourceDomain = &v
			}
		}

		if raw, exists := rawFields["coarse-conversion-value"]; exists {
			v, err := parseJSONString(raw)
			if err != nil {
				issues = append(issues, FieldIssue{Field: "coarse-conversion-value", Message: err.Error()})
			} else {
				cv := CoarseConversionValue(v)
				switch cv {
				case CoarseConversionLow, CoarseConversionMedium, CoarseConversionHigh:
					p.CoarseConversionValue = &cv
				default:
					issues = append(issues, FieldIssue{Field: "coarse-conversion-value", Message: `must be "low", "medium", or "high"`})
				}
			}
		}

		if raw, exists := rawFields["country-code"]; exists {
			v, err := parseJSONString(raw)
			if err != nil {
				issues = append(issues, FieldIssue{Field: "country-code", Message: err.Error()})
			} else if !isValidCountryCode(v) {
				issues = append(issues, FieldIssue{Field: "country-code", Message: "must be a two-letter uppercase ISO country code"})
			} else {
				p.CountryCode = &v
			}
		}

		// Cross-field rules for 4.0.
		if p.SourceAppID != nil && p.SourceDomain != nil {
			issues = append(issues, FieldIssue{Field: "source-domain", Message: "source-domain and source-app-id are mutually exclusive"})
		}
		if p.ConversionValue != nil && p.CoarseConversionValue != nil {
			issues = append(issues, FieldIssue{Field: "coarse-conversion-value", Message: "conversion-value and coarse-conversion-value are mutually exclusive"})
		}
		if p.DidWin != nil && !*p.DidWin {
			if p.SourceAppID != nil {
				issues = append(issues, FieldIssue{Field: "source-app-id", Message: "must not be present when did-win is false"})
			}
			if p.SourceDomain != nil {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: "must not be present when did-win is false"})
			}
			if p.ConversionValue != nil {
				issues = append(issues, FieldIssue{Field: "conversion-value", Message: "must not be present when did-win is false"})
			}
			if p.CoarseConversionValue != nil {
				issues = append(issues, FieldIssue{Field: "coarse-conversion-value", Message: "must not be present when did-win is false"})
			}
			if p.CountryCode != nil {
				issues = append(issues, FieldIssue{Field: "country-code", Message: "must not be present when did-win is false"})
			}
			if p.PostbackSequenceIndex != nil && *p.PostbackSequenceIndex != 0 {
				issues = append(issues, FieldIssue{Field: "postback-sequence-index", Message: "must be 0 when did-win is false"})
			}
		}
		if p.PostbackSequenceIndex != nil && *p.PostbackSequenceIndex > 0 {
			if p.ConversionValue != nil {
				issues = append(issues, FieldIssue{Field: "conversion-value", Message: "fine conversion-value is only allowed when postback-sequence-index is 0"})
			}
			if p.SourceAppID != nil {
				issues = append(issues, FieldIssue{Field: "source-app-id", Message: "source-app-id is only allowed when postback-sequence-index is 0"})
			}
			if p.SourceDomain != nil {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: "source-domain is only allowed when postback-sequence-index is 0"})
			}
			if p.CountryCode != nil {
				issues = append(issues, FieldIssue{Field: "country-code", Message: "country-code is only allowed when postback-sequence-index is 0"})
			}
			if p.SourceIdentifier != nil && len(*p.SourceIdentifier) != 2 {
				issues = append(issues, FieldIssue{Field: "source-identifier", Message: "must be exactly 2 digits when postback-sequence-index is 1 or 2"})
			}
		}
	}

	if len(issues) > 0 {
		return nil, newValidationError(ErrSchemaViolation, issues...)
	}
	return p, nil
}

func parseCampaignID(rawFields map[string]json.RawMessage, p *Postback, issues *[]FieldIssue) {
	if v, ok := requireInt(rawFields, "campaign-id", issues); ok {
		if v < 1 || v > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "must be between 1 and 100"})
		} else {
			p.CampaignID = &v
		}
	}
}

func parseFidelityType(rawFields map[string]json.RawMessage, p *Postback, issues *[]FieldIssue) {
	if v, ok := requireInt(rawFields, "fidelity-type", issues); ok {
		if v != 0 && v != 1 {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "must be 0 or 1"})
		} else {
			p.FidelityType = &v
		}
	}
}

func parseDidWin(rawFields map[string]json.RawMessage, p *Postback, issues *[]FieldIssue) {
	if v, ok := requireBool(rawFields, "did-win", issues); ok {
		p.DidWin = &v
	}
}

func requireString(fields map[string]json.RawMessage, name string, issues *[]FieldIssue) (string, bool) {
	raw, exists := fields[name]
	if !exists {
		*issues = append(*issues, FieldIssue{Field: name, Message: "missing required field"})
		return "", false
	}
	v, err := parseJSONString(raw)
	if err != nil {
		*issues = append(*issues, FieldIssue{Field: name, Message: err.Error()})
		return "", false
	}
	return v, true
}

func requireBool(fields map[string]json.RawMessage, name string, issues *[]FieldIssue) (bool, bool) {
	raw, exists := fields[name]
	if !exists {
		*issues = append(*issues, FieldIssue{Field: name, Message: "missing required field"})
		return false, false
	}
	v, err := parseJSONBool(raw)
	if err != nil {
		*issues = append(*issues, FieldIssue{Field: name, Message: err.Error()})
		return false, false
	}
	return v, true
}

func requireInt(fields map[string]json.RawMessage, name string, issues *[]FieldIssue) (int, bool) {
	raw, exists := fields[name]
	if !exists {
		*issues = append(*issues, FieldIssue{Field: name, Message: "missing required field"})
		return 0, false
	}
	v, err := parseJSONInt(raw)
	if err != nil {
		*issues = append(*issues, FieldIssue{Field: name, Message: err.Error()})
		return 0, false
	}
	return v, true
}

func requireInt64(fields map[string]json.RawMessage, name string, issues *[]FieldIssue) (int64, bool) {
	raw, exists := fields[name]
	if !exists {
		*issues = append(*issues, FieldIssue{Field: name, Message: "missing required field"})
		return 0, false
	}
	v, err := parseJSONInt64(raw)
	if err != nil {
		*issues = append(*issues, FieldIssue{Field: name, Message: err.Error()})
		return 0, false
	}
	return v, true
}

func parseJSONString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", fmt.Errorf("must be a string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", fmt.Errorf("must be a string")
	}
	return s, nil
}

func parseJSONBool(raw json.RawMessage) (bool, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("must be a boolean")
	}
}

func parseJSONInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, fmt.Errorf("must be an integer")
	}
	// Reject strings, booleans, floats, scientific notation, and leading '+'.
	if trimmed[0] == '+' {
		return 0, fmt.Errorf("must be an integer")
	}
	v, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("must be an integer")
	}
	return v, nil
}

func parseJSONInt(raw json.RawMessage) (int, error) {
	v, err := parseJSONInt64(raw)
	if err != nil {
		return 0, err
	}
	if int64(int(v)) != v {
		return 0, fmt.Errorf("integer out of range")
	}
	return int(v), nil
}

func isValidAdNetworkID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func isValidSourceIdentifier(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// isValidHostname validates an RFC 1035/1123 DNS hostname (no scheme, path, port, or spaces).
func isValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
