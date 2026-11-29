package skadnetwork

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Allowed SKAdNetwork fidelity-type values for ad impressions and postbacks (versions 2.2–4.0).
const (
	// FidelityViewThrough indicates a custom view-through ad presentation (versions 2.2–4.0).
	FidelityViewThrough = 0

	// FidelityStoreKitRendered indicates a StoreKit-rendered ad (versions 2.2–4.0)
	// or an attributable web ad (version 4.0).
	FidelityStoreKitRendered = 1
)

// Impression represents the parameters of an Apple SKAdNetwork ad impression
// to be signed by an ad network for StoreKit-rendered ads (versions 2.1–4.0),
// view-through ads (versions 2.2–4.0), or attributable web ads (version 4.0).
type Impression struct {
	// Version is the SKAdNetwork version ("2.1", "2.2", "3.0", or "4.0").
	Version string `json:"version"`

	// AdNetworkID is the registered lowercase ad network identifier ("ad-network-id").
	AdNetworkID string `json:"ad-network-id"`

	// CampaignID is the campaign identifier from 1 to 100 ("campaign-id", versions 2.1–3.0).
	// Must be nil in version 4.0.
	CampaignID *int `json:"campaign-id,omitempty"`

	// SourceIdentifier is the 1- to 4-digit hierarchical source identifier
	// ("source-identifier", version 4.0). Must be nil in versions 2.1–3.0.
	SourceIdentifier *string `json:"source-identifier,omitempty"`

	// ITunesItemID is the App Store item identifier of the advertised app ("itunes-item-id").
	ITunesItemID int64 `json:"itunes-item-id"`

	// Nonce is the unique lowercase UUID for this ad impression ("nonce").
	Nonce string `json:"nonce"`

	// SourceAppID is the App Store item identifier of the app displaying the ad
	// ("source-app-id", or 0 during development). Required in versions 2.1–3.0;
	// mutually exclusive with SourceDomain in version 4.0.
	SourceAppID *int64 `json:"source-app-id,omitempty"`

	// SourceDomain is the lowercase registrable web domain serving the web ad
	// ("source-domain", version 4.0). Mutually exclusive with SourceAppID.
	SourceDomain *string `json:"source-domain,omitempty"`

	// FidelityType indicates view-through (0) or StoreKit-rendered / web ad (1)
	// attribution ("fidelity-type", versions 2.2–4.0). Must be nil in version 2.1,
	// and must be 1 when SourceDomain is set in version 4.0.
	FidelityType *int `json:"fidelity-type,omitempty"`

	// Timestamp is the Unix time in milliseconds when the ad impression was generated ("timestamp").
	Timestamp int64 `json:"timestamp"`
}

var allowedImpressionFieldsByVersion = map[string]map[string]struct{}{
	"2.1": fieldSet(
		"version", "ad-network-id", "campaign-id", "itunes-item-id",
		"nonce", "source-app-id", "timestamp",
	),
	"2.2": fieldSet(
		"version", "ad-network-id", "campaign-id", "itunes-item-id",
		"nonce", "source-app-id", "fidelity-type", "timestamp",
	),
	"3.0": fieldSet(
		"version", "ad-network-id", "campaign-id", "itunes-item-id",
		"nonce", "source-app-id", "fidelity-type", "timestamp",
	),
	"4.0": fieldSet(
		"version", "ad-network-id", "source-identifier", "itunes-item-id",
		"nonce", "source-app-id", "source-domain", "fidelity-type", "timestamp",
	),
}

// SignableString constructs the UTF-8 parameter string joined by the Unicode invisible
// separator (U+2063, '\u2063') in Apple's version-specific field order for ECDSA signing.
func (imp *Impression) SignableString() string {
	if imp == nil {
		return ""
	}
	var parts []string
	switch imp.Version {
	case "4.0":
		parts = make([]string, 0, 8)
		parts = append(parts, imp.Version, imp.AdNetworkID)
		if imp.SourceIdentifier != nil {
			parts = append(parts, *imp.SourceIdentifier)
		}
		parts = append(parts, strconv.FormatInt(imp.ITunesItemID, 10), imp.Nonce)
		if imp.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*imp.SourceAppID, 10))
		} else if imp.SourceDomain != nil {
			parts = append(parts, *imp.SourceDomain)
		}
		if imp.FidelityType != nil {
			parts = append(parts, strconv.Itoa(*imp.FidelityType))
		}
		parts = append(parts, strconv.FormatInt(imp.Timestamp, 10))

	case "3.0", "2.2":
		parts = make([]string, 0, 8)
		parts = append(parts, imp.Version, imp.AdNetworkID)
		if imp.CampaignID != nil {
			parts = append(parts, strconv.Itoa(*imp.CampaignID))
		}
		parts = append(parts, strconv.FormatInt(imp.ITunesItemID, 10), imp.Nonce)
		if imp.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*imp.SourceAppID, 10))
		}
		if imp.FidelityType != nil {
			parts = append(parts, strconv.Itoa(*imp.FidelityType))
		}
		parts = append(parts, strconv.FormatInt(imp.Timestamp, 10))

	case "2.1":
		parts = make([]string, 0, 7)
		parts = append(parts, imp.Version, imp.AdNetworkID)
		if imp.CampaignID != nil {
			parts = append(parts, strconv.Itoa(*imp.CampaignID))
		}
		parts = append(parts, strconv.FormatInt(imp.ITunesItemID, 10), imp.Nonce)
		if imp.SourceAppID != nil {
			parts = append(parts, strconv.FormatInt(*imp.SourceAppID, 10))
		}
		parts = append(parts, strconv.FormatInt(imp.Timestamp, 10))
	}
	return strings.Join(parts, invisibleSeparator)
}

// Validate checks that imp satisfies all SKAdNetwork structural, type, range, format,
// and cross-field rules for its version ("2.1", "2.2", "3.0", or "4.0").
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion] or
// [ErrSchemaViolation].
func (imp *Impression) Validate() error {
	if imp == nil {
		return newValidationError(ErrSchemaViolation, FieldIssue{Message: "nil impression"})
	}
	if imp.Version == "" {
		return newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	if _, ok := allowedImpressionFieldsByVersion[imp.Version]; !ok {
		return newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork impression version %q (supported: 2.1, 2.2, 3.0, 4.0)", imp.Version),
		})
	}

	var issues []FieldIssue
	validateImpressionCommonStruct(imp, &issues)
	validateImpressionVersionStruct(imp, &issues)

	if len(issues) > 0 {
		return newValidationError(ErrSchemaViolation, issues...)
	}
	return nil
}

// ParseImpression parses and validates an SKAdNetwork ad impression JSON payload
// (versions 2.1–4.0) in strict mode.
//
// On failure it returns a [*ValidationError] wrapping [ErrInvalidJSON],
// [ErrUnsupportedVersion], or [ErrSchemaViolation].
func ParseImpression(data []byte) (*Impression, error) {
	rawFields, err := decodeRawObject(data)
	if err != nil {
		return nil, err
	}
	return parseAndValidateImpressionFields(rawFields)
}

// ParseImpressionString parses and validates an SKAdNetwork ad impression JSON string.
func ParseImpressionString(s string) (*Impression, error) {
	return ParseImpression([]byte(s))
}

// ParseImpressionReader reads and validates an SKAdNetwork ad impression JSON payload
// from r (up to 64 KiB).
func ParseImpressionReader(r io.Reader) (*Impression, error) {
	if r == nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "nil reader"})
	}
	data, err := io.ReadAll(io.LimitReader(r, defaultMaxPostbackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > defaultMaxPostbackBytes {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{
			Message: fmt.Sprintf("impression exceeds maximum allowed size of %d bytes", defaultMaxPostbackBytes),
		})
	}
	return ParseImpression(data)
}

func parseAndValidateImpressionFields(rawFields map[string]json.RawMessage) (*Impression, error) {
	rawVer, hasVer := rawFields["version"]
	if !hasVer {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: "missing required field"})
	}
	version, err := parseJSONString(rawVer)
	if err != nil {
		return nil, newValidationError(ErrSchemaViolation, FieldIssue{Field: "version", Message: err.Error()})
	}

	allowed, supported := allowedImpressionFieldsByVersion[version]
	if !supported {
		return nil, newValidationError(ErrUnsupportedVersion, FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork impression version %q (supported: 2.1, 2.2, 3.0, 4.0)", version),
		})
	}

	imp := &Impression{Version: version}
	var issues []FieldIssue

	var unknownKeys []string
	for k := range rawFields {
		if _, ok := allowed[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		for _, k := range unknownKeys {
			issues = append(issues, FieldIssue{
				Field:   k,
				Message: fmt.Sprintf("unknown or disallowed field for impression version %s", version),
			})
		}
	}

	if v, ok := requireString(rawFields, "ad-network-id", &issues); ok {
		if !isValidLowercaseAdNetworkID(v) {
			issues = append(issues, FieldIssue{Field: "ad-network-id", Message: "must be a lowercase non-empty identifier without whitespace"})
		} else {
			imp.AdNetworkID = v
		}
	}

	if v, ok := requireInt64(rawFields, "itunes-item-id", &issues); ok {
		if v < 1 {
			issues = append(issues, FieldIssue{Field: "itunes-item-id", Message: "must be >= 1"})
		} else {
			imp.ITunesItemID = v
		}
	}

	if v, ok := requireString(rawFields, "nonce", &issues); ok {
		if !isValidLowercaseUUID(v) {
			issues = append(issues, FieldIssue{Field: "nonce", Message: "must be a valid lowercase UUID"})
		} else {
			imp.Nonce = v
		}
	}

	if v, ok := requireInt64(rawFields, "timestamp", &issues); ok {
		if v < 1 {
			issues = append(issues, FieldIssue{Field: "timestamp", Message: "must be >= 1"})
		} else {
			imp.Timestamp = v
		}
	}

	switch version {
	case "2.1":
		parseImpressionCampaignID(rawFields, imp, &issues)
		parseImpressionRequiredSourceAppID(rawFields, imp, &issues)

	case "2.2", "3.0":
		parseImpressionCampaignID(rawFields, imp, &issues)
		parseImpressionRequiredSourceAppID(rawFields, imp, &issues)
		parseImpressionFidelityType(rawFields, imp, &issues)

	case "4.0":
		if v, ok := requireString(rawFields, "source-identifier", &issues); ok {
			if !isValidSourceIdentifier(v, 1, 4) {
				issues = append(issues, FieldIssue{Field: "source-identifier", Message: "must be 1 to 4 ASCII digits"})
			} else {
				imp.SourceIdentifier = &v
			}
		}

		_, hasSourceApp := rawFields["source-app-id"]
		_, hasSourceDomain := rawFields["source-domain"]

		if hasSourceApp {
			v, err := parseJSONInt64(rawFields["source-app-id"])
			if err != nil {
				issues = append(issues, FieldIssue{Field: "source-app-id", Message: err.Error()})
			} else if v < 0 {
				issues = append(issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
			} else {
				imp.SourceAppID = &v
			}
		}
		if hasSourceDomain {
			v, err := parseJSONString(rawFields["source-domain"])
			if err != nil {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: err.Error()})
			} else if !isValidLowercaseHostname(v) {
				issues = append(issues, FieldIssue{Field: "source-domain", Message: "must be a valid lowercase hostname"})
			} else {
				imp.SourceDomain = &v
			}
		}

		if !hasSourceApp && !hasSourceDomain {
			issues = append(issues, FieldIssue{Field: "source-app-id", Message: "either source-app-id or source-domain is required"})
		} else if hasSourceApp && hasSourceDomain {
			issues = append(issues, FieldIssue{Field: "source-domain", Message: "source-domain and source-app-id are mutually exclusive"})
		}

		parseImpressionFidelityType(rawFields, imp, &issues)
		if hasSourceDomain && imp.FidelityType != nil && *imp.FidelityType != FidelityStoreKitRendered {
			issues = append(issues, FieldIssue{Field: "fidelity-type", Message: "must be 1 when source-domain is set"})
		}
	}

	if len(issues) > 0 {
		return nil, newValidationError(ErrSchemaViolation, issues...)
	}
	return imp, nil
}

func validateImpressionCommonStruct(imp *Impression, issues *[]FieldIssue) {
	if imp.AdNetworkID == "" {
		*issues = append(*issues, FieldIssue{Field: "ad-network-id", Message: "missing required field"})
	} else if !isValidLowercaseAdNetworkID(imp.AdNetworkID) {
		*issues = append(*issues, FieldIssue{Field: "ad-network-id", Message: "must be a lowercase non-empty identifier without whitespace"})
	}

	if imp.ITunesItemID < 1 {
		*issues = append(*issues, FieldIssue{Field: "itunes-item-id", Message: "must be >= 1"})
	}

	if imp.Nonce == "" {
		*issues = append(*issues, FieldIssue{Field: "nonce", Message: "missing required field"})
	} else if !isValidLowercaseUUID(imp.Nonce) {
		*issues = append(*issues, FieldIssue{Field: "nonce", Message: "must be a valid lowercase UUID"})
	}

	if imp.Timestamp < 1 {
		*issues = append(*issues, FieldIssue{Field: "timestamp", Message: "must be >= 1"})
	}
}

func validateImpressionVersionStruct(imp *Impression, issues *[]FieldIssue) {
	switch imp.Version {
	case "2.1":
		if imp.CampaignID == nil {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "missing required field"})
		} else if *imp.CampaignID < 1 || *imp.CampaignID > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "must be between 1 and 100"})
		}
		if imp.SourceIdentifier != nil {
			*issues = append(*issues, FieldIssue{Field: "source-identifier", Message: "not allowed in version 2.1"})
		}
		if imp.SourceAppID == nil {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "missing required field"})
		} else if *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source-domain", Message: "not allowed in version 2.1"})
		}
		if imp.FidelityType != nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "not allowed in version 2.1"})
		}

	case "2.2", "3.0":
		if imp.CampaignID == nil {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "missing required field"})
		} else if *imp.CampaignID < 1 || *imp.CampaignID > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "must be between 1 and 100"})
		}
		if imp.SourceIdentifier != nil {
			*issues = append(*issues, FieldIssue{Field: "source-identifier", Message: fmt.Sprintf("not allowed in version %s", imp.Version)})
		}
		if imp.SourceAppID == nil {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "missing required field"})
		} else if *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source-domain", Message: fmt.Sprintf("not allowed in version %s", imp.Version)})
		}
		if imp.FidelityType == nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "missing required field"})
		} else if *imp.FidelityType != FidelityViewThrough && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "must be 0 or 1"})
		}

	case "4.0":
		if imp.CampaignID != nil {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "not allowed in version 4.0"})
		}
		if imp.SourceIdentifier == nil {
			*issues = append(*issues, FieldIssue{Field: "source-identifier", Message: "missing required field"})
		} else if !isValidSourceIdentifier(*imp.SourceIdentifier, 1, 4) {
			*issues = append(*issues, FieldIssue{Field: "source-identifier", Message: "must be 1 to 4 ASCII digits"})
		}

		if imp.SourceAppID != nil && *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil && !isValidLowercaseHostname(*imp.SourceDomain) {
			*issues = append(*issues, FieldIssue{Field: "source-domain", Message: "must be a valid lowercase hostname"})
		}
		if imp.SourceAppID == nil && imp.SourceDomain == nil {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "either source-app-id or source-domain is required"})
		} else if imp.SourceAppID != nil && imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source-domain", Message: "source-domain and source-app-id are mutually exclusive"})
		}

		if imp.FidelityType == nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "missing required field"})
		} else if *imp.FidelityType != FidelityViewThrough && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "must be 0 or 1"})
		} else if imp.SourceDomain != nil && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "must be 1 when source-domain is set"})
		}
	}
}

func parseImpressionCampaignID(rawFields map[string]json.RawMessage, imp *Impression, issues *[]FieldIssue) {
	if v, ok := requireInt(rawFields, "campaign-id", issues); ok {
		if v < 1 || v > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign-id", Message: "must be between 1 and 100"})
		} else {
			imp.CampaignID = &v
		}
	}
}

func parseImpressionRequiredSourceAppID(rawFields map[string]json.RawMessage, imp *Impression, issues *[]FieldIssue) {
	if v, ok := requireInt64(rawFields, "source-app-id", issues); ok {
		if v < 0 {
			*issues = append(*issues, FieldIssue{Field: "source-app-id", Message: "must be >= 0"})
		} else {
			imp.SourceAppID = &v
		}
	}
}

func parseImpressionFidelityType(rawFields map[string]json.RawMessage, imp *Impression, issues *[]FieldIssue) {
	if v, ok := requireInt(rawFields, "fidelity-type", issues); ok {
		if v != FidelityViewThrough && v != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity-type", Message: "must be 0 or 1"})
		} else {
			imp.FidelityType = &v
		}
	}
}

func isValidLowercaseAdNetworkID(s string) bool {
	if !isValidAdNetworkID(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return false
		}
	}
	return true
}

func isValidLowercaseUUID(s string) bool {
	if !isValidUUID(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'F' {
			return false
		}
	}
	return true
}

func isValidLowercaseHostname(s string) bool {
	if !isValidHostname(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return false
		}
	}
	return true
}
