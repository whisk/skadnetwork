package skadnetwork

import (
	"fmt"
	"strconv"
	"strings"
)

// Allowed SKAdNetwork fidelity_type / fidelity-type values for ad impressions and postbacks (versions 2.2–4.0).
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
//
// Impression is a protocol-agnostic Go parameter struct rather than an Apple
// wire JSON format. For Apple's SKAdNetwork for Web Ads HTTP JSON payloads,
// use [WebAdRequest], [WebAdResponse], and [Signer.SignWebAd].
type Impression struct {
	// Version is the SKAdNetwork version ("2.1", "2.2", "3.0", or "4.0").
	Version string `json:"version"`

	// AdNetworkID is the registered lowercase ad network identifier ("ad_network_id").
	AdNetworkID string `json:"ad_network_id"`

	// CampaignID is the campaign identifier from 1 to 100 ("campaign_id", versions 2.1–3.0).
	// Must be nil in version 4.0.
	CampaignID *int `json:"campaign_id,omitempty"`

	// SourceIdentifier is the 1- to 4-digit hierarchical source identifier
	// ("source_identifier", version 4.0). Must be nil in versions 2.1–3.0.
	SourceIdentifier *string `json:"source_identifier,omitempty"`

	// ITunesItemID is the App Store item identifier of the advertised app ("itunes_item_id").
	ITunesItemID int64 `json:"itunes_item_id"`

	// Nonce is the unique lowercase UUID for this ad impression ("nonce").
	Nonce string `json:"nonce"`

	// SourceAppID is the App Store item identifier of the app displaying the ad
	// ("source_app_id", or 0 during development). Required in versions 2.1–3.0;
	// mutually exclusive with SourceDomain in version 4.0.
	SourceAppID *int64 `json:"source_app_id,omitempty"`

	// SourceDomain is the lowercase registrable web domain serving the web ad
	// ("source_domain", version 4.0). Mutually exclusive with SourceAppID.
	SourceDomain *string `json:"source_domain,omitempty"`

	// FidelityType indicates view-through (0) or StoreKit-rendered / web ad (1)
	// attribution ("fidelity_type", versions 2.2–4.0). Must be nil in version 2.1,
	// and must be 1 when SourceDomain is set in version 4.0.
	FidelityType *int `json:"fidelity_type,omitempty"`

	// Timestamp is the Unix time in milliseconds when the ad impression was generated ("timestamp").
	Timestamp int64 `json:"timestamp"`
}

var supportedImpressionVersions = map[string]struct{}{
	"2.1": {},
	"2.2": {},
	"3.0": {},
	"4.0": {},
}

// SignableString constructs the UTF-8 parameter string joined by the Unicode invisible
// separator (U+2063, '\u2063') in Apple's version-specific field order for ECDSA signing,
// or "" if imp is nil.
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
	if _, ok := supportedImpressionVersions[imp.Version]; !ok {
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

func validateImpressionCommonStruct(imp *Impression, issues *[]FieldIssue) {
	if imp.AdNetworkID == "" {
		*issues = append(*issues, FieldIssue{Field: "ad_network_id", Message: "missing required field"})
	} else if !isValidLowercaseAdNetworkID(imp.AdNetworkID) {
		*issues = append(*issues, FieldIssue{Field: "ad_network_id", Message: "must be a lowercase non-empty identifier without whitespace"})
	}

	if imp.ITunesItemID < 1 {
		*issues = append(*issues, FieldIssue{Field: "itunes_item_id", Message: "must be >= 1"})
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
			*issues = append(*issues, FieldIssue{Field: "campaign_id", Message: "missing required field"})
		} else if *imp.CampaignID < 1 || *imp.CampaignID > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign_id", Message: "must be between 1 and 100"})
		}
		if imp.SourceIdentifier != nil {
			*issues = append(*issues, FieldIssue{Field: "source_identifier", Message: "not allowed in version 2.1"})
		}
		if imp.SourceAppID == nil {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "missing required field"})
		} else if *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source_domain", Message: "not allowed in version 2.1"})
		}
		if imp.FidelityType != nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "not allowed in version 2.1"})
		}

	case "2.2", "3.0":
		if imp.CampaignID == nil {
			*issues = append(*issues, FieldIssue{Field: "campaign_id", Message: "missing required field"})
		} else if *imp.CampaignID < 1 || *imp.CampaignID > 100 {
			*issues = append(*issues, FieldIssue{Field: "campaign_id", Message: "must be between 1 and 100"})
		}
		if imp.SourceIdentifier != nil {
			*issues = append(*issues, FieldIssue{Field: "source_identifier", Message: fmt.Sprintf("not allowed in version %s", imp.Version)})
		}
		if imp.SourceAppID == nil {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "missing required field"})
		} else if *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source_domain", Message: fmt.Sprintf("not allowed in version %s", imp.Version)})
		}
		if imp.FidelityType == nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "missing required field"})
		} else if *imp.FidelityType != FidelityViewThrough && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "must be 0 or 1"})
		}

	case "4.0":
		if imp.CampaignID != nil {
			*issues = append(*issues, FieldIssue{Field: "campaign_id", Message: "not allowed in version 4.0"})
		}
		if imp.SourceIdentifier == nil {
			*issues = append(*issues, FieldIssue{Field: "source_identifier", Message: "missing required field"})
		} else if !isValidSourceIdentifier(*imp.SourceIdentifier, 1, 4) {
			*issues = append(*issues, FieldIssue{Field: "source_identifier", Message: "must be 1 to 4 ASCII digits"})
		}

		if imp.SourceAppID != nil && *imp.SourceAppID < 0 {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "must be >= 0"})
		}
		if imp.SourceDomain != nil && !isValidLowercaseHostname(*imp.SourceDomain) {
			*issues = append(*issues, FieldIssue{Field: "source_domain", Message: "must be a valid lowercase hostname"})
		}
		if imp.SourceAppID == nil && imp.SourceDomain == nil {
			*issues = append(*issues, FieldIssue{Field: "source_app_id", Message: "either source_app_id or source_domain is required"})
		} else if imp.SourceAppID != nil && imp.SourceDomain != nil {
			*issues = append(*issues, FieldIssue{Field: "source_domain", Message: "source_domain and source_app_id are mutually exclusive"})
		}

		if imp.FidelityType == nil {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "missing required field"})
		} else if *imp.FidelityType != FidelityViewThrough && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "must be 0 or 1"})
		} else if imp.SourceDomain != nil && *imp.FidelityType != FidelityStoreKitRendered {
			*issues = append(*issues, FieldIssue{Field: "fidelity_type", Message: "must be 1 when source_domain is set"})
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
