// Package impressionjson provides strict JSON decoding of [skadnetwork.Impression]
// payloads for the CLI and WebAssembly playground.
//
// Apple does not define a single JSON schema across all SKAdNetwork impression
// types (in-app ads use native StoreKit APIs, and web ads use [skadnetwork.WebAdResponse]).
// This package parses the snake_case JSON representation matching [skadnetwork.Impression]
// struct tags.
package impressionjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"

	"github.com/whisk/skadnetwork"
)

const maxImpressionBytes = 64 << 10 // 64 KiB safety limit for ParseReader

var allowedFieldsByVersion = map[string]map[string]struct{}{
	"2.1": fieldSet(
		"version", "ad_network_id", "campaign_id", "itunes_item_id",
		"nonce", "source_app_id", "timestamp",
	),
	"2.2": fieldSet(
		"version", "ad_network_id", "campaign_id", "itunes_item_id",
		"nonce", "source_app_id", "fidelity_type", "timestamp",
	),
	"3.0": fieldSet(
		"version", "ad_network_id", "campaign_id", "itunes_item_id",
		"nonce", "source_app_id", "fidelity_type", "timestamp",
	),
	"4.0": fieldSet(
		"version", "ad_network_id", "source_identifier", "itunes_item_id",
		"nonce", "source_app_id", "source_domain", "fidelity_type", "timestamp",
	),
}

func fieldSet(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

// Parse strictly decodes and validates an SKAdNetwork ad impression JSON payload
// (versions 2.1–4.0) using snake_case field names matching [skadnetwork.Impression].
func Parse(data []byte) (*skadnetwork.Impression, error) {
	rawFields, err := decodeRawObject(data)
	if err != nil {
		return nil, err
	}
	return parseAndValidateFields(rawFields)
}

// ParseString strictly decodes and validates an SKAdNetwork ad impression JSON string.
func ParseString(s string) (*skadnetwork.Impression, error) {
	return Parse([]byte(s))
}

// ParseReader reads and validates an SKAdNetwork ad impression JSON payload from r.
// Underlying reader I/O errors are returned directly.
func ParseReader(r io.Reader) (*skadnetwork.Impression, error) {
	if r == nil {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: "nil reader"})
	}
	data, err := io.ReadAll(io.LimitReader(r, maxImpressionBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImpressionBytes {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{
			Message: fmt.Sprintf("impression exceeds maximum allowed size of %d bytes", maxImpressionBytes),
		})
	}
	return Parse(data)
}

func newValidationError(kind error, issues ...skadnetwork.FieldIssue) *skadnetwork.ValidationError {
	return &skadnetwork.ValidationError{
		Kind:   kind,
		Issues: issues,
	}
}

func decodeRawObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))

	tok, err := dec.Token()
	if err != nil {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: fmt.Sprintf("malformed JSON: %v", err)})
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: "must be a JSON object"})
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: fmt.Sprintf("malformed JSON key: %v", err)})
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: "JSON object key must be a string"})
		}
		if _, exists := fields[key]; exists {
			return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Field: key, Message: "duplicate JSON key"})
		}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Field: key, Message: fmt.Sprintf("malformed JSON value: %v", err)})
		}
		fields[key] = raw
	}

	if _, err := dec.Token(); err != nil {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: fmt.Sprintf("malformed JSON object closing: %v", err)})
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, newValidationError(skadnetwork.ErrInvalidJSON, skadnetwork.FieldIssue{Message: "unexpected trailing data after JSON object"})
	}

	return fields, nil
}

func parseAndValidateFields(rawFields map[string]json.RawMessage) (*skadnetwork.Impression, error) {
	rawVer, hasVer := rawFields["version"]
	if !hasVer {
		return nil, newValidationError(skadnetwork.ErrSchemaViolation, skadnetwork.FieldIssue{Field: "version", Message: "missing required field"})
	}
	version, err := parseJSONString(rawVer)
	if err != nil {
		return nil, newValidationError(skadnetwork.ErrSchemaViolation, skadnetwork.FieldIssue{Field: "version", Message: err.Error()})
	}

	allowed, supported := allowedFieldsByVersion[version]
	if !supported {
		return nil, newValidationError(skadnetwork.ErrUnsupportedVersion, skadnetwork.FieldIssue{
			Field:   "version",
			Message: fmt.Sprintf("unsupported SKAdNetwork impression version %q (supported: 2.1, 2.2, 3.0, 4.0)", version),
		})
	}

	imp := &skadnetwork.Impression{Version: version}
	var typeIssues []skadnetwork.FieldIssue
	badType := make(map[string]bool)

	var unknownKeys []string
	for k := range rawFields {
		if _, ok := allowed[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		for _, k := range unknownKeys {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{
				Field:   k,
				Message: fmt.Sprintf("unknown or disallowed field for impression version %s", version),
			})
		}
	}

	if raw, ok := rawFields["ad_network_id"]; ok {
		v, err := parseJSONString(raw)
		if err != nil {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "ad_network_id", Message: err.Error()})
			badType["ad_network_id"] = true
		} else {
			imp.AdNetworkID = v
		}
	}

	if raw, ok := rawFields["itunes_item_id"]; ok {
		v, err := parseJSONInt64(raw)
		if err != nil {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "itunes_item_id", Message: err.Error()})
			badType["itunes_item_id"] = true
		} else {
			imp.ITunesItemID = v
		}
	}

	if raw, ok := rawFields["nonce"]; ok {
		v, err := parseJSONString(raw)
		if err != nil {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "nonce", Message: err.Error()})
			badType["nonce"] = true
		} else {
			imp.Nonce = v
		}
	}

	if raw, ok := rawFields["timestamp"]; ok {
		v, err := parseJSONInt64(raw)
		if err != nil {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "timestamp", Message: err.Error()})
			badType["timestamp"] = true
		} else {
			imp.Timestamp = v
		}
	}

	if _, ok := allowed["campaign_id"]; ok {
		if raw, exists := rawFields["campaign_id"]; exists {
			v, err := parseJSONInt(raw)
			if err != nil {
				typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "campaign_id", Message: err.Error()})
				badType["campaign_id"] = true
			} else {
				imp.CampaignID = &v
			}
		}
	}

	if _, ok := allowed["source_identifier"]; ok {
		if raw, exists := rawFields["source_identifier"]; exists {
			v, err := parseJSONString(raw)
			if err != nil {
				typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "source_identifier", Message: err.Error()})
				badType["source_identifier"] = true
			} else {
				imp.SourceIdentifier = &v
			}
		}
	}

	if _, ok := allowed["source_app_id"]; ok {
		if raw, exists := rawFields["source_app_id"]; exists {
			v, err := parseJSONInt64(raw)
			if err != nil {
				typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "source_app_id", Message: err.Error()})
				badType["source_app_id"] = true
			} else {
				imp.SourceAppID = &v
			}
		}
	}

	if _, ok := allowed["source_domain"]; ok {
		if raw, exists := rawFields["source_domain"]; exists {
			v, err := parseJSONString(raw)
			if err != nil {
				typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "source_domain", Message: err.Error()})
				badType["source_domain"] = true
			} else {
				imp.SourceDomain = &v
			}
		}
	}

	if _, ok := allowed["fidelity_type"]; ok {
		if raw, exists := rawFields["fidelity_type"]; exists {
			v, err := parseJSONInt(raw)
			if err != nil {
				typeIssues = append(typeIssues, skadnetwork.FieldIssue{Field: "fidelity_type", Message: err.Error()})
				badType["fidelity_type"] = true
			} else {
				imp.FidelityType = &v
			}
		}
	}

	// Combine JSON type/unknown-key issues with structural/domain validation from imp.Validate(),
	// skipping duplicate "missing required field" errors on fields that already failed type parsing.
	if err := imp.Validate(); err != nil {
		if valErr, ok := err.(*skadnetwork.ValidationError); ok {
			for _, issue := range valErr.Issues {
				if badType[issue.Field] {
					continue
				}
				// Avoid false "either source_app_id or source_domain is required" if one of them was present with a bad type.
				if issue.Field == "source_app_id" && (badType["source_app_id"] || badType["source_domain"]) {
					continue
				}
				typeIssues = append(typeIssues, issue)
			}
		} else {
			return nil, err
		}
	}

	// If both source_app_id and source_domain were present in v4.0 JSON (even with bad types), report mutual exclusion.
	if version == "4.0" {
		_, hasApp := rawFields["source_app_id"]
		_, hasDom := rawFields["source_domain"]
		if hasApp && hasDom && (badType["source_app_id"] || badType["source_domain"]) {
			typeIssues = append(typeIssues, skadnetwork.FieldIssue{
				Field:   "source_domain",
				Message: "source_domain and source_app_id are mutually exclusive",
			})
		}
	}

	if len(typeIssues) > 0 {
		return nil, newValidationError(skadnetwork.ErrSchemaViolation, typeIssues...)
	}
	return imp, nil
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

func parseJSONInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '+' {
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
