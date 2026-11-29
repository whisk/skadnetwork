package wasm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/whisk/skadnetwork"
	"github.com/whisk/skadnetwork/internal/impressionjson"
)

// ValidateRequest describes a postback validation call from the browser UI.
type ValidateRequest struct {
	Payload       string `json:"payload"`
	Permissive    bool   `json:"permissive"`
	SkipSignature bool   `json:"skipSignature"`
	PublicKey     string `json:"publicKey"`
}

// ValidateResponse contains the structured postback validation outcome.
type ValidateResponse struct {
	Valid            bool                       `json:"valid"`
	ErrorKind        string                     `json:"errorKind,omitempty"`
	ErrorMessage     string                     `json:"errorMessage,omitempty"`
	Issues           []skadnetwork.FieldIssue   `json:"issues,omitempty"`
	Postback         *skadnetwork.Postback      `json:"postback,omitempty"`
	Extra            map[string]json.RawMessage `json:"extra,omitempty"`
	SignableString   string                     `json:"signableString,omitempty"`
	SignableParts    []string                   `json:"signableParts,omitempty"`
	SignatureSkipped bool                       `json:"signatureSkipped,omitempty"`
	UsingCustomKey   bool                       `json:"usingCustomKey,omitempty"`
}

// SignPostbackResponse contains a test-signed postback and the generated public key PEM.
type SignPostbackResponse struct {
	OK             bool                     `json:"ok"`
	SignedPayload  string                   `json:"signedPayload,omitempty"`
	PublicKeyPEM   string                   `json:"publicKeyPEM,omitempty"`
	SignableString string                   `json:"signableString,omitempty"`
	ErrorMessage   string                   `json:"errorMessage,omitempty"`
	Issues         []skadnetwork.FieldIssue `json:"issues,omitempty"`
}

// SignImpressionRequest describes an ad impression signing call from the browser UI.
type SignImpressionRequest struct {
	Payload    string `json:"payload"`
	PrivateKey string `json:"privateKey"`
}

// SignImpressionResponse contains the signed ad impression result.
type SignImpressionResponse struct {
	Valid          bool                       `json:"valid"`
	ErrorKind      string                     `json:"errorKind,omitempty"`
	ErrorMessage   string                     `json:"errorMessage,omitempty"`
	Issues         []skadnetwork.FieldIssue   `json:"issues,omitempty"`
	Impression     *skadnetwork.Impression    `json:"impression,omitempty"`
	WebAdResponse  *skadnetwork.WebAdResponse `json:"webAdResponse,omitempty"`
	Signature      string                     `json:"signature,omitempty"`
	SignableString string                     `json:"signableString,omitempty"`
	SignableParts  []string                   `json:"signableParts,omitempty"`
}

// VerifyImpressionRequest describes an ad impression signature verification call.
type VerifyImpressionRequest struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	PublicKey string `json:"publicKey"`
}

// VerifyImpressionResponse contains the ad impression verification result.
type VerifyImpressionResponse struct {
	Valid          bool                     `json:"valid"`
	ErrorKind      string                   `json:"errorKind,omitempty"`
	ErrorMessage   string                   `json:"errorMessage,omitempty"`
	Issues         []skadnetwork.FieldIssue `json:"issues,omitempty"`
	Impression     *skadnetwork.Impression  `json:"impression,omitempty"`
	SignableString string                   `json:"signableString,omitempty"`
	SignableParts  []string                 `json:"signableParts,omitempty"`
}

// SignWebAdRequest describes a Safari AdImpressionRequest + ad network signing parameters.
type SignWebAdRequest struct {
	RequestPayload   string `json:"requestPayload"`
	AdNetworkID      string `json:"adNetworkId"`
	SourceIdentifier string `json:"sourceIdentifier"`
	ITunesItemID     int64  `json:"itunesItemId"`
	Timestamp        int64  `json:"timestamp"`
	PrivateKey       string `json:"privateKey"`
}

// SignWebAdResponse contains the parsed WebAdRequest, decoded UUID nonce, and signed WebAdResponse.
type SignWebAdResponse struct {
	Valid          bool                       `json:"valid"`
	ErrorKind      string                     `json:"errorKind,omitempty"`
	ErrorMessage   string                     `json:"errorMessage,omitempty"`
	Issues         []skadnetwork.FieldIssue   `json:"issues,omitempty"`
	Request        *skadnetwork.WebAdRequest  `json:"request,omitempty"`
	DecodedNonce   string                     `json:"decodedNonce,omitempty"`
	WebAdResponse  *skadnetwork.WebAdResponse `json:"webAdResponse,omitempty"`
	SignableString string                     `json:"signableString,omitempty"`
	SignableParts  []string                   `json:"signableParts,omitempty"`
}

// VerifyWebAdRequest describes a WebAdResponse JSON + public key verification call.
type VerifyWebAdRequest struct {
	Payload   string `json:"payload"`
	PublicKey string `json:"publicKey"`
}

// VerifyWebAdResponse contains the verification outcome for an Apple WebAdResponse.
type VerifyWebAdResponse struct {
	Valid          bool                       `json:"valid"`
	ErrorKind      string                     `json:"errorKind,omitempty"`
	ErrorMessage   string                     `json:"errorMessage,omitempty"`
	Issues         []skadnetwork.FieldIssue   `json:"issues,omitempty"`
	WebAdResponse  *skadnetwork.WebAdResponse `json:"webAdResponse,omitempty"`
	SignableString string                     `json:"signableString,omitempty"`
	SignableParts  []string                   `json:"signableParts,omitempty"`
}

// KeypairResponse contains a freshly generated NIST P-256 keypair for testing.
type KeypairResponse struct {
	OK              bool   `json:"ok"`
	PrivateKeyPEM   string `json:"privateKeyPEM,omitempty"`
	PublicKeyPEM    string `json:"publicKeyPEM,omitempty"`
	PublicKeyBase64 string `json:"publicKeyBase64,omitempty"`
	ErrorMessage    string `json:"errorMessage,omitempty"`
}

// NonceEncodeResponse contains a Base64URL-encoded source_nonce for a UUID.
type NonceEncodeResponse struct {
	OK           bool   `json:"ok"`
	SourceNonce  string `json:"sourceNonce,omitempty"`
	ErrorMessage string `json:"errorMessage,omitempty"`
}

// ValidateJSON runs SKAdNetwork postback validation from a JSON-encoded ValidateRequest.
func ValidateJSON(reqJSON string) string {
	var req ValidateRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return mustMarshal(ValidateResponse{
			ErrorKind:    "invalid_request",
			ErrorMessage: err.Error(),
		})
	}
	return mustMarshal(Validate(req))
}

// Validate executes SKAdNetwork postback validation.
func Validate(req ValidateRequest) ValidateResponse {
	var opts []skadnetwork.Option
	if req.Permissive {
		opts = append(opts, skadnetwork.WithMode(skadnetwork.ModePermissive))
	}
	if req.SkipSignature {
		opts = append(opts, skadnetwork.WithSkipSignatureVerification())
	}

	customKeyTrimmed := strings.TrimSpace(req.PublicKey)
	usingCustomKey := customKeyTrimmed != ""
	if usingCustomKey && !req.SkipSignature {
		pub, err := skadnetwork.ParsePublicKey(customKeyTrimmed)
		if err != nil {
			return ValidateResponse{
				ErrorKind:    "invalid_public_key",
				ErrorMessage: err.Error(),
				Issues: []skadnetwork.FieldIssue{{
					Field:   "public-key",
					Message: err.Error(),
				}},
			}
		}
		opts = append(opts, skadnetwork.WithPublicKey(pub))
	}

	v := skadnetwork.NewValidator(opts...)
	p, err := v.ValidateString(req.Payload)
	if err == nil {
		signable := p.SignableString()
		return ValidateResponse{
			Valid:            true,
			Postback:         p,
			Extra:            p.Extra,
			SignableString:   signable,
			SignableParts:    strings.Split(signable, "\u2063"),
			SignatureSkipped: req.SkipSignature,
			UsingCustomKey:   usingCustomKey && !req.SkipSignature,
		}
	}

	resp := ValidateResponse{
		Valid:            false,
		ErrorKind:        classifyError(err),
		ErrorMessage:     err.Error(),
		SignatureSkipped: req.SkipSignature,
		UsingCustomKey:   usingCustomKey && !req.SkipSignature,
	}

	var valErr *skadnetwork.ValidationError
	if errors.As(err, &valErr) {
		resp.Issues = valErr.Issues
	}

	// When schema validation succeeded and only the cryptographic signature failed,
	// extract SignableString so developers can inspect the exact U+2063 payload.
	if errors.Is(err, skadnetwork.ErrInvalidSignature) {
		schemaOpts := []skadnetwork.Option{skadnetwork.WithSkipSignatureVerification()}
		if req.Permissive {
			schemaOpts = append(schemaOpts, skadnetwork.WithMode(skadnetwork.ModePermissive))
		}
		if parsed, parseErr := skadnetwork.NewValidator(schemaOpts...).ValidateString(req.Payload); parseErr == nil {
			signable := parsed.SignableString()
			resp.SignableString = signable
			resp.SignableParts = strings.Split(signable, "\u2063")
		}
	}

	return resp
}

// SignImpressionJSON parses, validates, and signs an SKAdNetwork ad impression from JSON.
func SignImpressionJSON(reqJSON string) string {
	var req SignImpressionRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return mustMarshal(SignImpressionResponse{
			ErrorKind:    "invalid_request",
			ErrorMessage: err.Error(),
		})
	}
	return mustMarshal(SignImpression(req))
}

// SignImpression parses an SKAdNetwork ad impression JSON payload (snake_case)
// and signs it with the provided NIST P-256 private key. For SKAdNetwork 4.0
// web ads (source_domain set), it uses Signer.SignWebAd and also populates WebAdResponse.
func SignImpression(req SignImpressionRequest) SignImpressionResponse {
	imp, err := impressionjson.ParseString(req.Payload)
	if err != nil {
		resp := SignImpressionResponse{
			ErrorKind:    classifyError(err),
			ErrorMessage: err.Error(),
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	signable := imp.SignableString()
	parts := strings.Split(signable, "\u2063")

	privTrimmed := strings.TrimSpace(req.PrivateKey)
	if privTrimmed == "" {
		return SignImpressionResponse{
			ErrorKind:      "invalid_private_key",
			ErrorMessage:   "private key is required to sign an impression",
			Issues:         []skadnetwork.FieldIssue{{Field: "private_key", Message: "provide a NIST P-256 private key (PEM or Base64 DER), or generate a test keypair"}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	privKey, err := skadnetwork.ParsePrivateKey(privTrimmed)
	if err != nil {
		return SignImpressionResponse{
			ErrorKind:      "invalid_private_key",
			ErrorMessage:   err.Error(),
			Issues:         []skadnetwork.FieldIssue{{Field: "private_key", Message: err.Error()}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	signer, err := skadnetwork.NewSigner(privKey)
	if err != nil {
		return SignImpressionResponse{
			ErrorKind:      "invalid_private_key",
			ErrorMessage:   err.Error(),
			Issues:         []skadnetwork.FieldIssue{{Field: "private_key", Message: err.Error()}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	if imp.Version == "4.0" && imp.SourceDomain != nil {
		webResp, err := signer.SignWebAd(imp)
		if err != nil {
			resp := SignImpressionResponse{
				ErrorKind:      classifyError(err),
				ErrorMessage:   err.Error(),
				Impression:     imp,
				SignableString: signable,
				SignableParts:  parts,
			}
			var valErr *skadnetwork.ValidationError
			if errors.As(err, &valErr) {
				resp.Issues = valErr.Issues
			}
			return resp
		}
		return SignImpressionResponse{
			Valid:          true,
			Impression:     imp,
			WebAdResponse:  webResp,
			Signature:      webResp.Signature,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	sig, err := signer.Sign(imp)
	if err != nil {
		resp := SignImpressionResponse{
			ErrorKind:      classifyError(err),
			ErrorMessage:   err.Error(),
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	return SignImpressionResponse{
		Valid:          true,
		Impression:     imp,
		Signature:      sig,
		SignableString: signable,
		SignableParts:  parts,
	}
}

// VerifyImpressionJSON parses an SKAdNetwork ad impression and verifies its signature.
func VerifyImpressionJSON(reqJSON string) string {
	var req VerifyImpressionRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return mustMarshal(VerifyImpressionResponse{
			ErrorKind:    "invalid_request",
			ErrorMessage: err.Error(),
		})
	}
	return mustMarshal(VerifyImpression(req))
}

// VerifyImpression validates an ad impression JSON payload and checks its signature
// against the provided NIST P-256 public key.
func VerifyImpression(req VerifyImpressionRequest) VerifyImpressionResponse {
	imp, err := impressionjson.ParseString(req.Payload)
	if err != nil {
		resp := VerifyImpressionResponse{
			ErrorKind:    classifyError(err),
			ErrorMessage: err.Error(),
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	signable := imp.SignableString()
	parts := strings.Split(signable, "\u2063")

	pubTrimmed := strings.TrimSpace(req.PublicKey)
	if pubTrimmed == "" {
		return VerifyImpressionResponse{
			ErrorKind:      "invalid_public_key",
			ErrorMessage:   "public key is required to verify an impression signature",
			Issues:         []skadnetwork.FieldIssue{{Field: "public_key", Message: "provide a NIST P-256 public key (PEM or Base64 DER)"}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	pubKey, err := skadnetwork.ParsePublicKey(pubTrimmed)
	if err != nil {
		return VerifyImpressionResponse{
			ErrorKind:      "invalid_public_key",
			ErrorMessage:   err.Error(),
			Issues:         []skadnetwork.FieldIssue{{Field: "public_key", Message: err.Error()}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	sigTrimmed := strings.TrimSpace(req.Signature)
	if sigTrimmed == "" {
		return VerifyImpressionResponse{
			ErrorKind:      "invalid_signature",
			ErrorMessage:   "signature is required",
			Issues:         []skadnetwork.FieldIssue{{Field: "signature", Message: "provide the Base64-encoded impression signature"}},
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	if err := skadnetwork.VerifyImpression(imp, sigTrimmed, pubKey); err != nil {
		resp := VerifyImpressionResponse{
			ErrorKind:      classifyError(err),
			ErrorMessage:   err.Error(),
			Impression:     imp,
			SignableString: signable,
			SignableParts:  parts,
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	return VerifyImpressionResponse{
		Valid:          true,
		Impression:     imp,
		SignableString: signable,
		SignableParts:  parts,
	}
}

// SignWebAdJSON parses an Apple SKAdNetwork 4.0 AdImpressionRequest JSON payload,
// decodes its source_nonce UUID, and signs a WebAdResponse using Signer.SignWebAd.
func SignWebAdJSON(reqJSON string) string {
	var req SignWebAdRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return mustMarshal(SignWebAdResponse{
			ErrorKind:    "invalid_request",
			ErrorMessage: err.Error(),
		})
	}
	return mustMarshal(SignWebAd(req))
}

// SignWebAd handles the end-to-end SKAdNetwork 4.0 attributable web ad flow:
// ParseWebAdRequestString -> Signer.SignWebAd -> *WebAdResponse.
func SignWebAd(req SignWebAdRequest) SignWebAdResponse {
	parsedReq, err := skadnetwork.ParseWebAdRequestString(req.RequestPayload)
	if err != nil {
		resp := SignWebAdResponse{
			ErrorKind:    classifyError(err),
			ErrorMessage: err.Error(),
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	sourceID := strings.TrimSpace(req.SourceIdentifier)
	var sourceIDPtr *string
	if sourceID != "" {
		sourceIDPtr = &sourceID
	}
	domain := parsedReq.SourceDomain
	imp := &skadnetwork.Impression{
		Version:          parsedReq.Version,
		AdNetworkID:      strings.TrimSpace(req.AdNetworkID),
		SourceIdentifier: sourceIDPtr,
		ITunesItemID:     req.ITunesItemID,
		Nonce:            parsedReq.Nonce,
		SourceDomain:     &domain,
		Timestamp:        req.Timestamp,
	}

	privTrimmed := strings.TrimSpace(req.PrivateKey)
	if privTrimmed == "" {
		return SignWebAdResponse{
			ErrorKind:    "invalid_private_key",
			ErrorMessage: "private key is required to sign a web ad response",
			Issues:       []skadnetwork.FieldIssue{{Field: "private_key", Message: "provide a NIST P-256 private key (PEM or Base64 DER), or generate a test keypair"}},
			Request:      parsedReq,
			DecodedNonce: parsedReq.Nonce,
		}
	}

	privKey, err := skadnetwork.ParsePrivateKey(privTrimmed)
	if err != nil {
		return SignWebAdResponse{
			ErrorKind:    "invalid_private_key",
			ErrorMessage: err.Error(),
			Issues:       []skadnetwork.FieldIssue{{Field: "private_key", Message: err.Error()}},
			Request:      parsedReq,
			DecodedNonce: parsedReq.Nonce,
		}
	}

	signer, err := skadnetwork.NewSigner(privKey)
	if err != nil {
		return SignWebAdResponse{
			ErrorKind:    "invalid_private_key",
			ErrorMessage: err.Error(),
			Issues:       []skadnetwork.FieldIssue{{Field: "private_key", Message: err.Error()}},
			Request:      parsedReq,
			DecodedNonce: parsedReq.Nonce,
		}
	}

	webResp, err := signer.SignWebAd(imp)
	if err != nil {
		resp := SignWebAdResponse{
			ErrorKind:    classifyError(err),
			ErrorMessage: err.Error(),
			Request:      parsedReq,
			DecodedNonce: parsedReq.Nonce,
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	signable := webResp.SignableString()
	return SignWebAdResponse{
		Valid:          true,
		Request:        parsedReq,
		DecodedNonce:   parsedReq.Nonce,
		WebAdResponse:  webResp,
		SignableString: signable,
		SignableParts:  strings.Split(signable, "\u2063"),
	}
}

// VerifyWebAdJSON parses an Apple SKAdNetwork 4.0 WebAdResponse JSON payload
// and verifies its signature against the provided NIST P-256 public key.
func VerifyWebAdJSON(reqJSON string) string {
	var req VerifyWebAdRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return mustMarshal(VerifyWebAdResponse{
			ErrorKind:    "invalid_request",
			ErrorMessage: err.Error(),
		})
	}
	return mustMarshal(VerifyWebAd(req))
}

// VerifyWebAd parses and verifies a WebAdResponse JSON payload.
func VerifyWebAd(req VerifyWebAdRequest) VerifyWebAdResponse {
	webResp, err := skadnetwork.ParseWebAdResponseString(req.Payload)
	if err != nil {
		resp := VerifyWebAdResponse{
			ErrorKind:    classifyError(err),
			ErrorMessage: err.Error(),
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	signable := webResp.SignableString()
	parts := strings.Split(signable, "\u2063")

	pubTrimmed := strings.TrimSpace(req.PublicKey)
	if pubTrimmed == "" {
		return VerifyWebAdResponse{
			ErrorKind:      "invalid_public_key",
			ErrorMessage:   "public key is required to verify a web ad response",
			Issues:         []skadnetwork.FieldIssue{{Field: "public_key", Message: "provide a NIST P-256 public key (PEM or Base64 DER)"}},
			WebAdResponse:  webResp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	pubKey, err := skadnetwork.ParsePublicKey(pubTrimmed)
	if err != nil {
		return VerifyWebAdResponse{
			ErrorKind:      "invalid_public_key",
			ErrorMessage:   err.Error(),
			Issues:         []skadnetwork.FieldIssue{{Field: "public_key", Message: err.Error()}},
			WebAdResponse:  webResp,
			SignableString: signable,
			SignableParts:  parts,
		}
	}

	if err := skadnetwork.VerifyWebAdResponse(webResp, pubKey); err != nil {
		resp := VerifyWebAdResponse{
			ErrorKind:      classifyError(err),
			ErrorMessage:   err.Error(),
			WebAdResponse:  webResp,
			SignableString: signable,
			SignableParts:  parts,
		}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	return VerifyWebAdResponse{
		Valid:          true,
		WebAdResponse:  webResp,
		SignableString: signable,
		SignableParts:  parts,
	}
}

// EncodeWebAdNonceJSON encodes a hyphenated UUID into a 22-character Base64URL source_nonce.
func EncodeWebAdNonceJSON(uuid string) string {
	encoded, err := skadnetwork.EncodeWebAdNonce(strings.TrimSpace(uuid))
	if err != nil {
		return mustMarshal(NonceEncodeResponse{ErrorMessage: err.Error()})
	}
	return mustMarshal(NonceEncodeResponse{OK: true, SourceNonce: encoded})
}

// GenerateKeypairJSON generates a fresh NIST P-256 ECDSA keypair (PKCS#8 PEM private key
// and SPKI PEM + Base64 public key) for testing impression signing and verification.
func GenerateKeypairJSON() string {
	return mustMarshal(GenerateKeypair())
}

// GenerateKeypair generates a fresh NIST P-256 keypair.
func GenerateKeypair() KeypairResponse {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return KeypairResponse{ErrorMessage: err.Error()}
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return KeypairResponse{ErrorMessage: err.Error()}
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return KeypairResponse{ErrorMessage: err.Error()}
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER})

	return KeypairResponse{
		OK:              true,
		PrivateKeyPEM:   strings.TrimSpace(string(privPEM)),
		PublicKeyPEM:    strings.TrimSpace(string(pubPEM)),
		PublicKeyBase64: base64.StdEncoding.EncodeToString(spkiDER),
	}
}

// SignTestPostbackJSON generates an ephemeral NIST P-256 keypair, validates the
// postback schema, signs its canonical SignableString, and returns the updated
// pretty-printed JSON payload together with the PEM public key.
func SignTestPostbackJSON(payload string, permissive bool) string {
	return mustMarshal(SignTestPostback(payload, permissive))
}

// SignTestPostback signs a postback JSON string with a freshly generated P-256 test key.
func SignTestPostback(payload string, permissive bool) SignPostbackResponse {
	var rawMap map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(payload))
	if err := dec.Decode(&rawMap); err != nil || rawMap == nil {
		return SignPostbackResponse{
			ErrorMessage: "Payload must be a valid JSON object before signing.",
		}
	}

	rawMap["attribution-signature"] = json.RawMessage(`"placeholder"`)
	normalized, err := json.Marshal(rawMap)
	if err != nil {
		return SignPostbackResponse{ErrorMessage: err.Error()}
	}

	opts := []skadnetwork.Option{skadnetwork.WithSkipSignatureVerification()}
	if permissive {
		opts = append(opts, skadnetwork.WithMode(skadnetwork.ModePermissive))
	}

	parsed, err := skadnetwork.NewValidator(opts...).Validate(normalized)
	if err != nil {
		resp := SignPostbackResponse{ErrorMessage: err.Error()}
		var valErr *skadnetwork.ValidationError
		if errors.As(err, &valErr) {
			resp.Issues = valErr.Issues
		}
		return resp
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SignPostbackResponse{ErrorMessage: err.Error()}
	}

	signable := parsed.SignableString()
	digest := sha256.Sum256([]byte(signable))
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return SignPostbackResponse{ErrorMessage: err.Error()}
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigDER)

	derPub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return SignPostbackResponse{ErrorMessage: err.Error()}
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: derPub,
	}))

	sigJSON, _ := json.Marshal(sigB64)
	rawMap["attribution-signature"] = sigJSON

	pretty, err := marshalOrderedPostback(rawMap)
	if err != nil {
		return SignPostbackResponse{ErrorMessage: err.Error()}
	}

	return SignPostbackResponse{
		OK:             true,
		SignedPayload:  pretty,
		PublicKeyPEM:   strings.TrimSpace(pubPEM),
		SignableString: signable,
	}
}

var canonicalFieldOrder = []string{
	"version",
	"ad-network-id",
	"campaign-id",
	"source-identifier",
	"app-id",
	"transaction-id",
	"redownload",
	"source-app-id",
	"source-domain",
	"fidelity-type",
	"did-win",
	"conversion-value",
	"coarse-conversion-value",
	"postback-sequence-index",
	"country-code",
	"attribution-signature",
}

func marshalOrderedPostback(fields map[string]json.RawMessage) (string, error) {
	seen := make(map[string]bool, len(fields))
	keys := make([]string, 0, len(fields))
	for _, k := range canonicalFieldOrder {
		if _, ok := fields[k]; ok {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	for k := range fields {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	if len(keys) > 1 {
		for i, k := range keys {
			if k == "attribution-signature" && i != len(keys)-1 {
				keys = append(keys[:i], keys[i+1:]...)
				keys = append(keys, "attribution-signature")
				break
			}
		}
	}

	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, k := range keys {
		keyBytes, _ := json.Marshal(k)
		var compactVal bytes.Buffer
		if err := json.Compact(&compactVal, fields[k]); err != nil {
			return "", err
		}
		buf.WriteString("  ")
		buf.Write(keyBytes)
		buf.WriteString(": ")
		buf.Write(compactVal.Bytes())
		if i < len(keys)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteByte('}')
	return buf.String(), nil
}

func classifyError(err error) string {
	switch {
	case errors.Is(err, skadnetwork.ErrInvalidJSON):
		return "invalid_json"
	case errors.Is(err, skadnetwork.ErrUnsupportedVersion):
		return "unsupported_version"
	case errors.Is(err, skadnetwork.ErrSchemaViolation):
		return "schema_violation"
	case errors.Is(err, skadnetwork.ErrInvalidSignature):
		return "invalid_signature"
	default:
		return "validation_error"
	}
}

func mustMarshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"valid":false,"errorKind":"internal_error","errorMessage":"marshal failed"}`
	}
	return string(b)
}
