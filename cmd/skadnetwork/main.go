// Skadnetwork provides two commands for working with Apple SKAdNetwork (SKAN):
// validating install-validation postbacks (versions 2.0–4.0) and signing ad
// impressions (versions 2.1–4.0) from files or standard input.
//
// # Installation
//
//	go install github.com/whisk/skadnetwork/cmd/skadnetwork@latest
//
// # Usage
//
//	skadnetwork validate [flags] [file ...]
//	skadnetwork sign -private-key key [-json] [file ...]
//	skadnetwork help [validate|sign]
//
// When no file arguments are given, or when "-" is passed, commands read from
// standard input.
//
// # validate
//
// Validates Apple SKAdNetwork install-validation postbacks (versions 2.0–4.0).
//
// Flags:
//
//	-json             output validation results as JSON
//	-permissive       allow extra unknown JSON fields in postbacks
//	-public-key key   override Apple public key (Base64/PEM string or @/path/to/key)
//	-quiet            suppress validation output (report status via exit code only)
//	-skip-signature   skip cryptographic signature verification
//
// Exit codes:
//
//	0   all postbacks are valid
//	1   at least one postback is invalid (bad JSON, schema violation, or bad signature)
//	2   CLI usage error, unreadable file, invalid public key, or unsupported postback version
//
// # sign
//
// Signs Apple SKAdNetwork ad impressions (versions 2.1–4.0) using a NIST P-256
// private key.
//
// Flags:
//
//	-json              output signing results as JSON
//	-private-key key   ad network P-256 private key (Base64/PEM string or @/path/to/key)
//
// Exit codes:
//
//	0   all impressions were signed successfully
//	1   at least one impression is invalid (bad JSON or schema violation)
//	2   CLI usage error, missing or invalid private key, unreadable file, signing error, or unsupported impression version
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/whisk/skadnetwork"
	"github.com/whisk/skadnetwork/internal/impressionjson"
)

const (
	exitOK      = 0
	exitInvalid = 1
	exitError   = 2
)

type cliResult struct {
	Source   string                   `json:"source"`
	Valid    bool                     `json:"valid"`
	Version  string                   `json:"version,omitempty"`
	Postback *skadnetwork.Postback    `json:"postback,omitempty"`
	Error    string                   `json:"error,omitempty"`
	Issues   []skadnetwork.FieldIssue `json:"issues,omitempty"`
}

type cliSignResult struct {
	Source        string                     `json:"source"`
	Valid         bool                       `json:"valid"`
	Version       string                     `json:"version,omitempty"`
	Impression    *skadnetwork.Impression    `json:"impression,omitempty"`
	WebAdResponse *skadnetwork.WebAdResponse `json:"web_ad_response,omitempty"`
	Signature     string                     `json:"signature,omitempty"`
	Error         string                     `json:"error,omitempty"`
	Issues        []skadnetwork.FieldIssue   `json:"issues,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func printTopLevelUsage(w io.Writer) {
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "\tskadnetwork <command> [flags] [file ...]\n\n")
	fmt.Fprintf(w, "Commands:\n")
	fmt.Fprintf(w, "\tvalidate   Validate Apple SKAdNetwork postbacks (versions 2.0-4.0)\n")
	fmt.Fprintf(w, "\tsign       Sign Apple SKAdNetwork ad impressions (versions 2.1-4.0)\n")
	fmt.Fprintf(w, "\thelp       Show help for a command\n\n")
	fmt.Fprintf(w, "Run 'skadnetwork <command> -h' for command flags and exit codes.\n")
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printTopLevelUsage(stderr)
		return exitError
	}

	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "sign":
		return runSign(args[1:], stdin, stdout, stderr)
	case "-h", "-help", "--help":
		printTopLevelUsage(stdout)
		return exitOK
	case "help":
		if len(args) == 1 {
			printTopLevelUsage(stdout)
			return exitOK
		}
		switch args[1] {
		case "validate":
			return runValidate([]string{"-h"}, stdin, stdout, stdout)
		case "sign":
			return runSign([]string{"-h"}, stdin, stdout, stdout)
		default:
			fmt.Fprintf(stderr, "Unknown command %q\n\n", args[1])
			printTopLevelUsage(stderr)
			return exitError
		}
	default:
		fmt.Fprintf(stderr, "Unknown command %q\n\n", args[0])
		printTopLevelUsage(stderr)
		return exitError
	}
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skadnetwork validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	permissive := fs.Bool("permissive", false, "allow extra unknown JSON fields in postbacks")
	publicKeyFlag := fs.String("public-key", "", "override Apple public key (Base64/PEM string or @/path/to/key)")
	skipSig := fs.Bool("skip-signature", false, "skip cryptographic signature verification")
	jsonOut := fs.Bool("json", false, "output validation results as JSON")
	quiet := fs.Bool("quiet", false, "suppress validation output (report status via exit code only)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage:\n\tskadnetwork validate [flags] [file ...]\n\n")
		fmt.Fprintf(stderr, "Validates Apple SKAdNetwork install-validation postbacks (versions 2.0-4.0).\n")
		fmt.Fprintf(stderr, "Reads from stdin when no file arguments or '-' is provided.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes:\n")
		fmt.Fprintf(stderr, "\t0  all postbacks are valid\n")
		fmt.Fprintf(stderr, "\t1  at least one postback is invalid (bad JSON, schema violation, or bad signature)\n")
		fmt.Fprintf(stderr, "\t2  CLI usage error, unreadable file, invalid public key, or unsupported postback version\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	var opts []skadnetwork.Option
	if *permissive {
		opts = append(opts, skadnetwork.WithMode(skadnetwork.ModePermissive))
	}
	if *skipSig {
		opts = append(opts, skadnetwork.WithSkipSignatureVerification())
	}
	if *publicKeyFlag != "" {
		keyData, err := readKeyInput(*publicKeyFlag)
		if err != nil {
			fmt.Fprintf(stderr, "Error reading public key file: %v\n", err)
			return exitError
		}
		pubKey, err := skadnetwork.ParsePublicKey(keyData)
		if err != nil {
			fmt.Fprintf(stderr, "Error parsing public key: %v\n", err)
			return exitError
		}
		opts = append(opts, skadnetwork.WithPublicKey(pubKey))
	}

	validator := skadnetwork.NewValidator(opts...)

	sources := fs.Args()
	if len(sources) == 0 {
		sources = []string{"-"}
	}

	results := make([]cliResult, 0, len(sources))
	exitCode := exitOK

	for _, src := range sources {
		res, code := validateSource(validator, src, stdin)
		results = append(results, res)
		if code > exitCode {
			exitCode = code
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			_ = enc.Encode(results[0])
		} else {
			_ = enc.Encode(results)
		}
		return exitCode
	}

	if *quiet {
		return exitCode
	}

	multi := len(results) > 1
	for _, res := range results {
		prefix := ""
		if multi {
			prefix = res.Source + ": "
		}
		if res.Valid {
			fmt.Fprintf(stdout, "%sPostback is valid (version %s)\n", prefix, res.Version)
			continue
		}
		if len(res.Issues) > 0 {
			fmt.Fprintf(stderr, "%sPostback is not valid:\n", prefix)
			for _, issue := range res.Issues {
				fmt.Fprintf(stderr, "  - %s\n", issue.String())
			}
		} else {
			fmt.Fprintf(stderr, "%sError: %s\n", prefix, res.Error)
		}
	}

	return exitCode
}

func runSign(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skadnetwork sign", flag.ContinueOnError)
	fs.SetOutput(stderr)

	privateKeyFlag := fs.String("private-key", "", "ad network P-256 private key (Base64/PEM string or @/path/to/key)")
	jsonOut := fs.Bool("json", false, "output signing results as JSON")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage:\n\tskadnetwork sign -private-key key [-json] [file ...]\n\n")
		fmt.Fprintf(stderr, "Signs Apple SKAdNetwork ad impressions (versions 2.1-4.0).\n")
		fmt.Fprintf(stderr, "Reads JSON impression payloads from stdin when no file arguments or '-' is provided.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes:\n")
		fmt.Fprintf(stderr, "\t0  all impressions were signed successfully\n")
		fmt.Fprintf(stderr, "\t1  at least one impression is invalid (bad JSON or schema violation)\n")
		fmt.Fprintf(stderr, "\t2  CLI usage error, missing or invalid private key, unreadable file, signing error, or unsupported impression version\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *privateKeyFlag == "" {
		fmt.Fprintln(stderr, "Error: -private-key is required")
		fs.Usage()
		return exitError
	}

	keyData, err := readKeyInput(*privateKeyFlag)
	if err != nil {
		fmt.Fprintf(stderr, "Error reading private key file: %v\n", err)
		return exitError
	}
	privKey, err := skadnetwork.ParsePrivateKey(keyData)
	if err != nil {
		fmt.Fprintf(stderr, "Error parsing private key: %v\n", err)
		return exitError
	}
	signer, err := skadnetwork.NewSigner(privKey)
	if err != nil {
		fmt.Fprintf(stderr, "Error initializing signer: %v\n", err)
		return exitError
	}

	sources := fs.Args()
	if len(sources) == 0 {
		sources = []string{"-"}
	}

	results := make([]cliSignResult, 0, len(sources))
	exitCode := exitOK

	for _, src := range sources {
		res, code := signSource(signer, src, stdin)
		results = append(results, res)
		if code > exitCode {
			exitCode = code
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			_ = enc.Encode(results[0])
		} else {
			_ = enc.Encode(results)
		}
		return exitCode
	}

	multi := len(results) > 1
	for _, res := range results {
		prefix := ""
		if multi {
			prefix = res.Source + ": "
		}
		if res.Valid {
			fmt.Fprintf(stdout, "%s%s\n", prefix, res.Signature)
			continue
		}
		if len(res.Issues) > 0 {
			fmt.Fprintf(stderr, "%sImpression is not valid:\n", prefix)
			for _, issue := range res.Issues {
				fmt.Fprintf(stderr, "  - %s\n", issue.String())
			}
		} else {
			fmt.Fprintf(stderr, "%sError: %s\n", prefix, res.Error)
		}
	}

	return exitCode
}

func readKeyInput(val string) (string, error) {
	if strings.HasPrefix(val, "@") {
		b, err := os.ReadFile(strings.TrimPrefix(val, "@"))
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return val, nil
}

func validateSource(v *skadnetwork.Validator, src string, stdin io.Reader) (cliResult, int) {
	var (
		p   *skadnetwork.Postback
		err error
	)

	if src == "-" {
		p, err = v.ValidateReader(stdin)
	} else {
		f, openErr := os.Open(src)
		if openErr != nil {
			return cliResult{
				Source: src,
				Valid:  false,
				Error:  openErr.Error(),
			}, exitError
		}
		p, err = v.ValidateReader(f)
		_ = f.Close()
	}

	if err == nil {
		return cliResult{
			Source:   src,
			Valid:    true,
			Version:  p.Version,
			Postback: p,
		}, exitOK
	}

	res := cliResult{
		Source: src,
		Valid:  false,
		Error:  err.Error(),
	}
	var valErr *skadnetwork.ValidationError
	if errors.As(err, &valErr) {
		res.Issues = valErr.Issues
	}

	if errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		return res, exitError
	}
	if errors.Is(err, skadnetwork.ErrInvalidJSON) ||
		errors.Is(err, skadnetwork.ErrSchemaViolation) ||
		errors.Is(err, skadnetwork.ErrInvalidSignature) {
		return res, exitInvalid
	}
	return res, exitError
}

func signSource(signer *skadnetwork.Signer, src string, stdin io.Reader) (cliSignResult, int) {
	var (
		imp *skadnetwork.Impression
		err error
	)

	if src == "-" {
		imp, err = impressionjson.ParseReader(stdin)
	} else {
		f, openErr := os.Open(src)
		if openErr != nil {
			return cliSignResult{
				Source: src,
				Valid:  false,
				Error:  openErr.Error(),
			}, exitError
		}
		imp, err = impressionjson.ParseReader(f)
		_ = f.Close()
	}

	if err == nil {
		if imp.Version == "4.0" && imp.SourceDomain != nil {
			webResp, signErr := signer.SignWebAd(imp)
			if signErr != nil {
				err = signErr
			} else {
				return cliSignResult{
					Source:        src,
					Valid:         true,
					Version:       imp.Version,
					Impression:    imp,
					WebAdResponse: webResp,
					Signature:     webResp.Signature,
				}, exitOK
			}
		} else {
			sig, signErr := signer.Sign(imp)
			if signErr != nil {
				return cliSignResult{
					Source: src,
					Valid:  false,
					Error:  signErr.Error(),
				}, exitError
			}
			return cliSignResult{
				Source:     src,
				Valid:      true,
				Version:    imp.Version,
				Impression: imp,
				Signature:  sig,
			}, exitOK
		}
	}

	res := cliSignResult{
		Source: src,
		Valid:  false,
		Error:  err.Error(),
	}
	var valErr *skadnetwork.ValidationError
	if errors.As(err, &valErr) {
		res.Issues = valErr.Issues
	}

	if errors.Is(err, skadnetwork.ErrUnsupportedVersion) {
		return res, exitError
	}
	if errors.Is(err, skadnetwork.ErrInvalidJSON) ||
		errors.Is(err, skadnetwork.ErrSchemaViolation) {
		return res, exitInvalid
	}
	return res, exitError
}
