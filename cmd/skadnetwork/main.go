// Skadnetwork validates Apple SKAdNetwork (SKAN) install-validation postbacks
// (versions 2.0–4.0) from files or standard input.
//
// # Installation
//
//	go install github.com/whisk/skadnetwork/cmd/skadnetwork@latest
//
// # Usage
//
//	skadnetwork [flags] [file ...]
//
// When no file arguments are given, or when "-" is passed, skadnetwork reads
// from standard input.
//
// Flags:
//
//	-json             output validation results as JSON
//	-permissive       allow extra unknown JSON fields in postbacks
//	-public-key key   override Apple public key (Base64/PEM string or @/path/to/key)
//	-quiet            suppress non-error output (use exit code only)
//	-skip-signature   skip cryptographic signature verification
//
// Exit codes:
//
//	0   all postbacks are valid
//	1   at least one postback is invalid (JSON, schema, or signature)
//	2   CLI usage error, unreadable file, invalid key, or unsupported version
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

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skadnetwork", flag.ContinueOnError)
	fs.SetOutput(stderr)

	permissive := fs.Bool("permissive", false, "allow extra unknown JSON fields in postbacks")
	publicKeyFlag := fs.String("public-key", "", "override Apple public key (Base64/PEM string or @/path/to/key)")
	skipSig := fs.Bool("skip-signature", false, "skip cryptographic signature verification")
	jsonOut := fs.Bool("json", false, "output validation results as JSON")
	quiet := fs.Bool("quiet", false, "suppress non-error output (use exit code only)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage:\n\tskadnetwork [flags] [file ...]\n\n")
		fmt.Fprintf(stderr, "Validates Apple SKAdNetwork postbacks (versions 2.0-4.0).\n")
		fmt.Fprintf(stderr, "Reads from stdin when no file arguments or '-' is provided.\n\nFlags:\n")
		fs.PrintDefaults()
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
		keyData := *publicKeyFlag
		if strings.HasPrefix(keyData, "@") {
			b, err := os.ReadFile(strings.TrimPrefix(keyData, "@"))
			if err != nil {
				fmt.Fprintf(stderr, "Error reading public key file: %v\n", err)
				return exitError
			}
			keyData = string(b)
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
