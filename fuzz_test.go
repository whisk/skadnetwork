package skadnetwork_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/whisk/skadnetwork"
)

func FuzzValidate(f *testing.F) {
	// Seed with all testdata files.
	for _, pattern := range []string{"testdata/*.json", "testdata/*/*.json"} {
		files, _ := filepath.Glob(pattern)
		for _, file := range files {
			if data, err := os.ReadFile(file); err == nil {
				f.Add(data)
			}
		}
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"version":"2.0"}`))

	strict := skadnetwork.NewValidator()
	permissive := skadnetwork.NewValidator(skadnetwork.WithMode(skadnetwork.ModePermissive))

	f.Fuzz(func(t *testing.T, data []byte) {
		p1, err1 := strict.Validate(data)
		p2, err2 := permissive.Validate(data)

		// Invariant: anything valid in strict mode must also be valid in permissive mode.
		if err1 == nil && err2 != nil {
			t.Fatalf("strict accepted payload that permissive rejected: %v (strict=%+v)", err2, p1)
		}
		if err1 == nil && p1 == nil {
			t.Fatal("strict returned nil error with nil Postback")
		}
		if err2 == nil && p2 == nil {
			t.Fatal("permissive returned nil error with nil Postback")
		}
	})
}
