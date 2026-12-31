package organizations_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestActorIsBuiltInOnePlace keeps full IP addresses out of the audit log
// (CTO #110): only ActorFromRequest, which masks them, fills Actor.IPPrefix.
func TestActorIsBuiltInOnePlace(t *testing.T) {
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		// The SSO module belongs to the CTO and is being replaced (CTO #100).
		if strings.Contains(path, "modules/sso/") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, literal := range strings.Split(string(src), "organizations.Actor{")[1:] {
			body, _, _ := strings.Cut(literal, "}")
			if strings.Contains(body, "IPPrefix") {
				t.Errorf("%s builds an Actor by hand: use organizations.ActorFromRequest", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
