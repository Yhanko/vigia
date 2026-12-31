package privacy

import (
	"strings"
	"testing"
)

// Columns that must never leave in an export.
func TestExportNeverSelectsSecrets(t *testing.T) {
	for _, sec := range exportSections {
		q := strings.ToLower(sec.query)
		for _, bad := range []string{"*", "hash", "encrypted", "hmac", "public_key", "token", "object_key", "password", "idempotency", "provider_message_id"} {
			if strings.Contains(q, bad) {
				t.Errorf("%s: query contains %q", sec.record, bad)
			}
		}
		if !strings.Contains(q, "$1") {
			t.Errorf("%s: query is not filtered by organization", sec.record)
		}
		if _, both := notExported[sec.table]; both {
			t.Errorf("%s is both exported and excluded", sec.table)
		}
	}
}
