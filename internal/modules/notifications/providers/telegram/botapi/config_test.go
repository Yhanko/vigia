package botapi_test

import (
	"testing"

	"github.com/Yhanko/vigia/internal/modules/notifications/providers/telegram/botapi"
)

// TestLoadConfigRestrictsBaseURLOutsideDevelopment covers CTO #71: the bot token
// travels in the request path, so staging and production only accept the
// official Bot API host.
func TestLoadConfigRestrictsBaseURLOutsideDevelopment(t *testing.T) {
	secrets := func(string) (string, error) { return "secret-value", nil }
	cases := []struct {
		name    string
		env     string
		baseURL string
		wantErr bool
	}{
		{"production default host", "production", "", false},
		{"production explicit official host", "production", "https://api.telegram.org/", false},
		{"production other host", "production", "https://evil.example", true},
		{"staging http override", "staging", "http://127.0.0.1:9999", true},
		{"development fake server", "development", "http://127.0.0.1:9999", false},
		{"empty env fake server", "", "http://127.0.0.1:9999", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"APP_ENV": tc.env, "TELEGRAM_API_BASE_URL": tc.baseURL}
			_, err := botapi.LoadConfig(func(k string) string { return env[k] }, secrets)
			if (err != nil) != tc.wantErr {
				t.Fatalf("LoadConfig(env=%q, base=%q) error = %v, wantErr %v", tc.env, tc.baseURL, err, tc.wantErr)
			}
		})
	}
}
