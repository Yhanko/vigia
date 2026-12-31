package sourcemaps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

func mapJSON(t *testing.T, mappings string, content ...string) []byte {
	t.Helper()
	raw, err := json.Marshal(rawSourceMapV3{Version: 3, Sources: []string{strings.Repeat("s", 5000)}, SourcesContent: content, Names: []string{strings.Repeat("n", 5000)}, Mappings: mappings})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A map of a few MiB must not become hundreds in memory.
func TestSourceMapWithTooManyMappings(t *testing.T) {
	for _, sep := range []string{";", ",", "A,", "A;"} {
		if _, err := ParseSourceMapV3(mapJSON(t, strings.Repeat(sep, maxMappings+1))); !errors.Is(err, ErrMapTooLarge) {
			t.Errorf("%d times %q: %v", maxMappings+1, sep, err)
		}
	}
	sm, err := ParseSourceMapV3(mapJSON(t, strings.Repeat("AAAA,", 1000)+strings.Repeat(";", 1000)))
	if err != nil || len(sm.lines) != 1001 || len(sm.lines[0]) != 1000 || sm.ApproxMemoryBytes() < 1000*40+1001*24 {
		t.Errorf("a normal map: %v, %d bytes", err, sm.ApproxMemoryBytes())
	}
}

func TestContextLines(t *testing.T) {
	src := "0\r\n1\n2\n3\n4\n5\n6\n7"
	for n, want := range map[int]struct {
		pre  []string
		line string
		post []string
	}{
		0: {nil, "0", []string{"1", "2", "3", "4", "5"}},
		6: {[]string{"1", "2", "3", "4", "5"}, "6", []string{"7"}},
		7: {[]string{"2", "3", "4", "5", "6"}, "7", nil},
		8: {},
	} {
		if pre, line, post := contextLines(src, n); !slices.Equal(pre, want.pre) || line != want.line || !slices.Equal(post, want.post) {
			t.Errorf("line %d: %q %q %q", n, pre, line, post)
		}
	}

	// A minified source is one line with the whole file.
	sm, err := ParseSourceMapV3(mapJSON(t, "AAAAA", strings.Repeat("x", 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	if pos := sm.Lookup(1, 1); !pos.Found || len(pos.ContextLine) != maxContextLength || len(pos.Filename) != maxNameLength || len(pos.Function) != maxNameLength {
		t.Errorf("lengths: context %d, file %d, function %d", len(pos.ContextLine), len(pos.Filename), len(pos.Function))
	}
}

type anyClient struct{ org, project string }

func (a anyClient) AuthenticateSecret(context.Context, string, string) (credentials.AuthenticatedCredential, error) {
	return credentials.AuthenticatedCredential{Kind: credentials.KindClient, OrganizationID: a.org, ProjectID: a.project, Scopes: []string{ScopeSourcemapsWrite}}, nil
}

func TestOneBundleAtATime(t *testing.T) {
	a := anyClient{uuid.NewString(), uuid.NewString()}
	svc := &Service{bundle: make(chan struct{}, 1)}
	h, err := NewHandler(HandlerConfig{Service: svc, Auth: a})
	if err != nil {
		t.Fatal(err)
	}
	upload := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("not a zip")))
		r.Header.Set("Authorization", "Bearer key")
		w := httptest.NewRecorder()
		h.handleDirectUpload(w, r)
		return w
	}
	svc.bundle <- struct{}{} // another upload
	if w := upload(); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Errorf("while another bundle is processed: %d", w.Code)
	}
	<-svc.bundle
	for range 2 { // the place is given back
		if w := upload(); w.Code != http.StatusBadRequest {
			t.Errorf("invalid bundle: %d", w.Code)
		}
	}
}

type noDatabase struct{}

func (noDatabase) AuthenticateSecret(context.Context, string, string) (credentials.AuthenticatedCredential, error) {
	return credentials.AuthenticatedCredential{}, fmt.Errorf("db.internal: %w", credentials.ErrBackendUnavailable)
}

// The client learns that something failed, not what.
func TestInternalFailuresStayInternal(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://vigia_app@127.0.0.1:1/vigia?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	svc := &Service{pool: pool, q: sqlcgen.New(pool), clk: clock.System{}}
	sha := strings.Repeat("a", 40)
	for _, c := range []struct {
		name   string
		auth   SecretAuthenticator
		chunks []string
		want   int
	}{
		{"credentials cannot be checked", noDatabase{}, []string{sha}, http.StatusServiceUnavailable},
		{"the database is down", anyClient{uuid.NewString(), uuid.NewString()}, []string{sha}, http.StatusInternalServerError},
		{"invalid chunk", anyClient{uuid.NewString(), uuid.NewString()}, []string{"x"}, http.StatusBadRequest},
		{"too many chunks", anyClient{uuid.NewString(), uuid.NewString()}, slices.Repeat([]string{sha}, maxAssembleChunks+1), http.StatusBadRequest},
	} {
		h, err := NewHandler(HandlerConfig{Service: svc, Auth: c.auth, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{"checksum": sha, "chunks": c.chunks})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer key")
		w := httptest.NewRecorder()
		h.handleAssemble(w, r)
		if w.Code != c.want || strings.Contains(w.Body.String(), "127.0.0.1") || strings.Contains(w.Body.String(), "db.internal") {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
}
