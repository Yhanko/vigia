package features

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestParse(t *testing.T) {
	s, err := Parse(" monitors, ,collectors")
	if err != nil || s.Enabled(Monitors) || s.Enabled(Collectors) || !s.Enabled(OTLPIngest) || !(Set{}).Enabled(Monitors) {
		t.Fatalf("%+v, %v", s, err)
	}
	if _, err := Parse("monitor"); err == nil {
		t.Error("a typo must be an error, not a feature left on")
	}
}

func TestGateOnlyTouchesItsRoutes(t *testing.T) {
	off, _ := Parse("collectors")
	deny := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	r := chi.NewRouter()
	off.Gate(Collectors, deny, func(r chi.Router) { r.Get("/collectors", ok) })(r)
	off.Gate(Monitors, deny, func(r chi.Router) { r.Get("/monitors", ok) })(r)
	for path, want := range map[string]int{"/collectors": 503, "/monitors": 200} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Errorf("%s = %d, want %d", path, w.Code, want)
		}
	}
}
