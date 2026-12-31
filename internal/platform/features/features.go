// Package features turns off risky parts of the platform without a new
// deployment (README §16.2). Everything is on unless FEATURES_DISABLED names it.
package features

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// Feature is a part of the platform that can be turned off.
type Feature string

// The features that can be turned off.
const (
	OTLPIngest   Feature = "otlp_ingest"   // logs and traces received
	Monitors     Feature = "monitors"      // uptime checks
	Collectors   Feature = "collectors"    // pull collectors
	MetricAlerts Feature = "metric_alerts" // evaluation of metric alert rules
)

const known = "otlp_ingest, monitors, collectors, metric_alerts"

// Set holds the features that are off. The zero value has everything on.
type Set struct{ off map[Feature]bool }

// Parse reads a comma-separated list. An unknown name is an error, as a typo
// would leave on what somebody meant to turn off.
func Parse(list string) (Set, error) {
	s := Set{off: map[Feature]bool{}}
	for _, name := range strings.Split(list, ",") {
		switch f := Feature(strings.TrimSpace(name)); f {
		case "":
		case OTLPIngest, Monitors, Collectors, MetricAlerts:
			s.off[f] = true
		default:
			return Set{}, fmt.Errorf("unknown feature %q (known: %s)", f, known)
		}
	}
	return s, nil
}

// Enabled reports whether f is on.
func (s Set) Enabled(f Feature) bool { return !s.off[f] }

// Gate returns mount as it is or, when f is off, with every route answered by deny.
func (s Set) Gate(f Feature, deny http.HandlerFunc, mount func(chi.Router)) func(chi.Router) {
	if mount == nil || s.Enabled(f) {
		return mount
	}
	return func(r chi.Router) {
		r.Group(func(g chi.Router) {
			g.Use(func(http.Handler) http.Handler { return deny })
			mount(g)
		})
	}
}
