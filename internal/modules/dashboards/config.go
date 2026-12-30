package dashboards

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// SchemaVersion is the current format of Config. A change that old readers
// would misread needs a new number and a conversion in Parse.
const SchemaVersion = 1

const (
	maxWidgets = 24
	gridWidth  = 12
	maxRows    = 200
)

// Config is what a dashboard shows. It is stored as JSON.
type Config struct {
	SchemaVersion int      `json:"schemaVersion"`
	TimeRange     string   `json:"timeRange"`
	Widgets       []Widget `json:"widgets"`
}

// Widget is one panel. Which fields apply depends on Source.
type Widget struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Type        string            `json:"type"`
	Source      string            `json:"source"`
	Metric      string            `json:"metric,omitempty"`
	Aggregation string            `json:"aggregation,omitempty"`
	GroupBy     []string          `json:"groupBy,omitempty"`
	Filters     map[string]string `json:"filters,omitempty"`
	ProjectID   string            `json:"projectId,omitempty"`
	MonitorID   string            `json:"monitorId,omitempty"`
	Layout      Layout            `json:"layout"`
}

// Layout is the widget's place in a grid of 12 columns.
type Layout struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

var (
	timeRanges   = []string{"1h", "6h", "24h", "7d", "30d"}
	widgetTypes  = []string{"line", "area", "bar", "stat", "table"}
	sources      = []string{"metric", "errors", "uptime", "incidents"}
	aggregations = []string{"avg", "min", "max", "sum", "count", "rate"}

	widgetID   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}$`)
	metricName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$`) // ADR-007 §3.2
	labelKey   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)          // ADR-007 §3.3
	uuidText   = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// Parse reads and validates a config, refusing unknown fields: what is stored
// is only what this version understands.
func Parse(raw []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%w: config: unknown field or wrong type", ErrInvalidInput)
	}
	return c, c.validate()
}

func (c Config) validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalidInput}, args...)...)
	}
	if c.SchemaVersion != SchemaVersion {
		return invalid("schemaVersion must be %d", SchemaVersion)
	}
	if !slices.Contains(timeRanges, c.TimeRange) {
		return invalid("timeRange must be one of %s", strings.Join(timeRanges, ", "))
	}
	if len(c.Widgets) > maxWidgets {
		return invalid("a dashboard has at most %d widgets", maxWidgets)
	}
	seen := map[string]bool{}
	for i, w := range c.Widgets {
		switch l := w.Layout; {
		case !widgetID.MatchString(w.ID) || seen[w.ID]:
			return invalid("widget %d: id must be unique, with 1 to 40 letters, digits, - or _", i+1)
		case len([]rune(w.Title)) > 120:
			return invalid("widget %d: title must have at most 120 characters", i+1)
		case !slices.Contains(widgetTypes, w.Type):
			return invalid("widget %d: type must be one of %s", i+1, strings.Join(widgetTypes, ", "))
		case !slices.Contains(sources, w.Source):
			return invalid("widget %d: source must be one of %s", i+1, strings.Join(sources, ", "))
		case l.X < 0 || l.W < 1 || l.X+l.W > gridWidth || l.Y < 0 || l.H < 1 || l.Y+l.H > maxRows:
			return invalid("widget %d: layout does not fit the grid", i+1)
		case w.ProjectID != "" && !uuidText.MatchString(w.ProjectID):
			return invalid("widget %d: projectId is not valid", i+1)
		}
		seen[w.ID] = true
		if err := w.validateSource(); err != nil {
			return invalid("widget %d: %s", i+1, err)
		}
	}
	return nil
}

func (w Widget) validateSource() error {
	if w.Source != "metric" && (w.Metric != "" || w.Aggregation != "" || len(w.GroupBy) > 0 || len(w.Filters) > 0) {
		return fmt.Errorf("metric, aggregation, groupBy and filters only apply to the metric source")
	}
	if w.Source != "uptime" && w.MonitorID != "" {
		return fmt.Errorf("monitorId only applies to the uptime source")
	}
	switch w.Source {
	case "metric":
		if !metricName.MatchString(w.Metric) {
			return fmt.Errorf("metric name is not valid")
		}
		if !slices.Contains(aggregations, w.Aggregation) {
			return fmt.Errorf("aggregation must be one of %s", strings.Join(aggregations, ", "))
		}
		if len(w.GroupBy) > 3 || len(w.Filters) > 10 {
			return fmt.Errorf("at most 3 groupBy labels and 10 filters")
		}
		for _, k := range w.GroupBy {
			if !labelKey.MatchString(k) {
				return fmt.Errorf("groupBy label is not valid")
			}
		}
		for k, v := range w.Filters {
			if !labelKey.MatchString(k) || len(v) > 128 {
				return fmt.Errorf("filter is not valid")
			}
		}
	case "uptime":
		if !uuidText.MatchString(w.MonitorID) {
			return fmt.Errorf("monitorId is required")
		}
	}
	return nil
}
