package dashboards

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func widget(fields string) string {
	return fmt.Sprintf(`{"schemaVersion":1,"timeRange":"24h","widgets":[{"id":"a","title":"T","type":"line","layout":{"x":0,"y":0,"w":6,"h":4},%s}]}`, fields)
}

func TestParse(t *testing.T) {
	const monitor = `"monitorId":"0b7e1b52-7c1c-4a52-8e6e-0a6a3a0f9d11"`
	for name, raw := range map[string]string{
		"empty":     `{"schemaVersion":1,"timeRange":"7d","widgets":[]}`,
		"metric":    widget(`"source":"metric","metric":"http.requests","aggregation":"rate","groupBy":["route"],"filters":{"env":"prod"}`),
		"errors":    widget(`"source":"errors"`),
		"incidents": widget(`"source":"incidents"`),
		"uptime":    widget(`"source":"uptime",` + monitor),
	} {
		if _, err := Parse([]byte(raw)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	one := `{"id":"%s","title":"T","type":"line","source":"errors","layout":{"x":0,"y":0,"w":6,"h":4}}`
	many := make([]string, maxWidgets+1)
	for i := range many {
		many[i] = fmt.Sprintf(one, fmt.Sprint("w", i))
	}
	for name, raw := range map[string]string{
		"nothing":             ``,
		"null":                `null`,
		"future version":      `{"schemaVersion":2,"timeRange":"7d","widgets":[]}`,
		"unknown range":       `{"schemaVersion":1,"timeRange":"10y","widgets":[]}`,
		"unknown field":       widget(`"source":"errors","html":"<script>"`),
		"unknown source":      widget(`"source":"sql"`),
		"too many widgets":    `{"schemaVersion":1,"timeRange":"7d","widgets":[` + strings.Join(many, ",") + `]}`,
		"repeated id":         `{"schemaVersion":1,"timeRange":"7d","widgets":[` + fmt.Sprintf(one, "a") + "," + fmt.Sprintf(one, "a") + `]}`,
		"outside the grid":    strings.Replace(widget(`"source":"errors"`), `"x":0`, `"x":7`, 1),
		"metric without name": widget(`"source":"metric","aggregation":"avg"`),
		"bad metric name":     widget(`"source":"metric","metric":"a b;","aggregation":"avg"`),
		"no aggregation":      widget(`"source":"metric","metric":"cpu"`),
		"bad label":           widget(`"source":"metric","metric":"cpu","aggregation":"avg","groupBy":["User ID"]`),
		"metric on errors":    widget(`"source":"errors","metric":"cpu"`),
		"uptime, no monitor":  widget(`"source":"uptime"`),
		"monitor on errors":   widget(`"source":"errors",` + monitor),
		"bad project":         widget(`"source":"errors","projectId":"1 OR 1=1"`),
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
}
