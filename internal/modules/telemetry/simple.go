package telemetry

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// maxSimpleLogs is the limit of POST /api/v1/ingest/logs.
const maxSimpleLogs = 500

type simpleRequest struct {
	Service string      `json:"service"`
	Logs    []simpleLog `json:"logs"`
}

type simpleLog struct {
	Timestamp  *time.Time     `json:"timestamp"`
	Level      string         `json:"level"`
	Message    string         `json:"message"`
	Service    string         `json:"service"`
	TraceID    string         `json:"traceId"`
	SpanID     string         `json:"spanId"`
	Attributes map[string]any `json:"attributes"`
}

// decodeSimpleLogs decodes the plain JSON format, for those who do not use
// OpenTelemetry.
func decodeSimpleLogs(b *builder, body []byte) error {
	if countJSONNodes(body) > maxNodes {
		return errTooMany
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	var req simpleRequest
	if err := dec.Decode(&req); err != nil {
		return errMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || len(req.Logs) == 0 {
		return errMalformed
	}
	if len(req.Logs) > maxSimpleLogs {
		return errTooMany
	}
	resources := map[string]int{}
	for _, l := range req.Logs {
		if l.Service == "" {
			l.Service = req.Service
		}
		i, ok := resources[l.Service]
		if !ok {
			if err := b.addResource(map[string]any{"service.name": l.Service}, 0); err != nil {
				return err
			}
			i = len(b.resources) - 1
			resources[l.Service] = i
		}
		in := rawLog{severityText: l.Level, body: l.Message, traceID: hexID(l.TraceID), spanID: hexID(l.SpanID), attributes: l.Attributes}
		if l.Timestamp != nil {
			in.at = *l.Timestamp
		}
		before := len(b.logs)
		if err := b.addLog(in); err != nil {
			return err
		}
		if len(b.logs) > before {
			b.logs[before].Resource = i
		}
	}
	return nil
}

func hexID(s string) []byte {
	id, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return id
}
