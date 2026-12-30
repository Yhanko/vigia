package telemetry

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
)

// packedArgs is how a group of records is stored in the queue. River keeps a GIN
// index on the arguments of every job, with an entry for each key and value in
// them: as plain JSON, a group adds thousands, and now and then one request waits
// seconds while PostgreSQL merges them. Packed, a group is a single value.
type packedArgs struct {
	Origin
	Data []byte `json:"data"` // gzip of a JSON packedRecords
}

type packedRecords[T any] struct {
	Resources []Resource `json:"resources"`
	Records   []T        `json:"records"`
}

func pack[T any](o Origin, resources []Resource, records []T) ([]byte, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(w).Encode(packedRecords[T]{resources, records}); err != nil {
		return nil, fmt.Errorf("telemetry: pack records: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("telemetry: pack records: %w", err)
	}
	return json.Marshal(packedArgs{o, buf.Bytes()})
}

func unpack[T any](raw []byte) (o Origin, resources []Resource, records []T, err error) {
	var p packedArgs
	if err := json.Unmarshal(raw, &p); err != nil {
		return o, nil, nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(p.Data))
	if err != nil {
		return o, nil, nil, fmt.Errorf("telemetry: unpack records: %w", err)
	}
	var d packedRecords[T]
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return o, nil, nil, fmt.Errorf("telemetry: unpack records: %w", err)
	}
	return p.Origin, d.Resources, d.Records, nil
}

// MarshalJSON implements json.Marshaler.
func (a ProcessLogsArgs) MarshalJSON() ([]byte, error) { return pack(a.Origin, a.Resources, a.Records) }

// UnmarshalJSON implements json.Unmarshaler.
func (a *ProcessLogsArgs) UnmarshalJSON(raw []byte) (err error) {
	a.Origin, a.Resources, a.Records, err = unpack[LogRecord](raw)
	return err
}

// MarshalJSON implements json.Marshaler.
func (a ProcessSpansArgs) MarshalJSON() ([]byte, error) {
	return pack(a.Origin, a.Resources, a.Records)
}

// UnmarshalJSON implements json.Unmarshaler.
func (a *ProcessSpansArgs) UnmarshalJSON(raw []byte) (err error) {
	a.Origin, a.Resources, a.Records, err = unpack[SpanRecord](raw)
	return err
}
