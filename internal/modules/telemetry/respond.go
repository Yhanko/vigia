package telemetry

import (
	"mime"
	"net/http"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

func writeLogsOK(w http.ResponseWriter, r *http.Request, b *batch) {
	resp := &collogs.ExportLogsServiceResponse{}
	if b.rejected > 0 {
		resp.PartialSuccess = &collogs.ExportLogsPartialSuccess{RejectedLogRecords: int64(b.rejected), ErrorMessage: b.reason}
	}
	writeProto(w, r, http.StatusOK, resp)
}

func writeSpansOK(w http.ResponseWriter, r *http.Request, b *batch) {
	resp := &coltrace.ExportTraceServiceResponse{}
	if b.rejected > 0 {
		resp.PartialSuccess = &coltrace.ExportTracePartialSuccess{RejectedSpans: int64(b.rejected), ErrorMessage: b.reason}
	}
	writeProto(w, r, http.StatusOK, resp)
}

func writeSimpleOK(w http.ResponseWriter, _ *http.Request, b *batch) {
	httpserver.WriteJSON(w, http.StatusAccepted, struct {
		Accepted int    `json:"accepted"`
		Rejected int    `json:"rejected"`
		Reason   string `json:"reason,omitempty"`
	}{b.size(), b.rejected, b.reason})
}

func writeEnvelope(w http.ResponseWriter, r *http.Request, p problem) {
	httpserver.WriteError(w, r, p.status, p.code, p.message)
}

// writeStatus answers an OTLP request with a google.rpc.Status.
func writeStatus(w http.ResponseWriter, r *http.Request, p problem) {
	c := code.Code_INVALID_ARGUMENT
	switch p.status {
	case http.StatusUnauthorized:
		c = code.Code_UNAUTHENTICATED
	case http.StatusForbidden:
		c = code.Code_PERMISSION_DENIED
	case http.StatusNotFound:
		c = code.Code_UNIMPLEMENTED
	case http.StatusTooManyRequests:
		c = code.Code_RESOURCE_EXHAUSTED
	case http.StatusServiceUnavailable:
		c = code.Code_UNAVAILABLE
	}
	writeProto(w, r, p.status, &status.Status{Code: int32(c), Message: p.message})
}

// writeProto answers in the format of the request.
func writeProto(w http.ResponseWriter, r *http.Request, httpStatus int, m proto.Message) {
	contentType, encode := "application/json", protojson.Marshal
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "application/x-protobuf" {
		contentType, encode = mt, proto.Marshal
	}
	body, err := encode(m)
	if err != nil {
		httpStatus, body = http.StatusInternalServerError, nil
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(httpStatus)
	_, _ = w.Write(body)
}
