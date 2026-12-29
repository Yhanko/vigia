package vigia

import (
	"errors"
	"fmt"
	"net/http"
)

const genericInternalErrorBody = `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error."}}` + "\n"

// Recover returns a net/http middleware that recovers panics in downstream
// handlers, captures a sanitized panic event with stack trace asynchronously,
// and returns a generic HTTP 500 JSON response without leaking panic details.
//
// Per net/http convention, http.ErrAbortHandler is re-panicked rather than swallowed.
func (c *Client) Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusTrackingWriter{ResponseWriter: w}
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(http.ErrAbortHandler)
			}
			c.capturePanic(rec, buildRequestInfo(r))
			if sw.wroteHeader {
				// Response headers/body already started: re-panic http.ErrAbortHandler
				// so net/http aborts the connection instead of delivering a truncated 200 (CTO #84).
				panic(http.ErrAbortHandler)
			}
			sw.Header().Set("Content-Type", "application/json; charset=utf-8")
			sw.Header().Set("X-Content-Type-Options", "nosniff")
			sw.WriteHeader(http.StatusInternalServerError)
			_, _ = sw.Write([]byte(genericInternalErrorBody))
		}()
		next.ServeHTTP(sw, r)
	})
}

type statusTrackingWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *statusTrackingWriter) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusTrackingWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

// Unwrap supports http.ResponseController (e.g., Flusher / SetWriteDeadline).
func (w *statusTrackingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func buildRequestInfo(r *http.Request) *RequestInfo {
	if r == nil {
		return nil
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	fullURL := ""
	if r.URL != nil {
		if r.Host != "" {
			fullURL = scheme + "://" + r.Host + r.URL.Path
		} else {
			fullURL = r.URL.Path
		}
	}
	headers := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		if len(vals) > 0 {
			headers[k] = vals[0]
		}
	}
	query := ""
	if r.URL != nil {
		query = r.URL.RawQuery
	}
	// Never capture request body by default (README §17.3, ADR-021 §3.2).
	return &RequestInfo{
		URL:         fullURL,
		Method:      r.Method,
		QueryString: query,
		Headers:     headers,
	}
}

func formatPanicValue(v any) string {
	s := fmt.Sprintf("%v", v)
	if len(s) > 512 {
		return s[:512]
	}
	return s
}
