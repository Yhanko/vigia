package sourcemaps

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	// ScopeSourcemapsWrite is the vg_cli_ credential scope required by ADR-017 §7.1.
	ScopeSourcemapsWrite = "sourcemaps:write"
	chunkSizeBytes       = 8 << 20  // 8 MiB per chunk
	maxChunkRequestBytes = 32 << 20 // 32 MiB per POST chunk-upload request
	maxDirectZipBytes    = 50 << 20 // 50 MiB max direct ZIP upload

	// ChunkUploadRateLimit and ChunkUploadRateWindow enforce 60 req/min per token (CTO #67).
	ChunkUploadRateLimit  = 60
	ChunkUploadRateWindow = time.Minute
)

// SecretAuthenticator validates vg_cli_ tokens (implemented by credentials.Service).
type SecretAuthenticator interface {
	AuthenticateSecret(ctx context.Context, rawKey, clientIP string) (credentials.AuthenticatedCredential, error)
}

// Handler exposes the Sentry-compatible /api/0/ chunk-upload & assemble routes
// plus the simple direct ZIP upload endpoint POST /api/v1/.../sourcemaps (ADR-017 §7.1).
// No route EVER serves uploaded artifacts back (ADR-017 §7.2).
type Handler struct {
	svc            *Service
	auth           SecretAuthenticator
	limiter        ratelimit.Limiter
	publicBaseURL  string
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// HandlerConfig configures sourcemaps.Handler.
type HandlerConfig struct {
	Service        *Service
	Auth           SecretAuthenticator
	Limiter        ratelimit.Limiter
	PublicBaseURL  string
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// NewHandler constructs a sourcemaps Handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Service == nil {
		return nil, errors.New("sourcemaps: service is required")
	}
	if cfg.Auth == nil {
		return nil, errors.New("sourcemaps: authenticator is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		svc:            cfg.Service,
		auth:           cfg.Auth,
		limiter:        cfg.Limiter,
		publicBaseURL:  strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"),
		trustedProxies: cfg.TrustedProxies,
		logger:         logger,
	}, nil
}

// MountSentryAPI0 mounts the /api/0/ endpoints compatible with sentry-cli and
// @sentry/vite-plugin outside /api/v1 (ADR-017 §7.1).
func (h *Handler) MountSentryAPI0(r chi.Router) {
	r.Get("/api/0/organizations/{org}/chunk-upload/", h.handleGetChunkUpload)
	r.Post("/api/0/organizations/{org}/chunk-upload/", h.handlePostChunkUpload)
	r.Post("/api/0/organizations/{org}/artifactbundle/assemble/", h.handleAssemble)
	r.Post("/api/0/projects/{org}/{proj}/releases/", h.handleCreateRelease)
	// Direct simple ZIP upload for CI/curl without sentry-cli (ADR-017 §7.1).
	r.Post("/api/v1/organizations/{orgId}/projects/{projectId}/sourcemaps", h.handleDirectUpload)
}

func (h *Handler) authenticateCLI(w http.ResponseWriter, r *http.Request, pathOrg, pathProj string) (credentials.AuthenticatedCredential, database.TenantID, bool) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(authHdr) <= len(prefix) || !strings.EqualFold(authHdr[:len(prefix)], prefix) {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Missing Bearer vg_cli_ token.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}
	rawKey := strings.TrimSpace(authHdr[len(prefix):])
	clientIP := httpserver.ClientIP(r, h.trustedProxies)
	cred, err := h.auth.AuthenticateSecret(r.Context(), rawKey, clientIP)
	if errors.Is(err, credentials.ErrBackendUnavailable) {
		w.Header().Set("Retry-After", "30")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Authentication is temporarily unavailable.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}
	if err != nil {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "INVALID_API_KEY", "Invalid or revoked API token.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}
	if cred.Kind != credentials.KindClient || !slices.Contains(cred.Scopes, ScopeSourcemapsWrite) {
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Token requires client kind and sourcemaps:write scope.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}

	// ADR-017 §7.1: {org} and {proj} in path MUST match credential (otherwise 404).
	if pathOrg != "" && !strings.EqualFold(strings.TrimSpace(pathOrg), cred.OrganizationID) {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organization not found.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}
	if pathProj != "" && !strings.EqualFold(strings.TrimSpace(pathProj), cred.ProjectID) {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}

	tid, err := database.ParseTenantID(cred.OrganizationID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "INVALID_API_KEY", "Invalid tenant.")
		return credentials.AuthenticatedCredential{}, database.TenantID{}, false
	}
	return cred, tid, true
}

func (h *Handler) handleGetChunkUpload(w http.ResponseWriter, r *http.Request) {
	orgParam := chi.URLParam(r, "org")
	cred, _, ok := h.authenticateCLI(w, r, orgParam, "")
	if !ok {
		return
	}
	base := h.publicBaseURL
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = fmt.Sprintf("%s://%s", scheme, r.Host)
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{
		"url":              fmt.Sprintf("%s/api/0/organizations/%s/chunk-upload/", base, cred.OrganizationID),
		"chunkSize":        chunkSizeBytes,
		"chunksPerRequest": 64,
		"maxFileSize":      MaxBundleUncompressedBytes,
		"maxRequestSize":   maxChunkRequestBytes,
		"concurrency":      4,
		"hashAlgorithm":    "sha1",
		"compression":      []string{"gzip"},
		"accept":           []string{"debug_files", "release_files", "artifact_bundles"},
	})
}

func (h *Handler) handlePostChunkUpload(w http.ResponseWriter, r *http.Request) {
	orgParam := chi.URLParam(r, "org")
	cred, tid, ok := h.authenticateCLI(w, r, orgParam, "")
	if !ok {
		return
	}

	// CTO #67: rate limit chunk-upload to 60 req/min per token -> 429 with Retry-After.
	if h.limiter != nil {
		rlKey := "sourcemaps:chunk:" + cred.ID
		res, rlErr := h.limiter.Allow(r.Context(), rlKey, ChunkUploadRateLimit, ChunkUploadRateWindow)
		if rlErr == nil && !res.Allowed {
			retrySecs := max(int(res.RetryAfter.Seconds()), 1)
			w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Chunk upload rate limit (60 req/min) exceeded.")
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxChunkRequestBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Expected multipart/form-data chunk upload.")
		return
	}

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Malformed multipart chunk stream.")
			return
		}
		fieldName := part.FormName()
		expectedSHA1 := part.FileName()

		var reader io.Reader = part
		if fieldName == "file_gzip" {
			gz, gzErr := gzip.NewReader(part)
			if gzErr != nil {
				_ = part.Close()
				httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid gzip chunk.")
				return
			}
			reader = gz
			defer func() { _ = gz.Close() }()
		} else if fieldName != "file" {
			_ = part.Close()
			continue
		}

		data, rErr := io.ReadAll(io.LimitReader(reader, chunkSizeBytes+1))
		_ = part.Close()
		if rErr != nil || int64(len(data)) > chunkSizeBytes {
			httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Chunk exceeds maximum size.")
			return
		}

		if _, sErr := h.svc.StoreChunk(r.Context(), tid, expectedSHA1, data); sErr != nil {
			if errors.Is(sErr, ErrChunkHashMismatch) {
				httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Chunk SHA-1 mismatch.")
				return
			}
			if errors.Is(sErr, ErrChunkQuotaExceeded) {
				w.Header().Set("Retry-After", "3600")
				httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Pending source map chunk storage quota exceeded.")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to store chunk.")
			return
		}
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleAssemble(w http.ResponseWriter, r *http.Request) {
	orgParam := chi.URLParam(r, "org")
	cred, tid, ok := h.authenticateCLI(w, r, orgParam, "")
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Checksum string   `json:"checksum"`
		Chunks   []string `json:"chunks"`
		Projects []string `json:"projects"`
		Version  string   `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Malformed assemble payload.")
		return
	}
	// If projects list is provided, it must match the credential's project (ADR-017 §7.1).
	for _, p := range req.Projects {
		if p != "" && !strings.EqualFold(strings.TrimSpace(p), cred.ProjectID) {
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Project not found.")
			return
		}
	}

	res, err := h.svc.RequestAssemble(r.Context(), tid, cred.ProjectID, req.Checksum, req.Chunks, req.Version)
	if errors.Is(err, ErrInvalidAssemble) {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	if err != nil {
		h.logger.ErrorContext(r.Context(), "sourcemaps: request assemble", "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to assemble the bundle.")
		return
	}
	if res.MissingChunks == nil {
		res.MissingChunks = []string{}
	}
	httpserver.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleCreateRelease(w http.ResponseWriter, r *http.Request) {
	orgParam := chi.URLParam(r, "org")
	projParam := chi.URLParam(r, "proj")
	_, _, ok := h.authenticateCLI(w, r, orgParam, projParam)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Version) == "" {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Release version is required.")
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"version": strings.TrimSpace(req.Version),
	})
}

// handleDirectUpload serves POST /api/v1/organizations/{orgId}/projects/{projectId}/sourcemaps
// for CI pipelines and curl without sentry-cli (ADR-017 §7.1).
func (h *Handler) handleDirectUpload(w http.ResponseWriter, r *http.Request) {
	orgID := chi.URLParam(r, "orgId")
	projID := chi.URLParam(r, "projectId")
	cred, tid, ok := h.authenticateCLI(w, r, orgID, projID)
	if !ok {
		return
	}

	// The whole bundle is held in memory. ReadTimeout limits how long a slow
	// client can keep the others waiting.
	select {
	case h.svc.bundle <- struct{}{}:
		defer func() { <-h.svc.bundle }()
	default:
		w.Header().Set("Retry-After", "10")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Another bundle is being processed. Try again shortly.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDirectZipBytes)
	zipBytes, err := io.ReadAll(r.Body)
	if err != nil || len(zipBytes) == 0 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Expected artifact bundle ZIP body.")
		return
	}
	release := strings.TrimSpace(r.URL.Query().Get("release"))
	count, totalBytes, err := h.svc.UploadBundleDirect(r.Context(), tid, cred.ProjectID, zipBytes, release)
	if err != nil {
		switch {
		case errors.Is(err, ErrQuotaExceeded):
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Organization artifact storage quota exceeded.")
		case errors.Is(err, ErrBundleTooLarge), errors.Is(err, ErrTooManyFiles),
			errors.Is(err, ErrMapTooLarge), errors.Is(err, ErrZipBombRatio),
			errors.Is(err, ErrUnsafeZipPath), errors.Is(err, ErrInvalidZip):
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		default:
			httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to process source map bundle.")
		}
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"uploaded_maps": count,
		"total_bytes":   totalBytes,
	})
}
