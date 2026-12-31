package sourcemaps

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is mandated by Sentry chunk-upload protocol for integrity only (ADR-017 §7.2)
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/jobs"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
	"github.com/Yhanko/vigia/internal/platform/redaction"
)

const (
	// DeminifyBudget is the hard 500ms per-event budget mandated by ADR-017 §7.4.
	DeminifyBudget = 500 * time.Millisecond
	// MaxPendingChunkBytes caps total pending (unexpired) chunks per organization
	// to min(plan.max_artifact_bytes, 256 MiB) (CTO #67).
	MaxPendingChunkBytes int64 = 256 << 20
	// maxAssembleChunks is far more than a bundle of the maximum size needs.
	maxAssembleChunks = 1000
)

// ErrInvalidAssemble is a request to assemble that can never work.
var ErrInvalidAssemble = errors.New("sourcemaps: invalid checksum or list of chunks")

// SecretCipher encrypts and decrypts source map blobs at rest using ADR-015
// envelope encryption (per-organization key scope).
type SecretCipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, ciphertext []byte) ([]byte, error)
}

// AssembleBundleArgs is the River job args for asynchronous artifact bundle
// assembly on the maintenance queue (ADR-017 §7.2).
type AssembleBundleArgs struct {
	OrganizationID string   `json:"organization_id"`
	ProjectID      string   `json:"project_id"`
	BundleID       string   `json:"bundle_id"`
	ChecksumSHA1   string   `json:"checksum_sha1"`
	ChunkSHA1s     []string `json:"chunk_sha1s"`
	Release        string   `json:"release,omitempty"`
}

// Kind returns the River job kind.
func (AssembleBundleArgs) Kind() string { return "sourcemaps.assemble_bundle" }

// InsertOpts pins assembly jobs to the maintenance queue.
func (AssembleBundleArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       jobs.QueueMaintenance,
		MaxAttempts: 3,
	}
}

// BundleEnqueuer enqueues AssembleBundleArgs inside a database transaction.
type BundleEnqueuer interface {
	EnqueueAssembleTx(ctx context.Context, tx pgx.Tx, args AssembleBundleArgs) error
}

// RiverBundleEnqueuer adapts *river.Client[pgx.Tx] to BundleEnqueuer.
type RiverBundleEnqueuer struct {
	Client *river.Client[pgx.Tx]
}

// EnqueueAssembleTx inserts an AssembleBundleArgs job in the caller's tx.
func (e RiverBundleEnqueuer) EnqueueAssembleTx(ctx context.Context, tx pgx.Tx, args AssembleBundleArgs) error {
	_, err := e.Client.InsertTx(ctx, tx, args, nil)
	return err
}

// Service manages source map chunk uploads, async bundle assembly, encrypted
// ObjectStore persistence, releases, and budgeted worker deminification (TASKS 2.4).
type Service struct {
	pool     *pgxpool.Pool
	q        *sqlcgen.Queries
	store    objectstore.ObjectStore
	cipher   SecretCipher
	enqueuer BundleEnqueuer
	cache    *LRUCache
	clk      clock.Clock
	logger   *slog.Logger

	// A bundle, or a map being read, can take a large part of the memory of the
	// process. One at a time is enough for an operation this rare.
	bundle, parse chan struct{}
}

// ServiceConfig configures sourcemaps.Service.
type ServiceConfig struct {
	Pool     *pgxpool.Pool
	Store    objectstore.ObjectStore
	Cipher   SecretCipher
	Enqueuer BundleEnqueuer
	Cache    *LRUCache
	Clock    clock.Clock
	Logger   *slog.Logger
}

// NewService constructs a sourcemaps Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Pool == nil {
		return nil, errors.New("sourcemaps: pgx pool is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("sourcemaps: object store is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("sourcemaps: envelope cipher is required (ADR-017 §7.3)")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	cache := cfg.Cache
	if cache == nil {
		cache = NewLRUCache(DefaultCacheMaxBytes)
	}
	return &Service{
		pool:     cfg.Pool,
		q:        sqlcgen.New(cfg.Pool),
		store:    cfg.Store,
		cipher:   cfg.Cipher,
		enqueuer: cfg.Enqueuer,
		cache:    cache,
		clk:      clk,
		logger:   logger,
		bundle:   make(chan struct{}, 1),
		parse:    make(chan struct{}, 1),
	}, nil
}

// StoreChunk validates a chunk's SHA-1 integrity hash, encrypts and stores it
// in ObjectStore, and records it in artifact_chunks inside WithTenantTx.
func (s *Service) StoreChunk(ctx context.Context, tenantID database.TenantID, expectedSHA1 string, raw []byte) (string, error) {
	sum := sha1.Sum(raw) //nolint:gosec // G401: Sentry chunk-upload integrity hash (ADR-017 §7.2)
	actualSHA1 := hex.EncodeToString(sum[:])
	if expectedSHA1 != "" && !strings.EqualFold(strings.TrimSpace(expectedSHA1), actualSHA1) {
		return "", ErrChunkHashMismatch
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return "", err
	}

	// CTO #67: enforce pending chunk quota = min(plan.max_artifact_bytes, 256 MiB)
	// BEFORE writing anything to ObjectStore to prevent VPS disk exhaustion.
	var alreadyExists bool
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if _, gErr := qtx.GetArtifactChunk(ctx, sqlcgen.GetArtifactChunkParams{
			OrganizationID: orgUUID,
			Sha1:           actualSHA1,
		}); gErr == nil {
			alreadyExists = true
			return nil
		}
		maxArtifactBytes, mErr := qtx.GetOrganizationMaxArtifactBytes(ctx, orgUUID)
		if mErr != nil {
			return fmt.Errorf("get max artifact bytes: %w", mErr)
		}
		pendingLimit := min(maxArtifactBytes, MaxPendingChunkBytes)
		pendingBytes, sErr := qtx.SumOrganizationPendingChunkBytes(ctx, orgUUID)
		if sErr != nil {
			return fmt.Errorf("sum pending chunk bytes: %w", sErr)
		}
		if pendingBytes+int64(len(raw)) > pendingLimit {
			return ErrChunkQuotaExceeded
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	objKey := fmt.Sprintf("org/%s/chunks/%s", tenantID.String(), actualSHA1)
	if !alreadyExists {
		enc, encErr := s.cipher.Encrypt(ChunkScope(tenantID.String(), actualSHA1), raw)
		if encErr != nil {
			return "", fmt.Errorf("encrypt chunk: %w", encErr)
		}
		if putErr := s.store.Put(ctx, objKey, enc); putErr != nil {
			return "", fmt.Errorf("put chunk: %w", putErr)
		}
	}
	now := s.clk.Now().UTC()
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		_, uErr := s.q.WithTx(tx).UpsertArtifactChunk(ctx, sqlcgen.UpsertArtifactChunkParams{
			OrganizationID: orgUUID,
			Sha1:           actualSHA1,
			ObjectKey:      objKey,
			SizeBytes:      int64(len(raw)),
			CreatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		return uErr
	})
	if err != nil {
		return "", err
	}
	return actualSHA1, nil
}

// AssembleResult is returned by POST /api/0/organizations/{org}/artifactbundle/assemble/.
// The Sentry assemble protocol always sends "missingChunks" (an empty array
// when nothing is missing) and "detail" (null when there is none); sentry-cli
// 3.x fails to parse the response if either field is absent (CTO #69).
type AssembleResult struct {
	State         string   `json:"state"`
	Detail        *string  `json:"detail"`
	MissingChunks []string `json:"missingChunks"`
}

// RequestAssemble checks for missing chunks, creates/queries the bundle record,
// and enqueues async assembly on the River maintenance queue (ADR-017 §7.2).
// If no Enqueuer is configured (e.g. direct unit test), it processes inline.
func (s *Service) RequestAssemble(
	ctx context.Context,
	tenantID database.TenantID,
	projectID string,
	checksumSHA1 string,
	chunkSHA1s []string,
	release string,
) (AssembleResult, error) {
	checksumSHA1 = strings.ToLower(strings.TrimSpace(checksumSHA1))
	if !isHex40(checksumSHA1) || len(chunkSHA1s) > maxAssembleChunks {
		return AssembleResult{}, ErrInvalidAssemble
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return AssembleResult{}, err
	}
	projUUID, err := parseUUID(projectID)
	if err != nil {
		return AssembleResult{}, err
	}

	var (
		res           AssembleResult
		needAssemble  bool
		bundleID      string
		normalizedIDs = make([]string, 0, len(chunkSHA1s))
	)
	for _, c := range chunkSHA1s {
		c = strings.ToLower(strings.TrimSpace(c))
		if !isHex40(c) {
			return AssembleResult{}, ErrInvalidAssemble
		}
		normalizedIDs = append(normalizedIDs, c)
	}

	now := s.clk.Now().UTC()
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)

		// Return existing completed/in-progress state idempotently.
		if existing, gErr := qtx.GetArtifactBundleByChecksum(ctx, sqlcgen.GetArtifactBundleByChecksumParams{
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
			ChecksumSha1:   checksumSHA1,
		}); gErr == nil {
			res.State = existing.Status
			res.Detail = existing.ErrorDetail
			return nil
		}

		// Check missing chunks.
		var missing []string
		for _, c := range normalizedIDs {
			if _, cErr := qtx.GetArtifactChunk(ctx, sqlcgen.GetArtifactChunkParams{
				OrganizationID: orgUUID,
				Sha1:           c,
			}); cErr != nil {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			res.State = "not_found"
			res.MissingChunks = missing
			return nil
		}

		bUUID := newPgUUID()
		row, uErr := qtx.UpsertArtifactBundle(ctx, sqlcgen.UpsertArtifactBundleParams{
			ID:             bUUID,
			OrganizationID: orgUUID,
			ProjectID:      projUUID,
			ChecksumSha1:   checksumSHA1,
			Status:         "created",
			CreatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		if uErr != nil {
			return uErr
		}
		bundleID = row.ID.String()
		res.State = "created"

		if s.enqueuer != nil {
			if eErr := s.enqueuer.EnqueueAssembleTx(ctx, tx, AssembleBundleArgs{
				OrganizationID: tenantID.String(),
				ProjectID:      projectID,
				BundleID:       bundleID,
				ChecksumSHA1:   checksumSHA1,
				ChunkSHA1s:     normalizedIDs,
				Release:        strings.TrimSpace(release),
			}); eErr != nil {
				return eErr
			}
		} else {
			needAssemble = true
		}
		return nil
	})
	if err != nil {
		return AssembleResult{}, err
	}

	if needAssemble {
		if aErr := s.ProcessAssembleBundle(ctx, AssembleBundleArgs{
			OrganizationID: tenantID.String(),
			ProjectID:      projectID,
			BundleID:       bundleID,
			ChecksumSHA1:   checksumSHA1,
			ChunkSHA1s:     normalizedIDs,
			Release:        strings.TrimSpace(release),
		}); aErr != nil {
			// Protocol returns HTTP 200 with {"state":"error","detail":...}; error is recorded on the bundle.
			// The internal error stays in the bundle record and the logs; the client gets a generic detail.
			s.logger.Warn("sourcemaps: inline bundle assembly failed", "error", aErr)
			detail := "bundle assembly failed"
			return AssembleResult{State: "error", Detail: &detail}, nil //nolint:nilerr // Sentry assemble protocol reports failure inside state=error
		}
		return AssembleResult{State: "ok"}, nil
	}
	return res, nil
}

// ProcessAssembleBundle reassembles chunks, verifies SHA-1, unpacks with
// anti-zip-bomb guards, enforces org quota, encrypts each .map with ADR-015,
// stores under org/<org_id>/<sha256>, and indexes by debug_id.
func (s *Service) ProcessAssembleBundle(ctx context.Context, args AssembleBundleArgs) error {
	tid, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return err
	}
	orgUUID, err := parseUUID(args.OrganizationID)
	if err != nil {
		return err
	}
	bundleUUID, err := parseUUID(args.BundleID)
	if err != nil {
		return err
	}

	markStatus := func(status string, detail string, files int32, totalBytes int64) {
		var dPtr *string
		if detail != "" {
			dPtr = &detail
		}
		_ = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
			_, _ = s.q.WithTx(tx).UpdateArtifactBundleStatus(ctx, sqlcgen.UpdateArtifactBundleStatusParams{
				OrganizationID: orgUUID,
				ID:             bundleUUID,
				Status:         status,
				ErrorDetail:    dPtr,
				FileCount:      files,
				TotalBytes:     totalBytes,
				UpdatedAt:      pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true},
			})
			return nil
		})
	}

	select {
	case s.bundle <- struct{}{}:
		defer func() { <-s.bundle }()
	case <-ctx.Done():
		return ctx.Err()
	}
	markStatus("assembling", "", 0, 0)

	var combined bytes.Buffer
	for _, sha1Hex := range args.ChunkSHA1s {
		objKey := fmt.Sprintf("org/%s/chunks/%s", tid.String(), sha1Hex)
		enc, gErr := s.store.Get(ctx, objKey)
		if gErr != nil {
			markStatus("error", "missing chunk blob", 0, 0)
			return gErr
		}
		plain, dErr := s.cipher.Decrypt(ChunkScope(tid.String(), sha1Hex), enc)
		if dErr != nil {
			markStatus("error", "decrypt chunk failed", 0, 0)
			return dErr
		}
		combined.Write(plain)
		if int64(combined.Len()) > MaxBundleUncompressedBytes {
			markStatus("error", ErrBundleTooLarge.Error(), 0, 0)
			return ErrBundleTooLarge
		}
	}

	sum := sha1.Sum(combined.Bytes()) //nolint:gosec // G401: Sentry bundle integrity hash
	if !strings.EqualFold(hex.EncodeToString(sum[:]), args.ChecksumSHA1) {
		markStatus("error", ErrBundleHashMismatch.Error(), 0, 0)
		return ErrBundleHashMismatch
	}

	count, totalBytes, err := s.UploadBundleDirect(ctx, tid, args.ProjectID, combined.Bytes(), args.Release)
	if err != nil {
		markStatus("error", err.Error(), 0, 0)
		return err
	}
	markStatus("ok", "", int32(count), totalBytes) //nolint:gosec // bounded <= 2000
	return nil
}

// UploadBundleDirect validates, quota-checks, encrypts (ADR-015), stores in
// ObjectStore, and indexes all .map files from a ZIP artifact bundle.
// Used both by ProcessAssembleBundle and POST /api/v1/.../sourcemaps.
func (s *Service) UploadBundleDirect(ctx context.Context, tenantID database.TenantID, projectID string, zipBytes []byte, release string) (int, int64, error) {
	maps, totalUncompressed, err := ExtractBundleMaps(zipBytes)
	if err != nil {
		return 0, 0, err
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return 0, 0, err
	}
	projUUID, err := parseUUID(projectID)
	if err != nil {
		return 0, 0, err
	}

	// Enforce plans.max_artifact_bytes quota (ADR-017 §7.2).
	var newMapBytes int64
	for _, m := range maps {
		newMapBytes += int64(len(m.Content))
	}
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		used, sErr := qtx.SumOrganizationArtifactBytes(ctx, orgUUID)
		if sErr != nil {
			return sErr
		}
		maxBytes, mErr := qtx.GetOrganizationMaxArtifactBytes(ctx, orgUUID)
		if mErr != nil {
			return mErr
		}
		if used+newMapBytes > maxBytes {
			return ErrQuotaExceeded
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}

	// Encrypt and persist each .map to ObjectStore under org/<org_id>/<sha256>.
	type storedItem struct {
		m         ExtractedMap
		sha256Hex string
		objKey    string
	}
	stored := make([]storedItem, 0, len(maps))
	for _, m := range maps {
		sum256 := sha256.Sum256(m.Content)
		shaHex := hex.EncodeToString(sum256[:])
		objKey := fmt.Sprintf("org/%s/%s", tenantID.String(), shaHex)

		enc, eErr := s.cipher.Encrypt(ArtifactScope(tenantID.String(), shaHex), m.Content)
		if eErr != nil {
			return 0, 0, fmt.Errorf("encrypt sourcemap: %w", eErr)
		}
		if pErr := s.store.Put(ctx, objKey, enc); pErr != nil {
			return 0, 0, fmt.Errorf("store sourcemap: %w", pErr)
		}
		stored = append(stored, storedItem{m: m, sha256Hex: shaHex, objKey: objKey})
	}

	now := s.clk.Now().UTC()
	rel := strings.TrimSpace(release)
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if rel != "" {
			if _, rErr := qtx.UpsertRelease(ctx, sqlcgen.UpsertReleaseParams{
				OrganizationID: orgUUID,
				ProjectID:      projUUID,
				Btrim:          rel,
				FirstSeen:      pgtype.Timestamptz{Time: now, Valid: true},
				EventCount:     0,
			}); rErr != nil {
				return rErr
			}
		}
		for _, item := range stored {
			if _, uErr := qtx.UpsertSourceMapArtifact(ctx, sqlcgen.UpsertSourceMapArtifactParams{
				ID:             newPgUUID(),
				OrganizationID: orgUUID,
				ProjectID:      projUUID,
				DebugID:        item.m.DebugID,
				ReleaseVersion: rel,
				AbsPath:        item.m.AbsPath,
				Sha256:         item.sha256Hex,
				ObjectKey:      item.objKey,
				SizeBytes:      int64(len(item.m.Content)),
				LastUsedAt:     pgtype.Timestamptz{Time: now, Valid: true},
			}); uErr != nil {
				return uErr
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return len(stored), totalUncompressed, nil
}

// DeminifyPayload synchronously deminifies stacktrace frames in a normalized
// Sentry event payload BEFORE grouping, within a strict 500ms budget (ADR-017 §7.4).
// On missing artifact or timeout, returns the original payload (with a _meta note)
// without error and without retry.
func (s *Service) DeminifyPayload(ctx context.Context, orgID, projectID string, payload json.RawMessage) json.RawMessage {
	budgetCtx, cancel := context.WithTimeout(ctx, DeminifyBudget)
	defer cancel()

	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		return payload
	}
	orgUUID, err := parseUUID(orgID)
	if err != nil {
		return payload
	}
	projUUID, err := parseUUID(projectID)
	if err != nil {
		return payload
	}

	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil || doc == nil {
		return payload
	}

	// Build debug_id lookup map from debug_meta.images (code_file -> debug_id).
	debugIDsByFile := make(map[string]string)
	var singleDebugID string
	if dm, ok := doc["debug_meta"].(map[string]any); ok {
		if imgs, ok := dm["images"].([]any); ok {
			for _, rawImg := range imgs {
				img, ok := rawImg.(map[string]any)
				if !ok {
					continue
				}
				did, _ := img["debug_id"].(string)
				did = normalizeDebugID(did)
				if did == "" {
					continue
				}
				cf, _ := img["code_file"].(string)
				if cf != "" {
					debugIDsByFile[cf] = did
				}
				if singleDebugID == "" {
					singleDebugID = did
				}
			}
		}
	}

	release, _ := doc["release"].(string)
	release = strings.TrimSpace(release)

	excObj, ok := doc["exception"].(map[string]any)
	if !ok {
		return payload
	}
	excVals, ok := excObj["values"].([]any)
	if !ok || len(excVals) == 0 {
		return payload
	}

	var (
		modified bool
		timedOut bool
		missing  bool
	)

	for _, rawExc := range excVals {
		exc, ok := rawExc.(map[string]any)
		if !ok {
			continue
		}
		st, ok := exc["stacktrace"].(map[string]any)
		if !ok {
			continue
		}
		frames, ok := st["frames"].([]any)
		if !ok {
			continue
		}

		for _, rawFrame := range frames {
			if budgetCtx.Err() != nil {
				timedOut = true
				break
			}
			frame, ok := rawFrame.(map[string]any)
			if !ok {
				continue
			}
			lineF, ok := frame["lineno"].(float64)
			if !ok || int(lineF) <= 0 {
				continue
			}
			colF, _ := frame["colno"].(float64)
			absPath, _ := frame["abs_path"].(string)
			filename, _ := frame["filename"].(string)

			debugID := debugIDsByFile[absPath]
			if debugID == "" {
				debugID = debugIDsByFile[filename]
			}
			if debugID == "" && len(debugIDsByFile) == 0 {
				debugID = singleDebugID
			}

			sm, found := s.loadSourceMap(budgetCtx, tid, orgUUID, projUUID, debugID, release, absPath)
			if budgetCtx.Err() != nil {
				timedOut = true
				break
			}
			if !found {
				if debugID != "" {
					missing = true
				}
				continue
			}

			pos := sm.Lookup(int(lineF), int(colF))
			if !pos.Found {
				continue
			}

			// Preserve minified frame under _raw (ADR-017 §7.4).
			frame["_raw"] = map[string]any{
				"filename": filename,
				"abs_path": absPath,
				"function": frame["function"],
				"lineno":   int(lineF),
				"colno":    int(colF),
			}
			frame["filename"] = pos.Filename
			frame["abs_path"] = pos.Filename
			frame["lineno"] = pos.Line
			frame["colno"] = pos.Column
			if pos.Function != "" {
				frame["function"] = pos.Function
			}
			// Scrub context lines extracted from sourcesContent (ADR-017 §7.4).
			if pos.ContextLine != "" {
				frame["context_line"] = redaction.ScrubString(pos.ContextLine)
			}
			if len(pos.PreContext) > 0 {
				pre := make([]string, len(pos.PreContext))
				for i, l := range pos.PreContext {
					pre[i] = redaction.ScrubString(l)
				}
				frame["pre_context"] = pre
			}
			if len(pos.PostContext) > 0 {
				post := make([]string, len(pos.PostContext))
				for i, l := range pos.PostContext {
					post[i] = redaction.ScrubString(l)
				}
				frame["post_context"] = post
			}
			modified = true
		}
		if timedOut {
			break
		}
	}

	if timedOut || missing {
		meta, _ := doc["_meta"].(map[string]any)
		if meta == nil {
			meta = make(map[string]any)
		}
		if timedOut {
			meta["sourcemaps"] = "timeout"
		} else {
			meta["sourcemaps"] = "missing"
		}
		doc["_meta"] = meta
		modified = true
	}

	if !modified {
		return payload
	}
	reencoded, err := json.Marshal(doc)
	if err != nil {
		return payload
	}
	return reencoded
}

func (s *Service) loadSourceMap(
	ctx context.Context,
	tid database.TenantID,
	orgUUID, projUUID pgtype.UUID,
	debugID, release, absPath string,
) (*ParsedSourceMap, bool) {
	if debugID == "" && (release == "" || absPath == "") {
		return nil, false
	}

	var art sqlcgen.SourcemapArtifact
	var found bool
	err := database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		qtx := s.q.WithTx(tx)
		if debugID != "" {
			row, gErr := qtx.GetSourceMapArtifactByDebugID(ctx, sqlcgen.GetSourceMapArtifactByDebugIDParams{
				OrganizationID: orgUUID,
				ProjectID:      projUUID,
				DebugID:        debugID,
			})
			if gErr == nil {
				art = row
				found = true
				return nil
			}
		}
		if release != "" && absPath != "" {
			row, gErr := qtx.GetSourceMapArtifactByReleasePath(ctx, sqlcgen.GetSourceMapArtifactByReleasePathParams{
				OrganizationID: orgUUID,
				ProjectID:      projUUID,
				ReleaseVersion: release,
				AbsPath:        absPath,
			})
			if gErr == nil {
				art = row
				found = true
				return nil
			}
		}
		return nil
	})
	if err != nil || !found {
		return nil, false
	}

	cacheKey := tid.String() + ":" + art.Sha256
	if sm, ok := s.cache.Get(cacheKey); ok {
		return sm, true
	}
	select {
	case s.parse <- struct{}{}:
		defer func() { <-s.parse }()
	case <-ctx.Done():
		return nil, false
	}
	// Events of the same error arrive together: the first one read the map.
	if sm, ok := s.cache.Get(cacheKey); ok {
		return sm, true
	}

	enc, err := s.store.Get(ctx, art.ObjectKey)
	if err != nil {
		return nil, false
	}
	plain, err := s.cipher.Decrypt(ArtifactScope(tid.String(), art.Sha256), enc)
	if err != nil {
		return nil, false
	}
	sm, err := ParseSourceMapV3(plain)
	if err != nil {
		// Remember it: reading it again for every event would be as slow.
		s.logger.WarnContext(ctx, "sourcemaps: unusable map", "artifact_id", art.ID.String(), "error", err)
		sm = &ParsedSourceMap{}
	}
	s.cache.Put(cacheKey, sm)

	// Best-effort touch last_used_at for 90-day retention (ADR-017 §7.3).
	_ = database.WithTenantTx(ctx, s.pool, tid, func(tx pgx.Tx) error {
		return s.q.WithTx(tx).TouchSourceMapArtifactLastUsed(ctx, sqlcgen.TouchSourceMapArtifactLastUsedParams{
			OrganizationID: orgUUID,
			ID:             art.ID,
			LastUsedAt:     pgtype.Timestamptz{Time: s.clk.Now().UTC(), Valid: true},
		})
	})
	return sm, true
}

// AssembleBundleWorker adapts Service.ProcessAssembleBundle to river.Worker.
type AssembleBundleWorker struct {
	river.WorkerDefaults[AssembleBundleArgs]
	svc *Service
}

// NewAssembleBundleWorker constructs a River worker for sourcemaps.assemble_bundle.
func NewAssembleBundleWorker(svc *Service) *AssembleBundleWorker {
	return &AssembleBundleWorker{svc: svc}
}

// Work executes an AssembleBundleArgs job.
func (w *AssembleBundleWorker) Work(ctx context.Context, job *river.Job[AssembleBundleArgs]) error {
	return w.svc.ProcessAssembleBundle(ctx, job.Args)
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func parseUUID(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(strings.TrimSpace(s)); err != nil {
		return pgtype.UUID{}, err
	}
	return u, nil
}

func newPgUUID() pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(uuid.NewString())
	return u
}

// scopeRecordUUID derives a deterministic valid UUIDv5 from a content hash so
// ADR-015 crypto.Scope.RecordID always satisfies strict UUID validation.
// ChunkScope is what the encryption of an uploaded chunk is bound to.
func ChunkScope(orgID, sha1 string) crypto.Scope {
	return crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: orgID, Table: "artifact_chunks", Column: "blob", RecordID: scopeRecordUUID(sha1)}
}

// ArtifactScope is what the encryption of a source map is bound to.
func ArtifactScope(orgID, sha256 string) crypto.Scope {
	return crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: orgID, Table: "sourcemap_artifacts", Column: "blob", RecordID: scopeRecordUUID(sha256)}
}

func scopeRecordUUID(hashHex string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(hashHex)).String()
}
