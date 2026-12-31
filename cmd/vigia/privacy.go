package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/privacy"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/crypto"
)

// newPrivacyHandler wires the export and erasure endpoints. Without an
// encryption key or a writable artifact store (development only) it returns
// nil and the endpoints answer 503.
func newPrivacyHandler(cfg config.Config, pool *pgxpool.Pool, enc *crypto.EnvelopeEncrypter, authz privacy.Authorizer, client *river.Client[pgx.Tx], clk clock.Clock, logger *slog.Logger) (*privacy.Handler, error) {
	if enc == nil {
		return nil, nil
	}
	store, err := openPrivacyStore(cfg, logger)
	if err != nil || store == nil {
		return nil, err
	}
	svc, err := privacy.NewService(privacy.ServiceConfig{
		Pool: pool, Store: store, Cipher: enc, Authorizer: authz,
		Enqueuer: privacy.RiverEnqueuer{Client: client}, Clock: clk, Logger: logger,
	})
	if err != nil {
		return nil, err
	}
	return privacy.NewHandler(svc, cfg.TrustedProxies, logger)
}

// openPrivacyStore opens the artifact store, which must be able to list its
// objects: without that, files of deleted customers would stay behind.
func openPrivacyStore(cfg config.Config, logger *slog.Logger) (privacy.Store, error) {
	store, err := openArtifactStore(cfg, os.Getenv, logger)
	if err != nil || store == nil {
		return nil, err
	}
	walkable, ok := store.(privacy.Store)
	if !ok {
		return nil, fmt.Errorf("ARTIFACT_STORE=%q cannot list its objects", cfg.ArtifactStore)
	}
	return walkable, nil
}

// addPrivacyWorkers registers exports, erasures and the hourly cleanup.
func addPrivacyWorkers(workers *river.Workers, cfg config.Config, pool *pgxpool.Pool, logger *slog.Logger) ([]*river.PeriodicJob, error) {
	if cfg.EncryptionKey.IsEmpty() {
		logger.Warn("data export, erasure and purge disabled (requires ENCRYPTION_KEY_FILE)")
		return nil, nil
	}
	keyring, err := crypto.ParseKeyring([]byte(cfg.EncryptionKey.Value()))
	if err != nil {
		return nil, fmt.Errorf("privacy keyring: %w", err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(keyring)
	if err != nil {
		return nil, fmt.Errorf("privacy encrypter: %w", err)
	}
	store, err := openPrivacyStore(cfg, logger)
	if err != nil || store == nil {
		return nil, err
	}
	svc, err := privacy.NewService(privacy.ServiceConfig{Pool: pool, Store: store, Cipher: enc, Clock: clock.System{}, Logger: logger})
	if err != nil {
		return nil, err
	}
	river.AddWorker(workers, privacy.NewProcessRequestWorker(svc))
	river.AddWorker(workers, privacy.NewCleanupWorker(svc))
	return []*river.PeriodicJob{river.NewPeriodicJob(
		river.PeriodicInterval(time.Hour),
		func() (river.JobArgs, *river.InsertOpts) { return privacy.CleanupArgs{}, nil },
		nil,
	)}, nil
}

func (s compositeAPIServer) CreateDataExport(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.CreateDataExportParams) {
	if s.privacy == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.privacy.CreateDataExport(w, r, orgId, params)
}

func (s compositeAPIServer) DownloadDataExport(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, requestId api.DataRequestIDPath) {
	if s.privacy == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.privacy.DownloadDataExport(w, r, orgId, requestId)
}

func (s compositeAPIServer) ListDataRequests(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	if s.privacy == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.privacy.ListDataRequests(w, r, orgId)
}

func (s compositeAPIServer) CreateDataErasure(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.CreateDataErasureParams) {
	if s.privacy == nil {
		writeServiceUnavailable(w, r)
		return
	}
	s.privacy.CreateDataErasure(w, r, orgId, projectId, params)
}
