package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/platform/jobs"
)

type fakeRiver struct {
	stopErr      error
	cancelCalled bool
	cancelErr    error
}

func (f *fakeRiver) Stop(ctx context.Context) error {
	if f.stopErr != nil {
		<-ctx.Done()
		return f.stopErr
	}
	return nil
}

func (f *fakeRiver) StopAndCancel(context.Context) error {
	f.cancelCalled = true
	return f.cancelErr
}

func TestStopRiverGracefully(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	clean := &fakeRiver{}
	if err := stopRiverGracefully(clean, time.Second, logger, jobs.RoleWorker); err != nil || clean.cancelCalled {
		t.Fatalf("clean stop: err=%v cancel=%v, want nil and no cancel", err, clean.cancelCalled)
	}

	// Jobs still running after the soft timeout are cancelled, not abandoned.
	stuck := &fakeRiver{stopErr: context.DeadlineExceeded}
	if err := stopRiverGracefully(stuck, 20*time.Millisecond, logger, jobs.RoleDispatcher); err != nil || !stuck.cancelCalled {
		t.Fatalf("stuck stop: err=%v cancel=%v, want nil and cancel", err, stuck.cancelCalled)
	}

	failing := &fakeRiver{stopErr: context.DeadlineExceeded, cancelErr: errors.New("boom")}
	if err := stopRiverGracefully(failing, 20*time.Millisecond, logger, jobs.RoleWorker); err == nil {
		t.Fatal("cancel failure must be reported")
	}
}
