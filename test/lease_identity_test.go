package plate_test

// The lease IDENTITY on a job's outcome writes, against real Postgres. A status
// check alone ("is it running?") is not enough: the case the identity exists for
// is a job that is RUNNING AGAIN under a newer claim — superseded by an authored
// file and re-claimed as the remux, or reclaimed after a stale heartbeat — when
// the OLD claim finally tries to record its outcome. Every outcome write from the
// old claim must get ErrLeaseLost and change nothing.

import (
	"context"
	"errors"
	"testing"
	"time"

	plate "github.com/chuckyatsuk/plate/internal/plate"
	"github.com/chuckyatsuk/plate/internal/store"
)

type jobSnapshot struct {
	Status, Mode string
	Retries      int32
	LockedAt     *time.Time
	Reason       *string
	LastError    *string
	Renditions   int
}

func snapshotJob(t *testing.T, st *store.Postgres, jobID, assetID string, intent plate.Intent) jobSnapshot {
	t.Helper()
	var s jobSnapshot
	ctx := context.Background()
	if err := st.Pool().QueryRow(ctx, `
		SELECT status, mode, retries, locked_at, reason, last_error FROM jobs WHERE id = $1`, jobID).
		Scan(&s.Status, &s.Mode, &s.Retries, &s.LockedAt, &s.Reason, &s.LastError); err != nil {
		t.Fatalf("snapshot job: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM renditions WHERE asset = $1 AND intent = $2`,
		assetID, string(intent)).Scan(&s.Renditions); err != nil {
		t.Fatalf("snapshot renditions: %v", err)
	}
	return s
}

func sameSnapshot(a, b jobSnapshot) bool {
	eqT := (a.LockedAt == nil) == (b.LockedAt == nil) && (a.LockedAt == nil || a.LockedAt.Equal(*b.LockedAt))
	eqS := func(x, y *string) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.Status == b.Status && a.Mode == b.Mode && a.Retries == b.Retries && eqT &&
		eqS(a.Reason, b.Reason) && eqS(a.LastError, b.LastError) && a.Renditions == b.Renditions
}

// outcomeWrites are every write that records a job's outcome, each under a
// given lease.
func outcomeWrites(st *store.Postgres, lease store.JobLease, asset string, intent plate.Intent) map[string]func() error {
	ctx := context.Background()
	w, h := int32(160), int32(120)
	return map[string]func() error{
		"CompleteJob": func() error {
			return st.CompleteJob(ctx, lease, store.RenditionRecord{Key: "stale", Mode: "public", Width: &w, Height: &h})
		},
		"CompleteJobNoRendition": func() error { return st.CompleteJobNoRendition(ctx, lease) },
		"FailJob":                func() error { return st.FailJob(ctx, lease, 1, plate.ReasonCodeFailed, "stale claim") },
		"FailedRenditionForCeiling": func() error {
			return st.FailedRenditionForCeiling(ctx, lease, asset, intent, plate.ReasonCodeExceededDurationCeiling)
		},
	}
}

var outcomeWriteNames = []string{"CompleteJob", "CompleteJobNoRendition", "FailJob", "FailedRenditionForCeiling"}

// assertOldClaimRefused drives ONE outcome write under the OLD lease (each write
// gets its own fresh job, so each is pinned on its own) and requires
// ErrLeaseLost and an unchanged job + rendition row; then the current claim's
// same write still succeeds.
func assertOldClaimRefused(t *testing.T, st *store.Postgres, name string, old, current store.ClaimedJob) {
	t.Helper()
	before := snapshotJob(t, st, old.ID, old.Asset, old.Intent)
	if before.Status != "running" || before.LockedAt == nil || before.LockedAt.Equal(old.LockedAt) {
		t.Fatalf("%s precondition: job must be running under a NEWER claim; got %+v (old lease %v)", name, before, old.LockedAt)
	}
	if err := outcomeWrites(st, old.Lease(), old.Asset, old.Intent)[name](); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("old claim's %s = %v, want ErrLeaseLost", name, err)
	}
	if after := snapshotJob(t, st, old.ID, old.Asset, old.Intent); !sameSnapshot(before, after) {
		t.Errorf("old claim's %s changed state:\n before %+v\n after  %+v", name, before, after)
	}
	if err := outcomeWrites(st, current.Lease(), current.Asset, current.Intent)[name](); err != nil {
		t.Errorf("current claim's %s: %v", name, err)
	}
}

// (1) Superseded by an authored file, then re-claimed as the remux.
func TestLease_SupersededThenReclaimed_OldClaimRefused(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()
	for _, name := range outcomeWriteNames {
		assetID := seedAssetForQueue(t, st)
		if _, err := st.EnqueueJob(ctx, reconcileAccount, assetID, plate.Poster); err != nil {
			t.Fatal(err)
		}
		derive, err := st.ClaimNextJob(ctx, 15*time.Minute)
		if err != nil || derive.Mode == "remux" || derive.Asset != assetID {
			t.Fatalf("claim derive: %+v %v", derive, err)
		}
		if _, err := st.EnqueueRemuxJob(ctx, reconcileAccount, assetID, plate.Poster, "staging/authored"); err != nil {
			t.Fatal(err)
		}
		remux, err := st.ClaimNextJob(ctx, 15*time.Minute)
		if err != nil || remux.ID != derive.ID || remux.Mode != "remux" {
			t.Fatalf("claim remux: %+v %v, want the same job re-claimed as a remux", remux, err)
		}
		assertOldClaimRefused(t, st, name, derive, remux)
	}
}

// (2) A stale lease reclaimed by a second claim.
func TestLease_StaleReclaimed_OldClaimRefused(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()
	for _, name := range outcomeWriteNames {
		assetID := seedAssetForQueue(t, st)
		if _, err := st.EnqueueJob(ctx, reconcileAccount, assetID, plate.Detail); err != nil {
			t.Fatal(err)
		}
		first, err := st.ClaimNextJob(ctx, 15*time.Minute)
		if err != nil || first.Asset != assetID {
			t.Fatalf("claim: %+v %v", first, err)
		}
		// A negative TTL makes the fresh heartbeat stale (as in TestQueue_StaleLeaseIsReclaimed).
		second, err := st.ClaimNextJob(ctx, -time.Second)
		if err != nil || second.ID != first.ID {
			t.Fatalf("reclaim: %+v %v, want the same job", second, err)
		}
		assertOldClaimRefused(t, st, name, first, second)
	}
}
