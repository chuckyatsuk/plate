package plate_test

// The poster backfill (`plate renditions status` / `backfill-posters`), against
// real Postgres: it queues a poster for exactly the videos whose poster nothing
// will derive — live, not skip_derivations, no poster row, no poster job — and
// a rerun queues nothing.

import (
	"context"
	"testing"

	"github.com/chuckyatsuk/plate/internal/id"
	"github.com/chuckyatsuk/plate/internal/store"
)

type backfillSeed struct {
	t  *testing.T
	st *store.Postgres
}

// asset seeds a finalized asset of kind with its original upload row (carrying
// skip_derivations), optionally deleted.
func (s backfillSeed) asset(kind string, skip, deleted bool) string {
	s.t.Helper()
	ctx := context.Background()
	assetID := id.New()
	key := reconcileAccount + "/" + assetID
	if _, err := s.st.Pool().Exec(ctx, `
		INSERT INTO uploads (id, account, key, content_type, size_bytes, finalized_at, skip_derivations)
		VALUES ($1, $2, $3, $4, 4096, now(), $5)`,
		assetID, reconcileAccount, key, kind+"/mp4", skip); err != nil {
		s.t.Fatalf("seed upload: %v", err)
	}
	if _, err := s.st.Pool().Exec(ctx, `
		INSERT INTO assets (id, account, kind, vault_key, vault_checksum, vault_size_bytes, probe_status, deleted_at)
		VALUES ($1, $2, $3, $4, '', 4096, 'pending', CASE WHEN $5 THEN now() END)`,
		assetID, reconcileAccount, kind, key, deleted); err != nil {
		s.t.Fatalf("seed asset: %v", err)
	}
	return assetID
}

func (s backfillSeed) exec(q string, args ...any) {
	s.t.Helper()
	if _, err := s.st.Pool().Exec(context.Background(), q, args...); err != nil {
		s.t.Fatalf("seed: %v", err)
	}
}

func posterJobs(t *testing.T, st *store.Postgres, assetID string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM jobs WHERE asset = $1 AND intent = 'poster'`, assetID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPosterBackfill_QueuesOnlyTheBacklog_RerunQueuesNothing(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()
	s := backfillSeed{t, st}

	backlog := s.asset("video", false, false) // no poster row, no job → the backlog
	ready := s.asset("video", false, false)
	s.exec(`INSERT INTO renditions (asset, intent, status, width, height) VALUES ($1, 'poster', 'ready', 160, 120)`, ready)
	// skip_derivations: one marked as a real finalize marks it, one with no rows
	// at all — the FLAG is what keeps the backfill off it, not the row.
	skipMarked := s.asset("video", true, false)
	s.exec(`INSERT INTO renditions (asset, intent, status) VALUES ($1, 'poster', 'not_derived')`, skipMarked)
	skipBare := s.asset("video", true, false)
	deleted := s.asset("video", false, true)
	audio := s.asset("audio", false, false)
	failed := s.asset("video", false, false)
	s.exec(`INSERT INTO jobs (id, account, asset, intent, status, reason) VALUES ($1, $2, $3, 'poster', 'failed', 'failed')`,
		id.New(), reconcileAccount, failed)
	queued := s.asset("video", false, false)
	s.exec(`INSERT INTO jobs (id, account, asset, intent, status) VALUES ($1, $2, $3, 'poster', 'queued')`,
		id.New(), reconcileAccount, queued)

	before, err := st.PosterBacklogStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := store.PosterBacklog{LiveVideos: 6, SkipDerivations: 2, Ready: 1, Queued: 1, Failed: 1, Backlog: 1}
	if before != want {
		t.Fatalf("status before = %+v\nwant          %+v", before, want)
	}

	res, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Enqueued != 1 || res.Already != 0 {
		t.Fatalf("backfill = %+v, want enqueued=1 already=0", res)
	}
	for name, c := range map[string]struct {
		asset string
		want  int
	}{
		"backlog": {backlog, 1}, "ready": {ready, 0}, "skip (marked)": {skipMarked, 0}, "skip (bare)": {skipBare, 0},
		"deleted": {deleted, 0}, "audio": {audio, 0}, "failed (not re-queued)": {failed, 1}, "queued": {queued, 1},
	} {
		if got := posterJobs(t, st, c.asset); got != c.want {
			t.Errorf("%s video: %d poster jobs after the backfill, want %d", name, got, c.want)
		}
	}

	after, err := st.PosterBacklogStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want = store.PosterBacklog{LiveVideos: 6, SkipDerivations: 2, Ready: 1, Queued: 2, Failed: 1, Backlog: 0}
	if after != want {
		t.Fatalf("status after = %+v\nwant         %+v", after, want)
	}

	// Idempotent: the rerun finds no backlog and queues nothing.
	again, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if again.Enqueued != 0 || again.Already != 0 {
		t.Fatalf("rerun = %+v, want enqueued=0 already=0", again)
	}
	if got := posterJobs(t, st, backlog); got != 1 {
		t.Fatalf("rerun: backlog video has %d poster jobs, want 1", got)
	}
}

// --max caps a pass; the next pass picks up the rest.
func TestPosterBackfill_MaxCapsAPass(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()
	s := backfillSeed{t, st}
	for i := 0; i < 3; i++ {
		s.asset("video", false, false)
	}
	if res, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{Max: 2}); err != nil || res.Enqueued != 2 {
		t.Fatalf("--max 2: %+v %v, want enqueued=2", res, err)
	}
	if res, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{Max: 2}); err != nil || res.Enqueued != 1 {
		t.Fatalf("second pass: %+v %v, want enqueued=1", res, err)
	}
	if b, err := st.PosterBacklogStatus(ctx); err != nil || b.Backlog != 0 || b.Queued != 3 {
		t.Fatalf("status = %+v %v, want backlog=0 queued=3", b, err)
	}
}

// A non-skip video whose poster is in any other state (here a not_derived row)
// is counted as Other, so the buckets always sum to the live videos.
func TestPosterBackfill_StatusCountsOther(t *testing.T) {
	st := freshStore(t)
	s := backfillSeed{t, st}
	nd := s.asset("video", false, false)
	s.exec(`INSERT INTO renditions (asset, intent, status) VALUES ($1, 'poster', 'not_derived')`, nd)
	s.asset("video", false, false) // backlog
	b, err := st.PosterBacklogStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := (store.PosterBacklog{LiveVideos: 2, Backlog: 1, Other: 1}); b != want {
		t.Fatalf("status = %+v, want %+v", b, want)
	}
	// Other is not the backlog: the backfill leaves it alone.
	if res, err := st.BackfillPosters(context.Background(), store.PosterBackfillOptions{}); err != nil || res.Enqueued != 1 {
		t.Fatalf("backfill = %+v %v, want enqueued=1", res, err)
	}
	if got := posterJobs(t, st, nd); got != 0 {
		t.Fatalf("not_derived video got %d poster jobs, want 0", got)
	}
}

// --retry-failed re-queues failed POSTER jobs only: not a failed detail, not a
// skip_derivations video's failed poster, not a ready poster with a later
// failed job. Without the flag nothing failed is touched.
func TestPosterBackfill_RetryFailed_PosterJobsOnly(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()
	s := backfillSeed{t, st}
	failJob := func(asset, intent string) {
		s.exec(`INSERT INTO jobs (id, account, asset, intent, status, reason, created)
			VALUES ($1, $2, $3, $4, 'failed', 'failed', now() - interval '1 minute')`,
			id.New(), reconcileAccount, asset, intent)
	}
	jobs := func(asset, intent, status string) int {
		t.Helper()
		var n int
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE asset = $1 AND intent = $2 AND status = $3`,
			asset, intent, status).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	failedPoster := s.asset("video", false, false)
	failJob(failedPoster, "poster")
	failedDetail := s.asset("video", false, false)
	failJob(failedDetail, "detail")
	s.exec(`INSERT INTO renditions (asset, intent, status, width, height) VALUES ($1, 'poster', 'ready', 160, 120)`, failedDetail)
	skipFailed := s.asset("video", true, false)
	failJob(skipFailed, "poster")
	readyThenFailed := s.asset("video", false, false)
	s.exec(`INSERT INTO renditions (asset, intent, status, width, height) VALUES ($1, 'poster', 'ready', 160, 120)`, readyThenFailed)
	failJob(readyThenFailed, "poster")

	if res, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{}); err != nil || res != (store.PosterBackfillResult{}) {
		t.Fatalf("without --retry-failed: %+v %v, want nothing done", res, err)
	}
	if got := jobs(failedPoster, "poster", "queued"); got != 0 {
		t.Fatalf("without --retry-failed a failed poster was re-queued (%d)", got)
	}

	res, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{RetryFailed: true})
	if err != nil {
		t.Fatal(err)
	}
	if res != (store.PosterBackfillResult{Retried: 1}) {
		t.Fatalf("--retry-failed = %+v, want retried=1 only", res)
	}
	if got := jobs(failedPoster, "poster", "queued"); got != 1 {
		t.Fatalf("failed poster: %d queued poster jobs after the retry, want 1", got)
	}
	for name, c := range map[string]struct{ asset, intent string }{
		"failed detail": {failedDetail, "detail"}, "skip video's poster": {skipFailed, "poster"},
		"ready poster with a later failed job": {readyThenFailed, "poster"},
	} {
		if got := jobs(c.asset, c.intent, "queued"); got != 0 {
			t.Errorf("%s re-queued (%d jobs), want untouched", name, got)
		}
	}
	b, err := st.PosterBacklogStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b.Failed != 0 || b.Queued != 1 {
		t.Fatalf("status after the retry = %+v, want poster_failed=0 poster_queued=1", b)
	}
	// Rerun: the retried job is queued, not failed — nothing more to retry.
	if again, err := st.BackfillPosters(ctx, store.PosterBackfillOptions{RetryFailed: true}); err != nil || again != (store.PosterBackfillResult{}) {
		t.Fatalf("rerun = %+v %v, want nothing", again, err)
	}
}

func TestPosterBackfill_NegativeMaxRefused(t *testing.T) {
	st := freshStore(t)
	backfillSeed{t, st}.asset("video", false, false)
	if _, err := st.BackfillPosters(context.Background(), store.PosterBackfillOptions{Max: -1}); err == nil {
		t.Fatal("--max -1 accepted; a negative cap must be refused, not read as 'no cap'")
	}
	if got, err := st.PosterBacklogStatus(context.Background()); err != nil || got.Backlog != 1 {
		t.Fatalf("after a refused pass: %+v %v, want backlog untouched (1)", got, err)
	}
}
