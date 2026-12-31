package store

import (
	"context"
	"fmt"

	plate "github.com/chuckyatsuk/plate/internal/plate"
)

// Poster backfill. finalize queues a video's `poster` alongside its `detail`;
// a deployment upgraded from a version that queued only `detail` holds videos
// whose poster nothing will ever derive (they answer `not_derived` until it is
// requested). These two queries are the operator's view of that backlog and the
// one-off backfill that clears it. Both report counts, never ids.

// liveVideosSQL selects every live (not deleted) video with its skip_derivations
// flag, read from the asset's own ORIGINAL upload row (an asset with no upload
// row was never brokered and never declined anything).
const liveVideosSQL = `
		SELECT a.id, a.account, COALESCE(u.skip_derivations, false) AS skip
		FROM assets a
		LEFT JOIN uploads u ON u.id = a.id AND u.account = a.account AND u.rendition_asset IS NULL
		WHERE a.kind = 'video' AND a.deleted_at IS NULL`

// posterStatesSQL is each live video's EFFECTIVE poster state — the same rule
// the asset read and the delivery resolver use (effectiveRenditionsSQL) — with
// NULL meaning "no row and no job": the backlog.
var posterStatesSQL = `
		WITH v AS (` + liveVideosSQL + `),
		     e AS (` + effectiveRenditionsSQL(`intent = 'poster'`) + `)
		SELECT v.id, v.account, v.skip, e.status
		FROM v LEFT JOIN e ON e.asset = v.id`

// PosterBacklog is the operator's view of video posters.
type PosterBacklog struct {
	LiveVideos      int64 // live (not deleted) videos
	SkipDerivations int64 // of those, uploaded with skip_derivations — counted apart, never touched
	Ready           int64 // non-skip videos with a ready poster
	Queued          int64 // non-skip videos whose poster job is queued or running
	Failed          int64 // non-skip videos whose poster failed (retry: request the rendition)
	Backlog         int64 // non-skip videos with no poster row and no poster job
	Other           int64 // non-skip videos in any other state (e.g. a not_derived poster)
}

// PosterBacklogStatus reports every live video's poster state, across every
// account.
func (p *Postgres) PosterBacklogStatus(ctx context.Context) (PosterBacklog, error) {
	var b PosterBacklog
	err := p.pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE skip),
		       count(*) FILTER (WHERE NOT skip AND status = 'ready'),
		       count(*) FILTER (WHERE NOT skip AND status = 'pending'),
		       count(*) FILTER (WHERE NOT skip AND status = 'failed'),
		       count(*) FILTER (WHERE NOT skip AND status IS NULL),
		       count(*) FILTER (WHERE NOT skip AND status NOT IN ('ready', 'pending', 'failed'))
		FROM (`+posterStatesSQL+`) s`).Scan(
		&b.LiveVideos, &b.SkipDerivations, &b.Ready, &b.Queued, &b.Failed, &b.Backlog, &b.Other)
	if err != nil {
		return PosterBacklog{}, fmt.Errorf("store: poster backlog: %w", err)
	}
	return b, nil
}

// PosterBackfillResult counts what a backfill did.
type PosterBackfillResult struct {
	Enqueued int64 // poster jobs created for backlog videos
	Already  int64 // backlog videos that had gained a poster job by the time it was queued
	Retried  int64 // failed poster jobs re-queued (RetryFailed only)
}

// PosterBackfillOptions shapes one backfill pass.
type PosterBackfillOptions struct {
	// Max > 0 stops after that many videos (backlog first, then retries).
	Max int
	// RetryFailed also re-queues every live, non-skip video whose latest POSTER
	// job failed (and whose poster is not otherwise ready). Only poster jobs:
	// a failed detail or loop is left alone.
	RetryFailed bool
}

// failedPosterJobsSQL selects live, non-skip videos whose LATEST poster job
// failed and whose effective poster state is `failed` (a ready poster with a
// later failed job is not a failure to retry).
var failedPosterJobsSQL = `
		SELECT s.id, s.account FROM (` + posterStatesSQL + `) s
		JOIN LATERAL (
			SELECT status FROM jobs
			WHERE asset = s.id AND intent = 'poster'
			ORDER BY created DESC LIMIT 1
		) lj ON true
		WHERE NOT s.skip AND s.status = 'failed' AND lj.status = 'failed'
		ORDER BY s.id`

// BackfillPosters queues a `poster` job (via EnqueueJob's idempotent path) for
// every video in the backlog: live, not skip_derivations, no poster row and no
// poster job. A failed poster is NOT in the backlog; with RetryFailed it is
// re-queued too (EnqueueJob re-queues a failed job), poster jobs only. A rerun
// after a complete pass enqueues 0 (and, once the retries have run, retries
// only those that failed again).
func (p *Postgres) BackfillPosters(ctx context.Context, opt PosterBackfillOptions) (PosterBackfillResult, error) {
	var res PosterBackfillResult
	if opt.Max < 0 {
		return res, fmt.Errorf("store: backfill max must be >= 0, got %d", opt.Max)
	}
	remaining := func() int {
		if opt.Max == 0 {
			return 0
		}
		return opt.Max - int(res.Enqueued+res.Already+res.Retried)
	}

	backlog, err := p.posterVideos(ctx, `SELECT id, account FROM (`+posterStatesSQL+`) s
		WHERE NOT skip AND status IS NULL ORDER BY id`, opt.Max)
	if err != nil {
		return res, err
	}
	for _, v := range backlog {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		_, created, err := p.enqueueJob(ctx, v.account, v.id, plate.Poster)
		if err != nil {
			return res, fmt.Errorf("store: enqueue poster: %w", err)
		}
		if created {
			res.Enqueued++
		} else {
			res.Already++
		}
	}

	if !opt.RetryFailed || (opt.Max > 0 && remaining() <= 0) {
		return res, nil
	}
	failed, err := p.posterVideos(ctx, failedPosterJobsSQL, remaining())
	if err != nil {
		return res, err
	}
	for _, v := range failed {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if _, created, err := p.enqueueJob(ctx, v.account, v.id, plate.Poster); err != nil {
			return res, fmt.Errorf("store: re-queue poster: %w", err)
		} else if created {
			res.Retried++
		}
	}
	return res, nil
}

type posterVideo struct{ id, account string }

// posterVideos runs a (id, account) selection, LIMITed when limit > 0.
func (p *Postgres) posterVideos(ctx context.Context, q string, limit int) ([]posterVideo, error) {
	args := []any{}
	if limit > 0 {
		q = `SELECT id, account FROM (` + q + `) q ORDER BY id LIMIT $1`
		args = append(args, limit)
	}
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: poster videos: %w", err)
	}
	defer rows.Close()
	var out []posterVideo
	for rows.Next() {
		var v posterVideo
		if err := rows.Scan(&v.id, &v.account); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
