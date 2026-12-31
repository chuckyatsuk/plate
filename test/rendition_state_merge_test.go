package plate_test

// The asset read's rendition state is the rendition ROW merged with the intent's
// LATEST JOB (effectiveRenditionsSQL). This pins every branch of that merge
// against real Postgres: the resolver tests use a stub store, so they prove the
// handler's mapping, not this SQL.

import (
	"context"
	"testing"

	"github.com/chuckyatsuk/plate/internal/id"
	plate "github.com/chuckyatsuk/plate/internal/plate"
)

func TestRenditionStateMerge_RowTimesLatestJob(t *testing.T) {
	st := freshStore(t)
	ctx := context.Background()

	const absent = "<absent>"
	for _, c := range []struct {
		name               string
		row, rowReason     string // "" = no row
		jobs               []string
		jobReason          string
		wantStatus, wantRs string // wantRs: reason, "" = none
	}{
		{name: "no row, no job", wantStatus: absent},
		{name: "no row, queued job", jobs: []string{"queued"}, wantStatus: "pending"},
		{name: "no row, running job", jobs: []string{"running"}, wantStatus: "pending"},
		{name: "no row, failed job", jobs: []string{"failed"}, jobReason: "failed", wantStatus: "failed", wantRs: "failed"},
		{name: "no row, succeeded job", jobs: []string{"succeeded"}, wantStatus: absent},
		{name: "not_derived row, queued job (requested later)", row: "not_derived", jobs: []string{"queued"}, wantStatus: "pending"},
		{name: "not_derived row, failed job", row: "not_derived", jobs: []string{"failed"}, jobReason: "failed", wantStatus: "failed", wantRs: "failed"},
		{name: "not_derived row, no job", row: "not_derived", wantStatus: "not_derived"},
		{name: "ready row, later failed job (never demoted)", row: "ready", jobs: []string{"succeeded", "failed"}, jobReason: "failed", wantStatus: "ready"},
		{name: "ready row, later queued job (never demoted)", row: "ready", jobs: []string{"succeeded", "queued"}, wantStatus: "ready"},
		{name: "failed row (a refusal), no newer job", row: "failed", rowReason: "exceeded_duration_ceiling", jobs: []string{"succeeded"}, wantStatus: "failed", wantRs: "exceeded_duration_ceiling"},
		{name: "failed row, queued job (authored over it)", row: "failed", rowReason: "authored_loop_too_long", jobs: []string{"queued"}, wantStatus: "pending"},
		{name: "failed job then a retry queued", jobs: []string{"failed", "queued"}, wantStatus: "pending"},
	} {
		assetID := seedAssetForQueue(t, st)
		if c.row != "" {
			var reason any
			if c.rowReason != "" {
				reason = c.rowReason
			}
			if _, err := st.Pool().Exec(ctx, `INSERT INTO renditions (asset, intent, status, reason) VALUES ($1, 'loop', $2, $3)`,
				assetID, c.row, reason); err != nil {
				t.Fatalf("%s: seed row: %v", c.name, err)
			}
		}
		for i, js := range c.jobs {
			var reason any
			if js == "failed" && c.jobReason != "" {
				reason = c.jobReason
			}
			if _, err := st.Pool().Exec(ctx, `
				INSERT INTO jobs (id, account, asset, intent, status, reason, created)
				VALUES ($1, $2, $3, 'loop', $4, $5, now() + make_interval(secs => $6))`,
				id.New(), reconcileAccount, assetID, js, reason, i); err != nil {
				t.Fatalf("%s: seed job: %v", c.name, err)
			}
		}
		a, err := st.GetAsset(ctx, reconcileAccount, assetID)
		if err != nil {
			t.Fatalf("%s: get asset: %v", c.name, err)
		}
		gotStatus, gotReason := absent, ""
		for _, r := range a.Renditions {
			if r.Intent == plate.Loop {
				gotStatus = string(r.Status)
				if r.Reason != nil {
					gotReason = string(*r.Reason)
				}
			}
		}
		if gotStatus != c.wantStatus || gotReason != c.wantRs {
			t.Errorf("%s: loop = %s (reason %q), want %s (reason %q)", c.name, gotStatus, gotReason, c.wantStatus, c.wantRs)
		}
	}
}
