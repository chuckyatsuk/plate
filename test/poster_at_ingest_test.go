package plate_test

// A video's poster is queued AT INGEST, and an intent answers `pending` only
// while something will produce it. Proven end to end: the real HTTP handler,
// Postgres, MinIO and the real worker with ffmpeg.
//
// The failure this closes: finalize queued only `detail` for a video, and an
// intent with no rendition row resolved `pending`. Unless a consumer thought to
// POST /renditions for `poster`, a video's poster — and every image intent of
// the video, which inherit it — answered `pending` forever, telling the
// consumer to poll for a still nothing would ever derive.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	plate "github.com/chuckyatsuk/plate/internal/plate"
	"github.com/chuckyatsuk/plate/test/harness"
)

func (e *e2e) jobIDs(assetID, intent string) []string {
	e.t.Helper()
	rows, err := e.st.Pool().Query(context.Background(),
		`SELECT id FROM jobs WHERE asset = $1 AND intent = $2 ORDER BY created`, assetID, intent)
	if err != nil {
		e.t.Fatalf("query jobs: %v", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			e.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func (e *e2e) getAsset(assetID string) plate.Asset {
	e.t.Helper()
	resp := e.req("GET", "/v1/assets/"+assetID, nil)
	if resp.Code != 200 {
		e.t.Fatalf("getAsset: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var a plate.Asset
	mustDecode(e.t, resp.Body.Bytes(), &a)
	return a
}

func wantReason(t *testing.T, res plateDeliveryResolution, what string, want plate.ReasonCode) {
	t.Helper()
	if res.Delivery != nil || res.Reason == nil || *res.Reason != string(want) {
		t.Fatalf("%s = delivery %v / reason %s, want delivery:null reason:%s", what, res.Delivery != nil, reasonStr(res.Reason), want)
	}
}

func renditionStatus(a plate.Asset, intent plate.Intent) string {
	for _, r := range a.Renditions {
		if r.Intent == intent {
			return string(r.Status)
		}
	}
	return "<absent>"
}

// The whole path, with NO call to the renditions endpoint: finalize → the
// poster is pending (in the finalize response, the asset read, and delivery) →
// the worker runs → the poster is ready with its dimensions, and the video's
// image intents serve it.
func TestE2E_VideoPosterQueuedAtFinalize_ReadyWithoutRequest(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(t.TempDir(), "ingest.mp4"), 3*time.Second, true), "video/mp4")

	var fin plate.Asset
	mustDecode(t, e.lastFinalizeBody, &fin)
	if got := renditionStatus(fin, plate.Poster); got != "pending" {
		t.Fatalf("finalize response: poster = %s, want pending (finalize queued it)", got)
	}
	if got := renditionStatus(e.getAsset(assetID), plate.Poster); got != "pending" {
		t.Fatalf("asset read: poster = %s, want pending", got)
	}
	if n := len(e.jobIDs(assetID, "poster")); n != 1 {
		t.Fatalf("finalize queued %d poster jobs, want 1", n)
	}
	if n := len(e.jobIDs(assetID, "detail")); n != 1 {
		t.Fatalf("finalize queued %d detail jobs, want 1 (detail stays auto-derived)", n)
	}

	wantReason(t, e.resolve(assetID, "poster"), "poster before the worker", plate.ReasonCodePending)
	wantReason(t, e.resolve(assetID, "thumbnail"), "thumbnail before the worker (inherits the pending poster)", plate.ReasonCodePending)
	// A loop nobody requested is not coming: not_derived, not pending.
	wantReason(t, e.resolve(assetID, "loop"), "unrequested loop", plate.ReasonCodeNotDerived)

	e.drainWorker()

	res := e.resolve(assetID, "poster")
	if res.Delivery == nil {
		t.Fatalf("poster after the worker: no delivery (reason %s) — finalize did not queue it", reasonStr(res.Reason))
	}
	var poster plate.Rendition
	for _, r := range e.getAsset(assetID).Renditions {
		if r.Intent == plate.Poster {
			poster = r
		}
	}
	if poster.Status != plate.RenditionStatus("ready") || poster.Width == nil || poster.Height == nil || *poster.Width != 160 || *poster.Height != 120 {
		t.Fatalf("poster rendition = %+v, want ready 160x120", poster)
	}
	if th := e.resolve(assetID, "thumbnail"); th.Delivery == nil || th.Delivery.Width == nil {
		t.Fatalf("thumbnail after the poster is ready: %+v / %s, want the bounded poster with dims", th.Delivery, reasonStr(th.Reason))
	}
	// Still nobody asked for the loop.
	wantReason(t, e.resolve(assetID, "loop"), "unrequested loop after the worker", plate.ReasonCodeNotDerived)
}

// The poster finalize queued is claimed before the (older, longer) detail job.
func TestE2E_VideoPosterQueuedAtFinalize_ClaimedBeforeDetail(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(t.TempDir(), "order.mp4"), 2*time.Second, true), "video/mp4")

	first, err := e.st.ClaimNextJob(context.Background(), 15*time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if first.Intent != plate.Poster {
		t.Fatalf("first claimed job = %s, want poster (tier 0, ahead of the detail transcode)", first.Intent)
	}
}

// An explicit request for the poster finalize already queued returns THAT job
// (202), not a second one.
func TestE2E_VideoPosterQueuedAtFinalize_ExplicitRequestIsSameJob(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(t.TempDir(), "same.mp4"), 2*time.Second, true), "video/mp4")
	queued := e.jobIDs(assetID, "poster")
	if len(queued) != 1 {
		t.Fatalf("finalize queued %d poster jobs, want 1", len(queued))
	}

	resp := e.req("POST", "/v1/assets/"+assetID+"/renditions", mustJSON(map[string]any{"intent": "poster"}))
	if resp.Code != 202 {
		t.Fatalf("request poster: HTTP %d: %s, want 202 with the queued job", resp.Code, resp.Body.String())
	}
	var job plate.Job
	mustDecode(t, resp.Body.Bytes(), &job)
	if job.Id != queued[0] {
		t.Fatalf("request returned job %s, want the job finalize queued (%s)", job.Id, queued[0])
	}
	if n := len(e.jobIDs(assetID, "poster")); n != 1 {
		t.Fatalf("after the request: %d poster jobs, want still 1", n)
	}
}

// A requested loop: not_derived → (request) pending → (worker) ready.
func TestE2E_RequestedLoop_PendingThenReady(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(t.TempDir(), "loop.mp4"), 3*time.Second, false), "video/mp4")
	wantReason(t, e.resolve(assetID, "loop"), "loop before any request", plate.ReasonCodeNotDerived)

	if resp := e.req("POST", "/v1/assets/"+assetID+"/renditions", mustJSON(map[string]any{"intent": "loop"})); resp.Code != 202 {
		t.Fatalf("request loop: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	wantReason(t, e.resolve(assetID, "loop"), "requested loop before the worker", plate.ReasonCodePending)
	e.drainWorker()
	if res := e.resolve(assetID, "loop"); res.Delivery == nil {
		t.Fatalf("requested loop after the worker: reason %s, want a delivery", reasonStr(res.Reason))
	}
}

// Audio is unchanged at ingest (only `detail` is queued), and an audio asset's
// image intents — nothing derives an image for audio — answer not_derived.
func TestE2E_Audio_ImageIntentsNotDerived(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	src := filepath.Join(t.TempDir(), "tone.m4a")
	bin := os.Getenv("PLATE_FFMPEG_PATH")
	if bin == "" {
		bin = "ffmpeg"
	}
	if out, err := exec.Command(bin, "-hide_banner", "-y", "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
		"-c:a", "aac", src).CombinedOutput(); err != nil {
		t.Fatalf("synth audio: %v\n%s", err, out)
	}
	assetID := e.uploadAndFinalize(src, "audio/mp4")

	if n := len(e.jobIDs(assetID, "detail")); n != 1 {
		t.Fatalf("audio finalize queued %d detail jobs, want 1", n)
	}
	if n := len(e.jobIDs(assetID, "poster")); n != 0 {
		t.Fatalf("audio finalize queued %d poster jobs, want 0 (audio derives only detail)", n)
	}
	wantReason(t, e.resolve(assetID, "detail"), "audio detail before the worker", plate.ReasonCodePending)
	for _, intent := range []string{"lightbox", "thumbnail", "grid"} {
		wantReason(t, e.resolve(assetID, intent), "audio "+intent, plate.ReasonCodeNotDerived)
	}
}

// A poster whose job failed after its retries (no rendition row) answers
// `failed`, never `pending`; requesting it again is the retry: a new job, and
// the poster reads `pending` until the worker runs it.
func TestE2E_FailedPosterJob_IsFailed_RequestRetries(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(t.TempDir(), "retry.mp4"), 2*time.Second, true), "video/mp4")
	if _, err := e.st.Pool().Exec(context.Background(),
		`UPDATE jobs SET status = 'failed', reason = 'failed' WHERE asset = $1 AND intent = 'poster'`, assetID); err != nil {
		t.Fatal(err)
	}
	wantReason(t, e.resolve(assetID, "poster"), "poster whose job failed", plate.ReasonCodeFailed)
	wantReason(t, e.resolve(assetID, "thumbnail"), "thumbnail of a failed poster", plate.ReasonCodeFailed)

	resp := e.req("POST", "/v1/assets/"+assetID+"/renditions", mustJSON(map[string]any{"intent": "poster"}))
	if resp.Code != 202 {
		t.Fatalf("retry poster: HTTP %d: %s, want 202 (a new job)", resp.Code, resp.Body.String())
	}
	if n := len(e.jobIDs(assetID, "poster")); n != 2 {
		t.Fatalf("after the retry: %d poster jobs, want 2 (the failed one and its retry)", n)
	}
	wantReason(t, e.resolve(assetID, "poster"), "poster after the retry request", plate.ReasonCodePending)
	e.drainWorker()
	if res := e.resolve(assetID, "poster"); res.Delivery == nil {
		t.Fatalf("retried poster after the worker: reason %s, want a delivery", reasonStr(res.Reason))
	}
}
