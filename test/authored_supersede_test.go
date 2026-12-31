package plate_test

// An authored file SUPERSEDES the intent's existing job, whatever its state.
// finalize queues every non-skip video's poster, so an authored poster always
// meets a derive poster job — queued, running, or already succeeded with a
// ready (derived) poster. In each case the author's bytes must be what lands,
// and a derive still running when it is superseded must not land its result.
// Authoring over a ready poster that was itself AUTHORED stays a 409.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	plate "github.com/chuckyatsuk/plate/internal/plate"
	"github.com/chuckyatsuk/plate/internal/store"
	"github.com/chuckyatsuk/plate/test/harness"
)

// synthJPEG writes a w×h JPEG still — an authored poster file.
func synthJPEG(t *testing.T, path string, w, h int) string {
	t.Helper()
	bin := os.Getenv("PLATE_FFMPEG_PATH")
	if bin == "" {
		bin = "ffmpeg"
	}
	size := "size=" + strconv.Itoa(w) + "x" + strconv.Itoa(h)
	if out, err := exec.Command(bin, "-hide_banner", "-y", "-f", "lavfi", "-i", "testsrc="+size+":rate=1",
		"-frames:v", "1", path).CombinedOutput(); err != nil {
		t.Fatalf("synth jpeg: %v\n%s", err, out)
	}
	return path
}

// posterState returns the poster's effective status and width from the asset read.
func (e *e2e) posterState(assetID string) (string, int32) {
	e.t.Helper()
	for _, r := range e.getAsset(assetID).Renditions {
		if r.Intent == plate.Poster {
			var w int32
			if r.Width != nil {
				w = *r.Width
			}
			return string(r.Status), w
		}
	}
	return "<absent>", 0
}

type posterJobRow struct {
	ID, Status, Mode string
	Retries          int32
	LastError        *string
	Locked           bool
}

func (e *e2e) posterJobRows(assetID string) []posterJobRow {
	e.t.Helper()
	rows, err := e.st.Pool().Query(context.Background(), `
		SELECT id, status, mode, retries, last_error, locked_at IS NOT NULL
		FROM jobs WHERE asset = $1 AND intent = 'poster' ORDER BY created`, assetID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []posterJobRow
	for rows.Next() {
		var r posterJobRow
		if err := rows.Scan(&r.ID, &r.Status, &r.Mode, &r.Retries, &r.LastError, &r.Locked); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

const authoredW, authoredH = 200, 150 // the derived poster of SynthVideo is 160x120

func (e *e2e) wantAuthoredPoster(assetID string) {
	e.t.Helper()
	if status, w := e.posterState(assetID); status != "ready" || w != authoredW {
		e.t.Fatalf("poster = %s width %d, want ready width %d (the AUTHORED file, not the derived 160px frame)", status, w, authoredW)
	}
	if res := e.resolve(assetID, "poster"); res.Delivery == nil {
		e.t.Fatalf("authored poster does not resolve: %s", reasonStr(res.Reason))
	}
}

// Derive queued (with a used attempt): the authored file supersedes it — a fresh
// queued remux with its attempts reset — and the authored poster lands.
func TestE2E_AuthoredPoster_SupersedesQueuedDerive(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	dir := t.TempDir()
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(dir, "v.mp4"), 2*time.Second, true), "video/mp4")
	// The derive already failed once and was re-queued.
	if _, err := e.st.Pool().Exec(context.Background(),
		`UPDATE jobs SET retries = 2, last_error = 'earlier attempt' WHERE asset = $1 AND intent = 'poster'`, assetID); err != nil {
		t.Fatal(err)
	}

	e.authorRendition(assetID, "poster", synthJPEG(t, filepath.Join(dir, "p.jpg"), authoredW, authoredH), "image/jpeg")

	jobs := e.posterJobRows(assetID)
	if len(jobs) != 1 {
		t.Fatalf("%d poster jobs, want 1 (the superseded one, reused)", len(jobs))
	}
	if j := jobs[0]; j.Status != "queued" || j.Mode != "remux" || j.Retries != 0 || j.LastError != nil || j.Locked {
		t.Fatalf("superseded job = %+v, want queued remux with retries 0, no last_error, no lease", j)
	}
	e.drainWorker()
	e.wantAuthoredPoster(assetID)
}

// Derive RUNNING (claimed mid-download): the authored file supersedes it. The
// old claim's outcome is refused (CompleteJob, FailJob → ErrLeaseLost), the job
// runs again as the remux, and the authored poster lands.
func TestE2E_AuthoredPoster_SupersedesRunningDerive(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	dir := t.TempDir()
	ctx := context.Background()
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(dir, "v.mp4"), 2*time.Second, true), "video/mp4")

	derive, err := e.st.ClaimNextJob(ctx, 15*time.Minute)
	if err != nil || derive.Intent != plate.Poster || derive.Mode == "remux" {
		t.Fatalf("claim = %+v %v, want the derive poster job", derive, err)
	}

	e.authorRendition(assetID, "poster", synthJPEG(t, filepath.Join(dir, "p.jpg"), authoredW, authoredH), "image/jpeg")

	// The derive finishes late: its result must not land.
	w, h := int32(160), int32(120)
	err = e.st.CompleteJob(ctx, derive.Lease(), store.RenditionRecord{Key: "x", Mode: "public", Width: &w, Height: &h})
	if !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("superseded derive's CompleteJob = %v, want ErrLeaseLost", err)
	}
	if err := e.st.FailJob(ctx, derive.Lease(), 3, plate.ReasonCodeFailed, "late"); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("superseded derive's FailJob = %v, want ErrLeaseLost", err)
	}
	if status, _ := e.posterState(assetID); status != "pending" {
		t.Fatalf("poster after the refused derive = %s, want pending (the remux is queued)", status)
	}

	e.drainWorker()
	e.wantAuthoredPoster(assetID)
}

// Derive SUCCEEDED, poster READY (derived): the authored file replaces it.
// Then a second authored poster over the now AUTHORED ready one is a 409.
func TestE2E_AuthoredPoster_ReplacesDerivedReady_RefusedOverAuthored(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	dir := t.TempDir()
	assetID := e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(dir, "v.mp4"), 2*time.Second, true), "video/mp4")
	e.drainWorker()
	if status, w := e.posterState(assetID); status != "ready" || w != 160 {
		t.Fatalf("precondition: derived poster = %s width %d, want ready 160", status, w)
	}

	jpg := synthJPEG(t, filepath.Join(dir, "p.jpg"), authoredW, authoredH)
	e.authorRendition(assetID, "poster", jpg, "image/jpeg") // fatals unless 201 + 202
	// Until the remux runs, the derived poster keeps serving (ready is never demoted).
	if status, _ := e.posterState(assetID); status != "ready" {
		t.Fatalf("while the authored remux is queued: poster = %s, want ready", status)
	}
	e.drainWorker()
	e.wantAuthoredPoster(assetID)

	data, err := readFile(jpg)
	if err != nil {
		t.Fatal(err)
	}
	resp := e.req("POST", "/v1/uploads", mustJSON(map[string]any{
		"content_type": "image/jpeg", "size_bytes": len(data),
		"rendition": map[string]any{"asset_id": assetID, "intent": "poster"},
	}))
	if resp.Code != 409 {
		t.Fatalf("authoring over an AUTHORED ready poster: HTTP %d, want 409\n%s", resp.Code, resp.Body.String())
	}
}

// An intent the asset's kind can never derive is refused at the renditions
// endpoint and creates no job; its resolve answer stays not_derived.
func TestE2E_RequestRendition_RefusesNonDerivableIntent(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	dir := t.TempDir()
	video := e.uploadAndFinalizeSkippingDerivations(harness.SynthVideo(t, filepath.Join(dir, "v.mp4"), 2*time.Second, false), "video/mp4")
	audioSrc := filepath.Join(dir, "a.m4a")
	bin := os.Getenv("PLATE_FFMPEG_PATH")
	if bin == "" {
		bin = "ffmpeg"
	}
	if out, err := exec.Command(bin, "-hide_banner", "-y", "-f", "lavfi", "-i", "sine=frequency=440:duration=1", "-c:a", "aac", audioSrc).CombinedOutput(); err != nil {
		t.Fatalf("synth audio: %v\n%s", err, out)
	}
	audio := e.uploadAndFinalizeSkippingDerivations(audioSrc, "audio/mp4")

	for _, c := range []struct{ asset, intent string }{
		{audio, "lightbox"}, {audio, "thumbnail"}, {audio, "grid"}, {audio, "poster"}, {audio, "loop"},
		{video, "thumbnail"}, {video, "lightbox"}, {video, "zoom_1"}, {video, "zoom_3"},
	} {
		resp := e.req("POST", "/v1/assets/"+c.asset+"/renditions", mustJSON(map[string]any{"intent": c.intent}))
		if resp.Code != 400 {
			t.Errorf("request %s on %s: HTTP %d %s, want 400 (never derivable)", c.intent, c.asset, resp.Code, resp.Body.String())
		}
		if n := len(e.jobIDs(c.asset, c.intent)); n != 0 {
			t.Errorf("request %s created %d jobs, want 0", c.intent, n)
		}
		wantReason(t, e.resolve(c.asset, c.intent), c.intent+" after the refused request", plate.ReasonCodeNotDerived)
	}
	// The derivable ones are still requestable.
	for _, c := range []struct{ asset, intent string }{{video, "poster"}, {video, "loop"}, {audio, "detail"}} {
		if resp := e.req("POST", "/v1/assets/"+c.asset+"/renditions", mustJSON(map[string]any{"intent": c.intent})); resp.Code != 202 {
			t.Errorf("request %s: HTTP %d %s, want 202", c.intent, resp.Code, resp.Body.String())
		}
	}
}
