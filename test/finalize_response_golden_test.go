package plate_test

// The finalize RESPONSE body for a video and an audio upload, pinned. It changed
// shape when finalize began queuing a video's poster: the queued intents are
// listed as `pending` (the response reflects stored state) where it used to say
// `renditions: []`. Values that differ per run (ids, timestamps, keys, byte
// sizes) are masked; everything else is byte-compared after canonical JSON
// encoding.
//
// Re-record (only for an intended, announced change):
//
//	PLATE_GOLDEN_RECORD=1 go test ./test -run TestFinalizeResponse_Golden -v

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/chuckyatsuk/plate/test/harness"
)

var finalizeResponseGolden = map[string]string{
	"audio": `{"account":"e2e-acct","content_type":"audio/mp4","created":"masked:created","id":"masked:id","kind":"audio","renditions":[{"intent":"detail","status":"pending"}],"vault":{"checksum":"","checksum_verified":false,"key":"masked:key","size_bytes":"masked:size_bytes"}}`,
	"video": `{"account":"e2e-acct","content_type":"video/mp4","created":"masked:created","id":"masked:id","kind":"video","renditions":[{"intent":"detail","status":"pending"},{"intent":"poster","status":"pending"}],"vault":{"checksum":"","checksum_verified":false,"key":"masked:key","size_bytes":"masked:size_bytes"}}`,
}

func maskFinalizeBody(t *testing.T, body []byte) string {
	t.Helper()
	var m map[string]any
	mustDecode(t, body, &m)
	for _, k := range []string{"id", "created"} {
		if _, ok := m[k]; ok {
			m[k] = "masked:" + k
		}
	}
	if v, ok := m["vault"].(map[string]any); ok {
		for _, k := range []string{"key", "size_bytes"} {
			if _, ok := v[k]; ok {
				v[k] = "masked:" + k
			}
		}
	}
	out, err := json.Marshal(m) // map keys encode sorted: canonical
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestFinalizeResponse_Golden(t *testing.T) {
	harness.RequireFFmpeg(t)
	e := newE2E(t, 720)
	dir := t.TempDir()
	got := map[string]string{}

	e.uploadAndFinalize(harness.SynthVideo(t, filepath.Join(dir, "v.mp4"), 2*time.Second, true), "video/mp4")
	got["video"] = maskFinalizeBody(t, e.lastFinalizeBody)

	audio := filepath.Join(dir, "a.m4a")
	bin := os.Getenv("PLATE_FFMPEG_PATH")
	if bin == "" {
		bin = "ffmpeg"
	}
	if out, err := exec.Command(bin, "-hide_banner", "-y", "-f", "lavfi", "-i", "sine=frequency=440:duration=1", "-c:a", "aac", audio).CombinedOutput(); err != nil {
		t.Fatalf("synth audio: %v\n%s", err, out)
	}
	e.uploadAndFinalize(audio, "audio/mp4")
	got["audio"] = maskFinalizeBody(t, e.lastFinalizeBody)

	if os.Getenv("PLATE_GOLDEN_RECORD") != "" {
		for _, k := range []string{"audio", "video"} {
			fmt.Printf("\t%q: `%s`,\n", k, got[k])
		}
		return
	}
	for k, want := range finalizeResponseGolden {
		if got[k] != want {
			t.Errorf("finalize response (%s) changed:\n got %s\nwant %s", k, got[k], want)
		}
	}
}
