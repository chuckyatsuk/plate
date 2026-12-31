package service

// `pending` only when something will produce it. The store's asset read merges
// the job queue into the renditions (a queued or running job reads `pending`),
// so an intent the resolver finds NO rendition for has no row and no job:
// nothing will ever derive it on its own, and the honest answer is
// `not_derived` — never `pending`, which tells a poller to wait forever.

import (
	"testing"

	"github.com/chuckyatsuk/plate/internal/auth"
	plate "github.com/chuckyatsuk/plate/internal/plate"
)

func resolveOwner(t *testing.T, st *stubStore, assetID, intent string) plate.DeliveryResolution {
	t.Helper()
	pub, priv := auth.TestKeyPair()
	h := stubService(t, st, auth.NewVerifier(pub, "", "")).Router()
	return resolveBody(t, do(t, h, "GET", "/v1/assets/"+assetID+"/url?intent="+intent, stubToken(t, priv, "acct", "assets:read")))
}

// An audio asset has no image rendition and nothing derives one: its image
// intents answer not_derived.
func TestResolve_AudioImageIntents_NotDerived(t *testing.T) {
	st := newStubStore()
	st.put(plate.Asset{Id: "01AUD", Account: "acct", Kind: plate.Audio,
		Vault: plate.VaultObject{Key: "acct/01AUD"},
		Renditions: []plate.Rendition{
			{Intent: plate.Detail, Status: plate.RenditionStatus("ready")},
		}})
	for _, intent := range []string{"lightbox", "thumbnail", "grid"} {
		res := resolveOwner(t, st, "01AUD", intent)
		if res.Delivery != nil || reasonOf(res) != string(plate.ReasonCodeNotDerived) {
			t.Errorf("audio %s = %s (delivery %v), want delivery:null reason:not_derived — `pending` would have a consumer poll forever for an image nothing derives",
				intent, reasonOf(res), res.Delivery != nil)
		}
	}
}

// A video's loop that nobody requested has no row and no job: not_derived. A
// requested one (its job queued → the store reads it `pending`) answers pending.
func TestResolve_VideoLoop_NotDerivedUntilRequested(t *testing.T) {
	st := newStubStore()
	videoWithPoster(st, "ready") // poster + detail rows, no loop
	if res := resolveOwner(t, st, "01VID", "loop"); res.Delivery != nil || reasonOf(res) != string(plate.ReasonCodeNotDerived) {
		t.Fatalf("unrequested loop = %s, want not_derived", reasonOf(res))
	}

	a := st.assets["acct/01VID"]
	a.Renditions = append(a.Renditions, plate.Rendition{Intent: plate.Loop, Status: plate.RenditionStatus("pending")})
	st.put(a)
	if res := resolveOwner(t, st, "01VID", "loop"); res.Delivery != nil || reasonOf(res) != string(plate.ReasonCodePending) {
		t.Fatalf("requested (queued) loop = %s, want pending", reasonOf(res))
	}
}

// A video whose poster has no row and no job (finalized before posters were
// queued at ingest) answers not_derived on its image intents — and a pending
// poster still answers pending (the inheritance is unchanged).
func TestResolve_VideoImageIntents_InheritPosterComing(t *testing.T) {
	st := newStubStore()
	st.put(plate.Asset{Id: "01OLD", Account: "acct", Kind: plate.Video,
		Vault: plate.VaultObject{Key: "acct/01OLD"},
		Renditions: []plate.Rendition{
			{Intent: plate.Detail, Status: plate.RenditionStatus("ready")},
		}})
	for _, intent := range []string{"poster", "thumbnail", "grid", "lightbox"} {
		if res := resolveOwner(t, st, "01OLD", intent); res.Delivery != nil || reasonOf(res) != string(plate.ReasonCodeNotDerived) {
			t.Errorf("video with no poster row or job: %s = %s, want not_derived", intent, reasonOf(res))
		}
	}

	st2 := newStubStore()
	videoWithPoster(st2, "pending")
	for _, intent := range []string{"poster", "thumbnail", "grid", "lightbox"} {
		if res := resolveOwner(t, st2, "01VID", intent); res.Delivery != nil || reasonOf(res) != string(plate.ReasonCodePending) {
			t.Errorf("video with a pending poster: %s = %s, want pending", intent, reasonOf(res))
		}
	}
}

// A failure recorded without a reason still refuses as failed, never pending.
func TestResolve_FailedWithoutReason_IsFailed(t *testing.T) {
	st := newStubStore()
	st.put(plate.Asset{Id: "01F", Account: "acct", Kind: plate.Video,
		Vault: plate.VaultObject{Key: "acct/01F"},
		Renditions: []plate.Rendition{
			{Intent: plate.Detail, Status: plate.RenditionStatus("failed")},
		}})
	if res := resolveOwner(t, st, "01F", "detail"); reasonOf(res) != string(plate.ReasonCodeFailed) {
		t.Fatalf("failed detail with no reason = %s, want failed", reasonOf(res))
	}
}
