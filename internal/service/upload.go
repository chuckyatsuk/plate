package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/chuckyatsuk/plate/internal/id"
	plate "github.com/chuckyatsuk/plate/internal/plate"
	"github.com/chuckyatsuk/plate/internal/probe"
	"github.com/chuckyatsuk/plate/internal/storage"
	"github.com/chuckyatsuk/plate/internal/store"
)

// handleCreateUpload brokers a direct upload (spec §5.1): it mints a presigned
// PUT the browser uses to write ONE object direct to R2. Plate never streams the
// bytes.
//
// Its isolation property is different from the read endpoints: there is no target
// resource — the upload is created under the CALLER's account. The key it mints
// MUST be prefixed by the caller's account claim, `{account}/{asset-id}`, never
// by any account named in the request. Plate owns key generation outright
// (spec §3.3); the caller does not choose the key. This is the "per-account
// bucket/key prefixes" half of the Q4 isolation requirement, and the reason one
// account cannot write into another's bucket path.
func (s *Service) handleCreateUpload(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:write") {
		return
	}
	if s.storage == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "storage backend not configured")
		return
	}
	acct := account(r) // the ONLY source of the account — the token claim.

	var req plate.UploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ContentType == "" || req.SizeBytes < 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid upload request")
		return
	}
	// Enforce the deployment's size ceiling BEFORE presigning (spec Q3.C).
	if s.uploadMaxBytes > 0 && req.SizeBytes > s.uploadMaxBytes {
		writeError(w, http.StatusBadRequest, "too_large", "declared size exceeds the upload ceiling")
		return
	}

	// AUTHORED RENDITION (Tier 2 V4.1): when the request binds a rendition, this
	// upload is a FILE for an existing asset's intent, not a new asset's original.
	// It PUTs to a STAGING key (vault side of the wall, never served); finalize
	// enqueues a remux that copies it to the delivery key. Validate the binding
	// fully here so an invalid one never mints a ticket.
	var (
		assetID string
		key     string
		rAsset  string
		rIntent string
	)
	if req.Rendition != nil {
		rAsset = req.Rendition.AssetId
		rIntent = string(req.Rendition.Intent)

		// The target asset must belong to the caller (leak-safe: an unowned or
		// unknown asset is a 404, same shape as every cross-account read).
		owned, oerr := s.store.AssetOwnedBy(r.Context(), acct, rAsset)
		if oerr != nil {
			writeError(w, http.StatusInternalServerError, "internal", "could not verify asset ownership")
			return
		}
		if !owned {
			denyNotFound(w)
			return
		}

		// Only A/V intents are authored — poster/loop/detail. An image intent is
		// resolved synchronously by imgproxy and has no rendition file to author;
		// `original` is not a rendition. Fail-closed allowlist, not a negation.
		if rIntent != string(plate.Poster) && rIntent != string(plate.Loop) && rIntent != string(plate.Detail) {
			writeError(w, http.StatusBadRequest, "bad_request", "authored rendition intent must be poster, loop, or detail")
			return
		}

		// Reject authoring over an existing READY rendition that was itself
		// AUTHORED (409): replacing an authored file is an explicit
		// delete-then-author. A ready rendition Plate DERIVED does not block —
		// the author's file is a newer decision than Plate's default derivation
		// (finalize queues a video's poster, so without this a non-skip video
		// could never get an authored poster). Nor does a pending/failed/
		// not_derived row: authoring a declined or failed intent is the
		// on-demand request the design allows. Finalize then SUPERSEDES whatever
		// job the intent has (EnqueueRemuxJob).
		if authored, aerr := s.store.RenditionAuthored(r.Context(), rAsset, plate.Intent(rIntent)); aerr != nil {
			writeError(w, http.StatusInternalServerError, "internal", "could not check rendition state")
			return
		} else if authored {
			writeError(w, http.StatusConflict, "rendition_exists", "a ready authored rendition for this intent already exists; delete it before authoring a replacement")
			return
		}

		// The upload id is its own id, but the STAGING key is keyed on the TARGET
		// asset + intent (per (asset, intent): a re-authored file overwrites its
		// own staging object rather than accumulating).
		assetID = id.New()
		key = id.StagingKey(acct, rAsset, rIntent)
	} else {
		// Ordinary original: mint the id and the vault key from the caller's
		// account. Any account a caller tries to smuggle is structurally ignored:
		// the key is built from acct, full stop. UploadRequest has no account field
		// precisely so it cannot be expressed — and the presigned PUT is bound to
		// THIS key, so a PUT to another prefix is rejected by the signature (proven
		// in storage_presign_test).
		assetID = id.New()
		key = id.VaultKey(acct, assetID) // {account}/{asset-id}
	}

	put, err := s.storage.PresignPut(r.Context(), storage.PutConstraints{
		Key:           key,
		ContentType:   req.ContentType,
		ContentLength: req.SizeBytes, // exact declared size, bound into the signature
		Expiry:        s.uploadTTL,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not presign upload")
		return
	}

	// Record the pending upload so finalize can recover it and the reconciliation
	// sweep can reclaim it if the browser never finalizes (spec §5.1).
	filename := ""
	if req.Filename != nil {
		filename = *req.Filename
	}
	if err := s.store.CreateUpload(r.Context(), acct, store.Upload{
		ID:          assetID,
		Account:     acct,
		Key:         key,
		ContentType: req.ContentType,
		SizeBytes:   req.SizeBytes,
		Filename:    filename,
		// Declared here, acted on at finalize — the flag rides on the row.
		SkipDerivations: req.SkipDerivations != nil && *req.SkipDerivations,
		// Authored-rendition binding (empty for an ordinary original).
		RenditionAsset:  rAsset,
		RenditionIntent: rIntent,
	}); err != nil {
		if errors.Is(err, store.ErrUnknownAccount) {
			// The token's account has no row yet — provision it with
			// `plate accounts create <id>`. A client/config error, not a 500.
			writeError(w, http.StatusForbidden, "unknown_account", "this account is not provisioned; an operator must create it before uploads are accepted")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "could not record upload")
		return
	}

	headers := make([]plate.Header, 0, len(put.Headers))
	for k, v := range put.Headers {
		headers = append(headers, plate.Header{Name: k, Value: v})
	}
	writeJSON(w, http.StatusCreated, plate.UploadTicket{
		UploadId: assetID,
		Url:      put.URL,
		Method:   plate.UploadTicketMethod("PUT"),
		Headers:  headers,
		Expires:  put.Expires,
	})
}

// imageProbePrefixBytes is how much of an object's head the image probe reads via
// a ranged GET, so a 300MB TIFF is never fully downloaded into the request
// (review ruling 1). It must cover everything BEFORE a JPEG's SOF marker, and
// real art-documentation files put serious metadata there: Photoshop-saved
// JPEGs carry APP1 XMP (a single segment maxes at 64KiB, and chunked
// ExtendedXMP can stack several) plus APP13 IPTC/preview blocks — the demo
// backfill (2026-09-13) hit five real files with SOF at 86–111KiB, which a
// 64KiB window refused as "unprobeable". 1MiB covers stacked-metadata files
// with room to spare while remaining a trivially bounded single ranged read —
// the point of the constant is bounding the request, not starving the parser.
const imageProbePrefixBytes = 1024 * 1024

// derivableIntents is the EXPLICIT, closed table of intents a worker derives for
// each kind — what `skip_derivations` declines, one `not_derived` row each.
//
// Every derivable intent gets a row, not just the auto-enqueued ones. An absent
// intent with no job already resolves as `not_derived`, but the rows make the
// opt-out a stored fact: the asset read lists them, and they survive a later
// change to what finalize queues by default.
//
// IMAGE is deliberately ABSENT, and that is not an omission: image intents are
// resolved synchronously by imgproxy from the vault original (no worker, no
// rendition rows at all), so there is nothing to decline — `skip_derivations` on
// an image is a no-op by construction. AUDIO derives only `detail`; its cover is
// an AUTHORED image relation, never something Plate derives (spec §5.4).
//
// EXTENSION RULE: a new derivable intent for a kind is added HERE as well as to
// the worker, or a skip_derivations upload would leave it silently answering
// `pending` forever.
var derivableIntents = map[plate.MediaKind][]plate.Intent{
	plate.Video: {plate.Poster, plate.Loop, plate.Detail},
	plate.Audio: {plate.Detail},
}

// derivable reports whether the worker can derive intent for kind — the closed
// table above. The renditions endpoint refuses any other request.
func derivable(kind plate.MediaKind, intent plate.Intent) bool {
	for _, i := range derivableIntents[kind] {
		if i == intent {
			return true
		}
	}
	return false
}

// autoDerivedIntents is what finalize queues for each kind when the upload did
// NOT set skip_derivations. A video needs its `poster` as much as its `detail`:
// the poster is the still every image intent of a video (thumbnail, grid,
// lightbox) is served from, so a video finalized without it would show nothing
// until a consumer thought to request it. The poster is a seconds-long job and
// is claimed ahead of the detail transcode (tier 0 in the queue's claim order),
// so it lands first. `loop` stays on demand: it is an opt-in presentation, and
// an unrequested loop answers `not_derived`. AUDIO derives only `detail`.
//
// Each intent here must also be in derivableIntents, or skip_derivations would
// leave it unmarked.
var autoDerivedIntents = map[plate.MediaKind][]plate.Intent{
	plate.Video: {plate.Detail, plate.Poster},
	plate.Audio: {plate.Detail},
}

// handleFinalizeUpload registers the vault object after a successful PUT (spec
// §5.1, §5.3 refined per review ruling 1). Fail-closed means the vault never
// accepts an object it cannot ACCOUNT FOR — existence + identity, confirmed here
// synchronously — NOT that every delivery property is known synchronously.
// Probing for delivery properties lives where the media runtime is:
//
//   - IMAGES: probed here, header-only via a ranged GET (stdlib, no ffprobe) →
//     asset created probe_status=ready.
//   - A/V: NOT probed here (the API has no ffprobe, and pulling a multi-GB master
//     into a sub-100ms request is the exact failure §5.1's broker avoids). The
//     asset is created probe_status=pending and a transcode job is enqueued; the
//     worker probes as its first step and backfills the metadata.
//   - DOCUMENTS: no probe needed → probe_status=ready.
//
// Checksum (review ruling 2): the client's claim is NEVER stored as verified. We
// verify against the object's ETag when it is a simple (single-part) MD5; else we
// leave it unverified and let the worker confirm it while it streams the bytes.
//
// The account-isolation boundary: finalize recovers the pending upload
// account-scoped, so a B-owned upload id is not finalizable by A (leak-safe 404).
func (s *Service) handleFinalizeUpload(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:write") {
		return
	}
	// Storage is required to finalize; its absence is a deployment misconfig caught
	// at startup (see LoadStorage/validateForWrite), not a per-request feature gap.
	if s.storage == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "storage backend not configured")
		return
	}
	acct := account(r)
	uploadID := r.PathValue("uploadId")

	var req plate.FinalizeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Checksum == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid finalize request")
		return
	}

	// Recover the pending upload, account-scoped. A B-owned id is ErrNotFound →
	// leak-safe 404. This is the isolation boundary for finalize.
	up, err := s.store.GetUpload(r.Context(), acct, uploadID)
	if mapStoreErr(w, err) {
		return
	}

	// A reclaimed orphan: the sweep already deleted this upload's bytes, so it is
	// permanently gone. Report that honestly (410) BEFORE the object HEAD, which
	// would otherwise say the generic "never uploaded" (409) for what is really
	// "uploaded, abandoned, and reclaimed". FinalizeUpload guards this again at the
	// row level in case the sweep races after this read.
	if up.SweptAt != nil {
		writeError(w, http.StatusGone, "gone", "upload was reclaimed as an orphan; start a new upload")
		return
	}

	// Confirm the object actually landed and read its true size (spec §5.3).
	info, err := s.storage.Head(r.Context(), up.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not verify uploaded object")
		return
	}
	if !info.Exists {
		// The PUT never completed — nothing to finalize. 409 per the contract.
		writeError(w, http.StatusConflict, "not_uploaded", "no uploaded object found for this upload")
		return
	}

	// AUTHORED RENDITION (Tier 2 V4.1): the staged file landed. Do NOT create an
	// asset — the target asset already exists. Enqueue a remux job that stream-
	// copies the staged file into the intent's delivery object, superseding any
	// job the intent already has (queued, running, or finished — see
	// EnqueueRemuxJob), so the derive finalize queued cannot win over it. The authored
	// ceilings are enforced IN the job (on the probed staged file), before the
	// remux writes anything, so a bad file becomes a named terminal refusal rather
	// than a delivered rendition. The rendition is `pending` until the short job
	// runs; the caller polls the asset (plateAV.pending on the Files side).
	if up.RenditionAsset != "" && up.RenditionIntent != "" {
		job, jerr := s.store.EnqueueRemuxJob(
			r.Context(), acct, up.RenditionAsset, plate.Intent(up.RenditionIntent), up.Key,
		)
		if jerr != nil {
			writeError(w, http.StatusInternalServerError, "internal", "authored file stored but remux enqueue failed")
			return
		}
		// 202 + the job: an authored rendition is async (the remux), the same shape
		// as a requested derivation.
		writeJSON(w, http.StatusAccepted, job)
		return
	}

	kind := kindFromContentType(up.ContentType)

	vr := store.VaultRecord{Kind: kind, SizeBytes: info.Size}

	// Checksum: verify against the ETag when it is a simple MD5 (single-part PUT).
	// Never store the raw client claim as verified (review ruling 2).
	if verified, ok := verifyChecksumFromETag(req.Checksum, info.ETag); ok {
		vr.Checksum = verified
		vr.ChecksumVerified = true
	}
	// else: leave Checksum empty + ChecksumVerified false; the worker confirms it
	// while streaming (A/V), or a later pass does for images. The field never holds
	// an unverified value.

	switch kind {
	case plate.Image:
		// Header-only probe via ranged GET — no full download.
		pr, perr := s.probeImageHead(r.Context(), up.Key)
		if perr != nil {
			// Fail closed: an image we cannot read is not promoted.
			writeError(w, http.StatusConflict, "unprobeable", "uploaded image could not be verified")
			return
		}
		vr.Width, vr.Height = ptrI32(pr.Width), ptrI32(pr.Height)
		if pr.Container != "" {
			c := pr.Container
			vr.Container = &c
		}
		vr.ProbeStatus = "ready"

	case plate.Document:
		// No media metadata to probe; existence is enough.
		vr.ProbeStatus = "ready"

	default: // video / audio — defer probing to the worker.
		vr.ProbeStatus = "pending"
	}

	asset, err := s.store.FinalizeUpload(r.Context(), acct, uploadID, vr)
	if mapStoreErr(w, err) {
		return
	}

	// A/V: enqueue the worker to probe + transcode: the kind's autoDerivedIntents
	// (detail, plus poster for a video). Anything else (a video's loop) is
	// requested explicitly later, and answers `not_derived` until it is.
	//
	// UNLESS the upload declined derivation. `skip_derivations` is the only
	// opt-out of that auto-enqueue: without it those jobs are unavoidable,
	// which is wrong for an archive-only original where the bytes are the point
	// (a document of record). Then, instead of a job, record every derivable
	// intent terminally as `not_derived` so each one answers honestly rather
	// than pretending to be on its way.
	if kind == plate.Video || kind == plate.Audio {
		if up.SkipDerivations {
			for _, intent := range derivableIntents[kind] {
				if err := s.store.MarkNotDerived(r.Context(), uploadID, intent); err != nil {
					// The asset exists and is correct; the marks are what make it
					// legible. A partial mark would answer `pending` for the rest,
					// so this is worth surfacing rather than swallowing.
					writeError(w, http.StatusInternalServerError, "internal", "asset created but derivation opt-out not recorded")
					return
				}
			}
			// THE RESPONSE MUST REFLECT STORED STATE (V2.1). `asset` was built
			// before those marks existed, so returning it here reported
			// `renditions: []` for an asset that had three not_derived rows — a
			// lie in the response, and one a client could act on (an ingest
			// trusting it would conclude nothing was marked). Re-read.
			if fresh, rerr := s.store.GetAsset(r.Context(), acct, uploadID); rerr == nil {
				asset = fresh
			}
			// A failed re-read is not worth failing the finalize over: the asset
			// and its marks are already committed, and the caller's next read is
			// authoritative anyway.
		} else {
			for _, intent := range autoDerivedIntents[kind] {
				if _, err := s.store.EnqueueJob(r.Context(), acct, uploadID, intent); err != nil {
					// The asset exists; a failed enqueue is recoverable (re-request
					// the rendition, or retry the finalize: both are idempotent).
					writeError(w, http.StatusInternalServerError, "internal", "asset created but enqueue failed")
					return
				}
			}
			// As above: the response reflects stored state, so the queued intents
			// read `pending` in it rather than being absent.
			if fresh, rerr := s.store.GetAsset(r.Context(), acct, uploadID); rerr == nil {
				asset = fresh
			}
		}
	}

	writeJSON(w, http.StatusCreated, asset)
}

// probeImageHead reads just the header of an image via a ranged GET and returns
// its dimensions — the API's image probe that never downloads the whole object.
func (s *Service) probeImageHead(ctx context.Context, key string) (probe.Result, error) {
	body, err := s.storage.GetRange(ctx, key, 0, imageProbePrefixBytes)
	if err != nil {
		return probe.Result{}, err
	}
	defer body.Close()
	// Image probing is pure stdlib (no ffprobe), so a prober built without an
	// ffprobe path works even on the probe-less API image.
	pr := s.prober
	if pr == nil {
		pr = probe.New("")
	}
	return pr.ProbeImageReader(body)
}

func ptrI32(n int) *int32 {
	if n <= 0 {
		return nil
	}
	v := int32(n)
	return &v
}

// verifyChecksumFromETag compares a client-declared sha256:… claim... actually the
// ETag is an MD5 for single-part PUTs, which is a DIFFERENT digest than sha256, so
// it cannot confirm a sha256 claim. What it CAN do: when the client declares an
// md5:… checksum, confirm it against the ETag. A multipart ETag (contains "-") is
// not a plain MD5 and cannot be compared. Returns (verifiedValue, true) only on a
// real match. For sha256 claims, verification is deferred to the worker (which
// streams the bytes anyway) — we return ok=false here rather than fake it.
func verifyChecksumFromETag(clientClaim, etag string) (string, bool) {
	etag = strings.Trim(etag, "\"")
	if etag == "" || strings.Contains(etag, "-") {
		return "", false // absent or multipart — cannot compare
	}
	claim := strings.TrimPrefix(clientClaim, "md5:")
	if claim != clientClaim && strings.EqualFold(claim, etag) {
		// Client declared md5:… and it matches the object's ETag.
		return "md5:" + strings.ToLower(etag), true
	}
	return "", false
}

// kindFromContentType maps a declared MIME type to a MediaKind. The routing
// allowlist (delivery.go) is the closed-enum authority for delivery; this is the
// ingest-side classification of what was uploaded.
func kindFromContentType(ct string) plate.MediaKind {
	switch {
	case strings.HasPrefix(ct, "image/"):
		return plate.Image
	case strings.HasPrefix(ct, "video/"):
		return plate.Video
	case strings.HasPrefix(ct, "audio/"):
		return plate.Audio
	default:
		return plate.Document
	}
}
