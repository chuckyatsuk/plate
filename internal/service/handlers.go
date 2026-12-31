package service

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chuckyatsuk/plate/internal/auth"
	"github.com/chuckyatsuk/plate/internal/id"
	"github.com/chuckyatsuk/plate/internal/mediaspec"
	plate "github.com/chuckyatsuk/plate/internal/plate"
	"github.com/chuckyatsuk/plate/internal/store"
)

// ownerOriginalSentinel is the "grant id" an owner's `original` download is
// signed with. It is NOT a real grant — it marks the URL as the owner front
// door, so an original signature and a granted signature are cryptographically
// distinct: a grant id can never verify an original download, and this sentinel
// can never verify a granted one. The download handler routes on the query
// intent/grant and re-derives which one to verify against, so a forged swap
// fails the HMAC. The value is fixed and non-secret (the key is the secret).
const ownerOriginalSentinel = "\x00owner-original"

// account pulls the caller's account from the verified token claim. This is the
// ONLY source of the caller's account anywhere in the service (spec Q3.A). It is
// never nil here because the auth middleware runs first and 401s a missing token.
func account(r *http.Request) string {
	c := auth.FromContext(r.Context())
	if c == nil {
		return ""
	}
	return c.Account
}

// scopeCheck enforces a required scope; scopes are first-class (spec Q3). A valid
// token that lacks the scope is a 403 — but note account isolation does NOT
// depend on scope: even a fully-scoped token is denied a cross-account resource,
// which is exactly what the conformance test proves.
func scopeCheck(w http.ResponseWriter, r *http.Request, required string) bool {
	c := auth.FromContext(r.Context())
	if c == nil || !c.HasScope(required) {
		writeError(w, http.StatusForbidden, "forbidden", "token lacks required scope")
		return false
	}
	return true
}

// denyNotFound is the leak-safe answer for any resource that is absent OR owned
// by another account — the two are indistinguishable by design (spec: NotFound
// is "No such resource for this account"). The body names nothing about any
// other account.
func denyNotFound(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "not_found", "no such resource for this account")
}

// mapStoreErr renders a store error without leaking cross-account data.
func mapStoreErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		denyNotFound(w)
	case errors.Is(err, store.ErrForeignAsset):
		// A grant over an asset the caller does not own. Deny without echoing
		// which asset was foreign.
		writeError(w, http.StatusForbidden, "forbidden", "one or more assets are not owned by this account")
	case errors.Is(err, store.ErrAssetsGone):
		// An export over the caller's own ids, every one deleted or purged.
		// The ids are the caller's, so the named refusal leaks nothing.
		writeError(w, http.StatusConflict, "assets_gone", "every requested asset is deleted or purged; nothing to export")
	case errors.Is(err, store.ErrUploadGone):
		// The upload's orphaned bytes were reclaimed by the sweep before finalize;
		// the resource is permanently gone (start a fresh upload).
		writeError(w, http.StatusGone, "gone", "upload was reclaimed as an orphan; start a new upload")
	default:
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
	return true
}

// ── delivery ────────────────────────────────────────────────────────────────

func (s *Service) handleResolveDeliveryURL(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:read") {
		return
	}
	acct := account(r)
	assetID := r.PathValue("assetId")

	intent := plate.Intent(r.URL.Query().Get("intent"))
	if !validIntent(intent) {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown or missing intent")
		return
	}

	// device supplies the decoded-memory clamp input for image intents (spec §4.2).
	// It DEFAULTS to mobile when unspecified — fail toward the safe (tighter) budget,
	// never the desktop one. An unknown value is a bad request rather than a silent
	// fallback, so a typo can't quietly serve the wrong budget.
	device, ok := parseDevice(r.URL.Query().Get("device"))
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "device must be 'mobile' or 'desktop'")
		return
	}

	// Granted mode (spec Q3.B): a `grant` param means "serve this only if grant G
	// still permits it." Unlike public/signed, this puts a live per-request check
	// in the hot path — the whole point is that revocation and expiry actually
	// stop the URL working. Handle it entirely here and return; it resolves the
	// asset under the GRANT's account, not the caller's.
	if grantID := r.URL.Query().Get("grant"); grantID != "" {
		s.resolveGranted(w, r, grantID, assetID, intent, device)
		return
	}

	// The account-scoped read: this asset must exist AND belong to the caller.
	// A B-owned asset is ErrNotFound here — the isolation boundary for delivery.
	asset, err := s.store.GetAsset(r.Context(), acct, assetID)
	if mapStoreErr(w, err) {
		return
	}

	// DELETED MEANS NOT SERVED — on EVERY intent, original included. The rule
	// lives in resolveNonOriginal for the rendition intents, but `original`
	// branches off before reaching it, so a soft-deleted asset's raw bytes stayed
	// downloadable on this owner path until the purge sweep. Refuse here, first,
	// with the same honest answer (delivery:null, reason:deleted).
	if asset.DeletedAt != nil {
		reason := plate.ReasonCodeDeleted
		writeJSON(w, http.StatusOK, plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason})
		return
	}

	// original is the named escape hatch (spec §4.1): a short-lived authenticated
	// download URL, independent of rendition state — it resolves even while an A/V
	// asset is still probing. It is the OWNER's front door to raw bytes (the caller
	// here is token-authenticated and owns the asset, checked just above), so it is
	// signed with the owner sentinel, NOT a grant — a grant can never mint one
	// (that refusal lives in resolveGranted). This closes the former
	// known-forgeable ?sig=… placeholder: the URL is now a real HMAC capability
	// the /v1/download handler verifies.
	if intent == plate.Original {
		if s.signer == nil {
			writeError(w, http.StatusServiceUnavailable, "unconfigured", "original download requires PLATE_DELIVERY_SIGNING_KEY")
			return
		}
		exp := time.Now().Add(s.grantURLTTL)
		// intent=original travels in the URL; NO grant param (an original is never
		// granted). handleDownload verifies against the owner sentinel.
		base := s.urls.DownloadBase + "/v1/download/" + asset.Vault.Key +
			"?intent=" + url.QueryEscape(string(plate.Original))
		writeJSON(w, http.StatusOK, plate.DeliveryResolution{
			Intent: plate.Original,
			Delivery: &plate.Delivery{
				Url:     s.signer.sign(base, string(plate.Original), ownerOriginalSentinel, exp),
				Mode:    plate.Signed,
				Expires: &exp,
			},
		})
		return
	}

	writeJSON(w, http.StatusOK, s.resolveNonOriginal(intent, device, asset))
}

// parseDevice reads the `device` query value into a DeviceClass. Empty ⇒ mobile
// (the contract's safe default: a small viewport ALONE takes the mobile budget,
// and failing toward the tighter budget never blows a tab). An unrecognized value
// is rejected (ok=false) rather than silently defaulted, so a typo surfaces as a
// 400 instead of quietly serving the wrong decoded-memory budget.
func parseDevice(v string) (plate.DeviceClass, bool) {
	switch v {
	case "":
		return plate.Mobile, true // safe default (spec §4.2)
	case string(plate.Mobile):
		return plate.Mobile, true
	case string(plate.Desktop):
		return plate.Desktop, true
	default:
		return "", false
	}
}

// resolveGranted serves granted-mode delivery (spec Q3.B). The grant is the
// capability: it is resolved by id (carrying its own account), checked live
// (not revoked, not expired, covers this asset) through the short-TTL cache,
// and — if live — turned into a SIGNED, short-expiry URL wrapped as mode:granted.
//
// Refusal is the leak-safe honest refusal (§4.3): a not-found, not-covered,
// revoked, or expired grant all collapse to delivery:null + reason:unauthorized
// (HTTP 200), so a recipient cannot distinguish "no such grant" from "revoked"
// from "not in this set" — the contract's stated meaning of `unauthorized`.
func (s *Service) resolveGranted(w http.ResponseWriter, r *http.Request, grantID, assetID string, intent plate.Intent, device plate.DeviceClass) {
	unauthorized := func() {
		reason := plate.ReasonCodeUnauthorized
		writeJSON(w, http.StatusOK, plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason})
	}

	// original is not a granted-delivery intent: it is the owner's authenticated
	// escape hatch, never handed to a share-link recipient. A grant signature must
	// NEVER mint an `original` (raw-bytes) download — this refusal is the boundary,
	// pinned at the grant ENTRY check so it cannot erode into the shared /download
	// tail. (Test: a valid granted sig with intent=original is refused.)
	if intent == plate.Original {
		unauthorized()
		return
	}

	verdict, err := s.grants.resolve(r.Context(), s.store, grantID, assetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not resolve grant")
		return
	}
	if !verdict.Live() {
		unauthorized()
		return
	}

	// The grant is live and covers this asset. Resolve the asset under the
	// GRANT's account (never the request's) — a grant only ever covers its own
	// account's assets (CreateGrant enforced that at issue), so this both builds
	// the right key space and re-confirms the asset still exists.
	asset, err := s.store.GetAsset(r.Context(), verdict.Account, assetID)
	if err != nil {
		// A PURGED asset (deleted, then its row removed by the sweep) is in this
		// live grant's frozen set because its owner put it there: answer what it
		// is — deleted — exactly as before the sweep ran, so a caller treats it
		// as permanently gone instead of retrying an "unauthorized" forever. The
		// check is under the GRANT's account and only reached for a covered id,
		// so it reveals nothing about any other account or any uncovered id.
		if errors.Is(err, store.ErrNotFound) {
			if purged, perr := s.store.AssetPurged(r.Context(), verdict.Account, assetID); perr == nil && purged {
				reason := plate.ReasonCodeDeleted
				writeJSON(w, http.StatusOK, plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason})
				return
			}
		}
		// Any other read failure: nothing to deliver. Treat as the honest
		// refusal, not a 500 leak.
		unauthorized()
		return
	}

	res := s.resolveNonOriginal(intent, device, asset)
	// A pending/failed/unroutable underlying rendition carries its own reason
	// (pending, exceeded_*, unsupported_format) — pass it through unchanged; the
	// grant is fine, the rendition simply is not ready. Only a resolvable URL gets
	// wrapped as granted + enforced.
	if res.Delivery == nil {
		writeJSON(w, http.StatusOK, res)
		return
	}
	signed, ok := s.enforceGranted(res.Delivery, asset, grantID, intent, device)
	if !ok {
		// No enforcement mechanism configured for this kind (no imgproxy signer for
		// an image, or no download signer for A/V): refuse rather than ship an
		// unenforced "granted" URL (fail closed — the whole point of the mode).
		writeError(w, http.StatusServiceUnavailable, "unconfigured", "granted-mode delivery is not configured for this media kind (need imgproxy signing keys for images, PLATE_DELIVERY_SIGNING_KEY for A/V)")
		return
	}
	res.Delivery = signed
	writeJSON(w, http.StatusOK, res)
}

// enforceGranted turns a resolved (public) delivery into an ENFORCED granted
// delivery, by media kind (spec Q3.B guidance):
//   - images → an imgproxy-SIGNED URL with `exp`; imgproxy rejects expired/
//     tampered requests at the byte edge (Plate never touches image bytes, Q5).
//     Enforcement is expiry+tamper only — imgproxy has no grant concept, so a
//     revoked granted image stays loadable until expiry (the capped asymmetry).
//   - A/V → a Plate /v1/download URL, HMAC-signed over the rendition key+intent+
//     grant+exp. When the recipient fetches it, handleDownload re-checks grant
//     LIVENESS (so revocation kills issued A/V URLs within one cache window) and
//     302-redirects to a short-lived R2 presigned GET.
//
// Returns ok=false when the required signer for this kind is absent (fail closed).
func (s *Service) enforceGranted(d *plate.Delivery, asset plate.Asset, grantID string, intent plate.Intent, device plate.DeviceClass) (*plate.Delivery, bool) {
	exp := time.Now().Add(s.grantURLTTL)
	d.Mode = plate.Granted
	d.Expires = &exp

	// A VIDEO's image-ladder intents (thumbnail/grid/lightbox) are its POSTER,
	// bounded through imgproxy — exactly as public delivery serves them
	// (resolveNonOriginal), only signed with an expiry. Without this they fell to
	// the A/V branch below, which signs a /v1/download of
	// delivery/{acct}/{asset}/lightbox: an object the worker never writes, so
	// every granted video still 404'd (PKG-2). It must never be the raw poster
	// either — that is the full-resolution keyframe the ladder exists to bound.
	// resolveNonOriginal only hands us a delivery when the poster is READY; a
	// pending/not_derived poster already returned its honest refusal.
	if asset.Kind == plate.Video && isImageLadderIntent(intent) {
		poster, ok := findRendition(asset, plate.Poster)
		if !ok || poster.Status != plate.RenditionStatus("ready") {
			return nil, false // unreachable via resolveGranted; fail closed regardless
		}
		u, ok := s.signedImageURL(imagePreset(intent, device, poster.Width, poster.Height),
			id.RenditionKey(asset.Vault.Key, string(plate.Poster)), &exp)
		if !ok {
			return nil, false
		}
		d.Url = u
		return d, true
	}

	switch asset.Kind {
	case plate.Image:
		if s.imgsigner == nil {
			return nil, false
		}
		// Granted image: an imgproxy-signed URL WITH expiry (imgproxy enforces the
		// exp; grant liveness can't be checked at imgproxy — the capped asymmetry).
		// The device clamp applies here too (imagePreset): a granted MOBILE lightbox/
		// zoom must serve the mobile-budget preset, not the desktop rung — the
		// decoded-memory invariant holds on every path, not only public delivery.
		u, ok := s.signedImageURL(imagePreset(intent, device, asset.Vault.Width, asset.Vault.Height), asset.Vault.Key, &exp)
		if !ok {
			return nil, false
		}
		d.Url = u
		return d, true
	case plate.Document:
		// Documents pass through R2 like A/V (the base d.Url is already the public
		// delivery-prefix URL); granted enforcement for them rides the same path as
		// A/V below rather than imgproxy.
		if s.signer == nil {
			return nil, false
		}
		rendKey := id.RenditionKey(asset.Vault.Key, string(intent))
		base := s.urls.DownloadBase + "/v1/download/" + rendKey +
			"?intent=" + url.QueryEscape(string(intent)) + "&grant=" + url.QueryEscape(grantID)
		d.Url = s.signer.sign(base, string(intent), grantID, exp)
		return d, true
	default: // video/audio → the /download redirect, verified + liveness-checked
		if s.signer == nil {
			return nil, false
		}
		rendKey := id.RenditionKey(asset.Vault.Key, string(intent))
		// intent + grant travel IN the URL so the recipient's fetch carries them to
		// handleDownload; the signature covers the path (which binds them too), so
		// they cannot be swapped without breaking the signature.
		base := s.urls.DownloadBase + "/v1/download/" + rendKey +
			"?intent=" + url.QueryEscape(string(intent)) + "&grant=" + url.QueryEscape(grantID)
		d.Url = s.signer.sign(base, string(intent), grantID, exp)
		return d, true
	}
}

// handleDownload is the signature-enforcing byte-edge for A/V (granted mode) and
// for the owner's `original` escape hatch. It is mounted OUTSIDE the token
// middleware: the HMAC signature IS the authorization (the URL is a bearer
// capability). It verifies the signature, then:
//   - for `original`: nothing more — a valid owner-sentinel signature is the
//     owner's own short-lived capability (they were token-authenticated when it
//     was issued).
//   - for a granted A/V intent: RE-CHECKS grant liveness through the cache, so a
//     revoked/expired grant stops an ALREADY-ISSUED URL from resolving within one
//     cache window (spec Q3.B guarantee ii).
//
// On success it mints a short (30–60s) R2 presigned GET and 302-redirects, with
// Cache-Control: private, no-store so no CDN hands one presigned URL to many
// viewers. Plate sees a tiny request; R2 serves the bytes (Q5).
//
// Every failure is a flat 403 with no body detail — this edge is reached by
// recipients, and a "revoked" vs "expired" vs "bad signature" distinction here
// would leak grant state.
func (s *Service) handleDownload(w http.ResponseWriter, r *http.Request) {
	deny := func() { http.Error(w, "forbidden", http.StatusForbidden) }

	if s.signer == nil || s.storage == nil {
		// No signer means no URL we issued can be valid here; no storage means we
		// cannot presign. Either way there is nothing legitimate to serve.
		deny()
		return
	}

	key := r.PathValue("key")
	q := r.URL.Query()
	intent := q.Get("intent")
	grantID := q.Get("grant")
	exportID := q.Get("export")
	if key == "" || intent == "" {
		deny()
		return
	}

	// Reconstruct the exact URL string that was signed and verify it. Using the
	// configured DownloadBase (not the request's host) means the signature is
	// checked against what Plate minted, independent of how the request arrived.
	signedURL := s.urls.DownloadBase + "/v1/download/" + key + "?" + r.URL.RawQuery

	if exportID != "" {
		// Export capability: originals ONLY (an export is the owner's route to raw
		// bytes, never a rendition), and never combined with a grant. The signature
		// is verified against the export context, so a grant id or the owner
		// sentinel can never validate an export URL, nor the reverse.
		if intent != string(plate.Original) || grantID != "" ||
			!s.signer.verify(signedURL, intent, exportSigContext(exportID)) {
			deny()
			return
		}
		// Re-check the export row LIVE on every fetch — deliberately uncached
		// (exports are low-volume), so revocation stops an already-issued URL on
		// the very next download, not one cache window later. An export only
		// ever signs a vault key, vault/{account}/{asset}.
		acct, assetID, ok := vaultKeyParts(key)
		if !ok {
			deny()
			return
		}
		verdict, err := s.store.ResolveExportForDelivery(r.Context(), exportID, assetID)
		if err != nil || !verdict.Live() || verdict.Account != acct {
			deny()
			return
		}
		// DELETED MEANS NOT SERVED, here too: an export URL minted while the
		// asset was live stops at the moment deleted_at is set, exactly like
		// the owner-original branch below — not when the export expires, and
		// not when the sweep finally removes the bytes. Re-read under the
		// export's own account (the row, not the request, says whose it is).
		a, err := s.store.GetAsset(r.Context(), verdict.Account, assetID)
		if err != nil || a.DeletedAt != nil {
			deny()
			return
		}
	} else if intent == string(plate.Original) {
		// Owner front door: verified against the owner sentinel, never a grant. A
		// grant-signed URL therefore cannot pull an original (its grantID won't be
		// the sentinel), and this cannot pull a rendition it was not signed for.
		if grantID != "" || !s.signer.verify(signedURL, intent, ownerOriginalSentinel) {
			deny()
			return
		}
		// An original URL minted BEFORE the owner deleted the asset must stop at
		// the moment deleted_at is set, not when its signature expires. The
		// signed key is vault/{account}/{asset}, so the asset is re-read under
		// the account the key itself names (the signature binds the key).
		acct, assetID, ok := vaultKeyParts(key)
		if !ok {
			deny()
			return
		}
		a, err := s.store.GetAsset(r.Context(), acct, assetID)
		if err != nil || a.DeletedAt != nil {
			deny()
			return
		}
	} else {
		// Granted A/V: signature must verify AND the grant must still be live NOW.
		if grantID == "" || !s.signer.verify(signedURL, intent, grantID) {
			deny()
			return
		}
		// The signed key is {account}/{asset-id}/{intent}; the asset id is the
		// middle segment. Re-check liveness against that asset (revocation kills
		// issued URLs, spec Q3.B/ii).
		assetID := assetIDFromRenditionKey(key)
		if assetID == "" {
			deny()
			return
		}
		verdict, err := s.grants.resolve(r.Context(), s.store, grantID, assetID)
		if err != nil || !verdict.Live() {
			deny()
			return
		}
	}

	// Mint a SHORT presigned GET — long enough to survive the redirect hop, not
	// the whole transfer (R2 checks expiry at transfer start, so an in-flight
	// download completes). A leaked presigned URL's window is therefore tiny.
	target, err := s.storage.PresignGet(r.Context(), key, 45*time.Second)
	if err != nil {
		deny()
		return
	}
	// private, no-store: the 302 names a one-time presigned URL; a CDN must never
	// cache it and hand the same URL to another viewer.
	w.Header().Set("Cache-Control", "private, no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// signedImageURL builds the imgproxy-signed delivery URL for an image intent:
// an imgproxy URL whose SOURCE is the PRIVATE S3 vault original
// (s3://{bucket}/vault/...), never the public base — so imgproxy reads the
// original with its own R2 credentials and the vault is never publicly reachable
// (the wall, spec §3.1/Q5). Because imgproxy checks ALL URLs once keyed, EVERY
// image URL is signed — public (exp nil: stable, cacheable) and granted (exp set:
// imgproxy enforces the window). Returns ok=false when imgproxy signing or the
// source bucket is not configured (fail closed — no unsigned image URL ships).
//
// Public and granted URLs go to DIFFERENT imgproxy hosts (see
// imgproxySigner.signedImageURL): public → ImageCDNBase (presets-only, the host
// consumers persist), granted → GrantedImageBase (options mode, pr+exp only).
// With no GrantedImageBase a granted image refuses (ok=false → 503
// unconfigured) rather than emitting a URL the presets-only host rejects.
func (s *Service) signedImageURL(intent, vaultKey string, exp *time.Time) (string, bool) {
	if s.imgsigner == nil {
		return "", false
	}
	src := s.urls.imgproxySource(vaultKey)
	if src == "" {
		return "", false
	}
	base := s.urls.ImageCDNBase
	if exp != nil {
		base = s.urls.GrantedImageBase
		if base == "" {
			return "", false
		}
	}
	return s.imgsigner.signedImageURL(base, intent, src, exp), true
}

// assetIDFromRenditionKey extracts the asset id from a rendition key. Since the
// vault/delivery split, that key is `delivery/{account}/{asset-id}/{intent}`
// (4 segments) and the vault key is `vault/{account}/{asset-id}` (3). Accept both
// shapes and return the asset id (second-to-last for a rendition, last for a
// vault key), or "" if the shape is unrecognized. Used by the download edge to
// re-check grant liveness against the asset the signed key names.
func assetIDFromRenditionKey(key string) string {
	parts := strings.Split(key, "/")
	switch {
	case len(parts) == 4 && parts[0] == id.DeliveryPrefix[:len(id.DeliveryPrefix)-1]:
		return parts[2] // delivery/{account}/{asset}/{intent}
	case len(parts) == 3 && parts[0] == id.VaultPrefix[:len(id.VaultPrefix)-1]:
		return parts[2] // vault/{account}/{asset} (original download)
	}
	return ""
}

// vaultKeyParts splits a vault key `vault/{account}/{asset}` into its account
// and asset id; ok is false for any other shape.
func vaultKeyParts(key string) (account, assetID string, ok bool) {
	parts := strings.Split(key, "/")
	if len(parts) != 3 || parts[0]+"/" != id.VaultPrefix || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// imagePreset maps an image intent + device class to the imgproxy PRESET name to
// serve (spec §4.2 — the decoded-memory clamp, whose input is the device class).
// The intent names a PURPOSE; the preset names the bounded transform; for most
// intents they share a name (the service passes the intent through unchanged), but
// the decoded-memory clamp makes the mapping device-dependent for two cases:
//
//   - lightbox + mobile → lightbox_mobile: the desktop lightbox (2048) decodes
//     larger than the 24MiB mobile budget; mobile gets the tighter (1400) preset.
//   - zoom_1/2/3 + mobile → lightbox_mobile: the zoom ladder is a DESKTOP deep-zoom
//     surface (every rung exceeds the mobile budget by design). A phone asking for
//     a zoom intent is DOWNGRADED to the safe mobile rendition rather than handed a
//     budget-blowing bitmap — "clamped by the megapixel wall" guards the CDN, not
//     the tab, so serving the desktop rung to a phone is exactly the decoded-memory
//     failure the clamp exists to prevent. The URL is always a real, usable
//     rendition; mobile simply never gets deep zoom (Files shows lightbox instead).
//
// zoom_3 is aspect-bucketed: imgproxy caps the long edge only, so ONE cap can't
// hold ≤24MP across aspects. The bucket is chosen from the asset's PROBED dims
// (srcW/srcH) via mediaspec.Zoom3PresetForAspect. Unknown dims fall to the
// near-square (smallest/safest) bucket — the same fail-safe direction as device.
//
// Everything else (any intent on desktop; grid/thumbnail on mobile, already small)
// keeps the intent's own preset name. Desktop is the default caller (device
// defaults to mobile only when unspecified, per the contract's safe default).
// isImageLadderIntent reports whether an intent is one of the bounded image
// renditions (thumbnail/grid/lightbox). For a VIDEO these serve its poster.
// Zoom rungs are deliberately excluded: a deep-zoom ladder over a video still is
// not something Plate offers, so those refuse via the routing table.
func isImageLadderIntent(intent plate.Intent) bool {
	for _, i := range imageLadderIntents {
		if intent == i {
			return true
		}
	}
	return false
}

// findRendition returns the rendition row for an intent, if the asset has one.
func findRendition(asset plate.Asset, intent plate.Intent) (plate.Rendition, bool) {
	for _, r := range asset.Renditions {
		if r.Intent == intent {
			return r, true
		}
	}
	return plate.Rendition{}, false
}

// renditionStateResolution turns a not-ready (or absent) rendition into the
// honest refusal for the intent the CALLER asked for. It is the ONE place the
// delivery side decides "is something coming": both the A/V path and a video's
// image intents (which inherit the poster's state) answer through it.
//
// The store's asset read already merges the job queue into the renditions (an
// intent with a queued or running job reads `pending`; see the store's
// effectiveRenditionsSQL), so:
//
//   - `pending`      → pending: a job is queued or running; polling is right.
//   - `failed`       → the rendition's own reason.
//   - `not_derived`  → not_derived.
//   - absent         → not_derived. No row and no job means no automatic path
//     will ever produce it (a video's unrequested loop, an image intent of an
//     audio asset, a video from before posters were queued at ingest). Answering
//     `pending` here told a poller to wait forever. It stays requestable on
//     demand, exactly like a skip_derivations intent.
//
// EXTENSION RULE: a new RenditionStatus member gets its own case here. The
// default arm answers `pending` only for a status that is, in fact, pending.
func renditionStateResolution(intent plate.Intent, rend plate.Rendition, found bool) plate.DeliveryResolution {
	reason := plate.ReasonCodeNotDerived
	if found {
		switch rend.Status {
		case plate.RenditionStatus("pending"):
			reason = plate.ReasonCodePending
		case plate.RenditionStatus("failed"):
			if rend.Reason != nil {
				return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: rend.Reason}
			}
			reason = plate.ReasonCodeFailed
		case plate.RenditionStatusNotDerived:
			reason = plate.ReasonCodeNotDerived
		default:
			// An unknown status never claims something is coming.
			reason = plate.ReasonCodeNotDerived
		}
	}
	return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
}

func imagePreset(intent plate.Intent, device plate.DeviceClass, srcW, srcH *int32) string {
	if device == plate.Mobile {
		switch intent {
		case plate.Lightbox, plate.Zoom1, plate.Zoom2, plate.Zoom3:
			return mediaspec.PresetLightboxMobile
		}
	}
	if intent == plate.Zoom3 {
		w, h := 0, 0
		if srcW != nil {
			w = int(*srcW)
		}
		if srcH != nil {
			h = int(*srcH)
		}
		return mediaspec.Zoom3PresetForAspect(w, h)
	}
	return string(intent)
}

// fitOutputDims computes the OUTPUT dimensions an image preset produces for a
// source of the given probed dimensions, replicating imgproxy's
// resize:fit:W:W:0/enlarge:0: fit the LONGEST EDGE to the preset cap W, preserve
// aspect, never enlarge. (Verified empirically against real imgproxy across
// landscape/portrait/square sources: the long edge is bounded to W, the short
// edge scales proportionally, and a source already under W passes through.)
//
// Returns ok=false when the source wasn't probed (nil/zero dims) — nothing honest
// to report — or the preset has no known cap (an A/V or unknown preset), so the
// caller omits width/height rather than inventing them.
func fitOutputDims(srcW, srcH *int32, preset string) (w, h int32, ok bool) {
	cap, capOK := mediaspec.PresetWidths[preset]
	if !capOK || srcW == nil || srcH == nil || *srcW <= 0 || *srcH <= 0 {
		return 0, 0, false
	}
	sw, sh := int(*srcW), int(*srcH)
	long := sw
	if sh > long {
		long = sh
	}
	// enlarge:0 — a source whose longest edge is already within the cap is served
	// unchanged.
	if long <= cap {
		return int32(sw), int32(sh), true
	}
	// Scale so the longest edge becomes cap; round the other edge to the nearest
	// pixel (imgproxy rounds, and the ±1px is within the tests' fit tolerance).
	scale := float64(cap) / float64(long)
	ow := int(float64(sw)*scale + 0.5)
	oh := int(float64(sh)*scale + 0.5)
	if ow < 1 {
		ow = 1
	}
	if oh < 1 {
		oh = 1
	}
	return int32(ow), int32(oh), true
}

// resolveNonOriginal resolves a non-original intent against the asset's real
// rendition/probe state (review ruling 1 — delivery-side ceiling + readiness).
//
//   - image intents: imgproxy transforms on the fly from the vault original, so a
//     ready image asset resolves immediately (no rendition row needed). The device
//     class selects the decoded-memory-clamped preset (imagePreset).
//   - A/V intents (loop/detail): require a rendition. ready → URL; failed →
//     delivery:null + the rendition's reason (the §4.3 honest refusal, e.g.
//     exceeded_duration_ceiling); pending (a job queued or running) →
//     reason:pending; not_derived or absent (nothing will produce it) →
//     reason:not_derived. See renditionStateResolution.
//     device does not affect A/V (their bounds are transcode-time, not per-device).
func (s *Service) resolveNonOriginal(intent plate.Intent, device plate.DeviceClass, asset plate.Asset) plate.DeliveryResolution {
	// DELETED MEANS NOT SERVED (V2.1). The two-step delete is about the BYTES —
	// the sweep reclaims them later — not about continuing to serve in the
	// meantime. Refuse from the moment deleted_at is set, before any kind branch,
	// so no path can resolve a URL for an asset the owner has deleted.
	if asset.DeletedAt != nil {
		reason := plate.ReasonCodeDeleted
		return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
	}

	// Images resolve immediately (imgproxy transforms the vault original on the
	// fly — no rendition row needed). PUBLIC images are still imgproxy-SIGNED (exp
	// nil: stable + cacheable) because imgproxy checks all URLs once keyed; the
	// signature is tamper-protection on the transform params, not access control.
	// The device class picks the decoded-memory-clamped preset (spec §4.2).
	if asset.Kind == plate.Image {
		preset := imagePreset(intent, device, asset.Vault.Width, asset.Vault.Height)
		u, ok := s.signedImageURL(preset, asset.Vault.Key, nil)
		if !ok {
			// No imgproxy signing / source configured → cannot serve an image.
			reason := plate.ReasonCodeUnsupportedFormat
			return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
		}
		d := &plate.Delivery{Url: u, Mode: plate.Public}
		// Populate the OUTPUT dimensions this preset produces for this asset, so a
		// consumer can build a zoom ladder / srcset from STRUCTURED fields instead of
		// regex-parsing the URL (the intent-vs-width brittleness). Computed from the
		// probed source dims + the preset's fit cap, mirroring imgproxy's
		// resize:fit:W:W:0/enlarge:0 exactly (fit longest edge to W, preserve aspect,
		// never enlarge). Omitted when the source wasn't probed (dims unknown).
		if w, h, okDims := fitOutputDims(asset.Vault.Width, asset.Vault.Height, preset); okDims {
			d.Width, d.Height = &w, &h
		}
		return plate.DeliveryResolution{Intent: intent, Delivery: d}
	}
	// A VIDEO's image intents serve its POSTER, bounded (V2.1). The derived
	// poster is a FULL-RESOLUTION keyframe — handing that to a grid tile is the
	// unbounded decode the memory budget exists to prevent — so it goes through
	// the same imgproxy ladder an image's vault original gets. Bounding happens
	// here, once, rather than in every consumer.
	//
	// Source is the poster RENDITION key, not the vault key: the vault holds the
	// video. Same bucket, so imgproxySource needs no change.
	if asset.Kind == plate.Video && isImageLadderIntent(intent) {
		poster, ok := findRendition(asset, plate.Poster)
		if !ok || poster.Status != plate.RenditionStatus("ready") {
			// INHERIT the poster's state rather than inventing one: a
			// `not_derived` (or absent) poster makes thumbnail answer
			// `not_derived` too, and a pending one answers pending. Answering
			// `pending` for a poster that will never exist is the lie this whole
			// tier removed.
			return renditionStateResolution(intent, poster, ok)
		}
		preset := imagePreset(intent, device, poster.Width, poster.Height)
		u, sok := s.signedImageURL(preset, id.RenditionKey(asset.Vault.Key, string(plate.Poster)), nil)
		if !sok {
			reason := plate.ReasonCodeUnsupportedFormat
			return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
		}
		d := &plate.Delivery{Url: u, Mode: plate.Public}
		// Dimensions come from the POSTER rendition, not the video's vault dims,
		// so this stays correct if posters are ever scaled at derive time.
		if w, h, okDims := fitOutputDims(poster.Width, poster.Height, preset); okDims {
			d.Width, d.Height = &w, &h
		}
		return plate.DeliveryResolution{Intent: intent, Delivery: d}
	}

	// Documents pass through R2 directly (no transform) — the public delivery URL.
	if asset.Kind == plate.Document {
		res, err := s.urls.Resolve(intent, asset.Kind, asset.Vault.Key)
		if err != nil {
			reason := plate.ReasonCodeUnsupportedFormat
			return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
		}
		return res
	}

	// A/V: the rendition for this intent. Ready → its URL; anything else (or
	// none) → the honest refusal from the one function that decides it.
	rend, found := findRendition(asset, intent)
	if found && rend.Status == plate.RenditionStatus("ready") {
		res, err := s.urls.Resolve(intent, asset.Kind, asset.Vault.Key)
		if err != nil {
			reason := plate.ReasonCodeUnsupportedFormat
			return plate.DeliveryResolution{Intent: intent, Delivery: nil, Reason: &reason}
		}
		return res
	}
	return renditionStateResolution(intent, rend, found)
}

func validIntent(i plate.Intent) bool {
	switch i {
	case plate.Thumbnail, plate.Grid, plate.Lightbox, plate.Poster, plate.Loop, plate.Detail, plate.Original,
		plate.Zoom1, plate.Zoom2, plate.Zoom3: // image deep-zoom ladder (Phase 3 A2)
		return true
	}
	return false
}

// ── assets ──────────────────────────────────────────────────────────────────

func (s *Service) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:read") {
		return
	}
	asset, err := s.store.GetAsset(r.Context(), account(r), r.PathValue("assetId"))
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, asset)
}

func (s *Service) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:write") {
		return
	}
	asset, err := s.store.MarkAssetDeleted(r.Context(), account(r), r.PathValue("assetId"))
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusAccepted, asset)
}

func (s *Service) handleListAssets(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:read") {
		return
	}
	limit := int32(50)
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be 1..200")
			return
		}
		limit = int32(n)
	}
	page, err := s.store.ListAssets(r.Context(), account(r), r.URL.Query().Get("cursor"), limit)
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// ── renditions & jobs ───────────────────────────────────────────────────────

func (s *Service) handleRequestRendition(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "renditions:generate") {
		return
	}
	acct := account(r)
	assetID := r.PathValue("assetId")

	// Confirm ownership BEFORE doing anything — a rendition request against a
	// B-owned asset must be denied like every other endpoint (spec Q4).
	owned, err := s.store.AssetOwnedBy(r.Context(), acct, assetID)
	if mapStoreErr(w, err) {
		return
	}
	if !owned {
		denyNotFound(w)
		return
	}

	var req plate.RenditionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validIntent(req.Intent) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid rendition request")
		return
	}

	asset, err := s.store.GetAsset(r.Context(), acct, assetID)
	if mapStoreErr(w, err) {
		return
	}

	// An already-existing rendition for this intent is returned as-is (idempotent
	// per (asset, intent), per the contract) when it is a settled FACT: `ready`,
	// or a `failed` ROW (a recorded refusal such as a ceiling breach — re-asking
	// does not change the file).
	//
	// Everything else falls through to EnqueueJob, which is itself idempotent:
	//   - `pending` (a job is queued or running — e.g. the poster finalize
	//     queued) returns that same job, 202, rather than a second one.
	//   - `not_derived` is treated exactly as if no row existed. That status
	//     means the INGEST declined to derive automatically (skip_derivations), or
	//     nothing ever queued it — it is not a ban on ever deriving. This request
	//     is the owner's new decision, so it enqueues and the job's result
	//     replaces the row. Terminal for the automatic path, requestable on demand.
	//   - a failure recorded only on the JOB (the worker gave up after its
	//     retries; no rendition row) is retried: EnqueueJob re-queues a failed job.
	//     This is how an operator or owner retries a failed poster.
	for _, rend := range asset.Renditions {
		if rend.Intent != req.Intent {
			continue
		}
		settled := rend.Status == plate.RenditionStatus("ready")
		if rend.Status == plate.RenditionStatus("failed") {
			rowStatus, rowExists, serr := s.store.RenditionStatusFor(r.Context(), assetID, req.Intent)
			if serr != nil {
				writeError(w, http.StatusInternalServerError, "internal", "could not check rendition state")
				return
			}
			settled = rowExists && rowStatus == plate.RenditionStatus("failed")
		}
		if settled {
			writeJSON(w, http.StatusOK, rend)
			return
		}
		break
	}

	// Image intents resolve SYNCHRONOUSLY (spec §5.2): imgproxy transforms on the
	// fly from the vault original, so a ready rendition needs no generation job —
	// the delivery URL is a signed preset URL. The `original` escape hatch is
	// image-independent and also synchronous.
	if asset.Kind == plate.Image || req.Intent == plate.Original {
		writeJSON(w, http.StatusOK, plate.Rendition{
			Intent: req.Intent,
			Status: plate.RenditionStatus("ready"),
		})
		return
	}

	// Only an intent the worker can derive for this kind is requestable
	// (derivableIntents): a video's poster/loop/detail, an audio's detail. Any
	// other — an image intent on audio, a zoom rung or an image-ladder intent on a
	// video (those inherit the poster: request `poster`), anything on a document
	// — is refused here and creates NO job. Enqueuing one only made the worker
	// download the original, fail, retry, and end `failed`. Its resolve answer
	// stays `not_derived`.
	if !derivable(asset.Kind, req.Intent) {
		writeError(w, http.StatusBadRequest, "bad_request", "intent is not derivable for this asset's kind")
		return
	}

	// A/V intents need the worker (transcode): enqueue a job and return 202 with
	// its state (spec §5.2). Idempotent per (asset, intent). The ownership check
	// above already established account-safety.
	job, err := s.store.EnqueueJob(r.Context(), acct, assetID, req.Intent)
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Service) handleGetJob(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "assets:read") {
		return
	}
	job, err := s.store.GetJob(r.Context(), account(r), r.PathValue("jobId"))
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// ── grants ──────────────────────────────────────────────────────────────────

func (s *Service) handleCreateGrant(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "grants:manage") {
		return
	}
	var req plate.GrantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Assets) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid grant request")
		return
	}
	// CreateGrant verifies EVERY asset belongs to the caller; a grant over a
	// B-owned (or never-existing) asset is refused wholesale (ErrForeignAsset →
	// 403). The caller's own deleted/purged assets do not refuse the set: they
	// come back in gone_assets and resolve `deleted`.
	grant, err := s.store.CreateGrant(r.Context(), account(r), req)
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusCreated, grant)
}

func (s *Service) handleGetGrant(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "grants:manage") {
		return
	}
	grant, err := s.store.GetGrant(r.Context(), account(r), r.PathValue("grantId"))
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (s *Service) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	if !scopeCheck(w, r, "grants:manage") {
		return
	}
	grant, err := s.store.RevokeGrant(r.Context(), account(r), r.PathValue("grantId"))
	if mapStoreErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

// ── system ──────────────────────────────────────────────────────────────────

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, plate.Health{Status: plate.HealthStatus("ok")})
}

// handleReady lives in health.go (real dependency checks, Tier 1 monitoring).
