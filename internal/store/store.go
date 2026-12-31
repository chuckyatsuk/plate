// Package store is Plate's data layer. There is exactly ONE real implementation
// (Postgres, in postgres.go) — deliberately no in-memory co-equal, because an
// in-memory store that also enforced account scoping would just duplicate the
// exact guard under test, pass the conformance test, and prove nothing about the
// SQL that ships. Cross-account leaks are overwhelmingly query bugs (a dropped
// `WHERE account = $1`, a join that widened scope), so the isolation guarantee
// must be proven against real SQL (spec §6, Q4).
//
// The interface exists so the service is testable and swappable, and so the
// read-path delivery logic (intent → URL, the clamps) can be exercised without a
// database — that logic does not touch the store.
package store

import (
	"context"
	"errors"
	"time"

	plate "github.com/chuckyatsuk/plate/internal/plate"
)

// ErrNotFound is returned when no row matches for THIS account. The service maps
// it to a 404 whose body names nothing about any other account — the leak-safe
// answer for a resource the caller may not even know exists (spec: NotFound is
// "No such resource for this account"). Crucially, a resource owned by another
// account is indistinguishable from one that does not exist: both are NotFound.
var ErrNotFound = errors.New("store: not found for this account")

// ErrForeignAsset is returned when a write references an asset the caller does
// not own (e.g. creating a grant over another account's assets). The service
// maps it to a denial without echoing the foreign id.
var ErrForeignAsset = errors.New("store: asset not owned by this account")

// ErrAssetsGone is returned by CreateExport when every requested id is the
// caller's own but none is live (each one deleted or purged): an export over
// nothing is not an export. The ids are the caller's, so naming the condition
// leaks nothing; a set with any foreign id is ErrForeignAsset first. The service
// maps it to 409 assets_gone.
var ErrAssetsGone = errors.New("store: every requested asset is deleted or purged")

// ErrUnknownAccount is returned when a write references an account that has no
// row yet (uploads.account's FK). It means the account was never provisioned
// (`plate accounts create`), NOT a server fault — the service maps it to a
// legible 4xx, never a 500 (spec Q2, account lifecycle is out-of-band).
var ErrUnknownAccount = errors.New("store: account has not been provisioned")

// ErrUploadGone is returned when finalize targets an upload whose orphaned bytes
// were already reclaimed by the reconcile sweep (swept_at set). The vault object
// no longer exists, so creating an asset from it would produce a broken record;
// the correct answer is a terminal 410, not a resurrected asset. The service
// maps it to 410 Gone.
var ErrUploadGone = errors.New("store: upload was reclaimed as an orphan")

// Store is the account-scoped read path (Phase 1) plus the seams the isolation
// conformance test drives across every endpoint. EVERY method takes the caller's
// account as its first argument — the account the service derived from the token
// claim — and every query predicates on it. There is no method that can be
// called without an account, by construction.
type Store interface {
	// ── health (Tier 1 monitoring; read by /readyz, unauthenticated) ──────────
	// Ping proves the database is reachable. WorkerLiveness and QueueLag report
	// the background side (worker heartbeat age, queued-job backlog) so a dead
	// or stuck worker is visible from the API's readiness, not only from a
	// Files upload eventually failing. None of these touch account data.
	Ping(ctx context.Context) error
	WorkerLiveness(ctx context.Context) (WorkerLiveness, error)
	QueueLag(ctx context.Context) (QueueLag, error)

	// GetAsset returns the asset if it exists AND belongs to account; otherwise
	// ErrNotFound. A B-owned asset requested by A is ErrNotFound, not a 200.
	GetAsset(ctx context.Context, account, assetID string) (plate.Asset, error)

	// ListAssets returns a page of the account's own assets. Scoped to account;
	// there is no cross-account listing.
	ListAssets(ctx context.Context, account string, cursor string, limit int32) (plate.AssetPage, error)

	// MarkAssetDeleted marks an owned asset for async deletion (two-step, spec
	// Q2). ErrNotFound if not owned. Returns the marked asset.
	MarkAssetDeleted(ctx context.Context, account, assetID string) (plate.Asset, error)

	// GetJob returns a job if it belongs to account; otherwise ErrNotFound.
	GetJob(ctx context.Context, account, jobID string) (plate.Job, error)

	// GetGrant returns a grant if it belongs to account; otherwise ErrNotFound.
	GetGrant(ctx context.Context, account, grantID string) (plate.Grant, error)

	// RevokeGrant revokes an owned grant; ErrNotFound if not owned.
	RevokeGrant(ctx context.Context, account, grantID string) (plate.Grant, error)

	// CreateGrant creates a grant over a set of assets. Every id in the set must
	// be the account's: live, deleted, or PURGED (the sweep removed the row but
	// the account's finalized upload still records the id). Any other id —
	// foreign or never existed — refuses the whole set with ErrForeignAsset (no
	// partial grant, no leak of which id). Deleted and purged ids stay in the
	// frozen set and are reported in the returned Grant's GoneAssets.
	CreateGrant(ctx context.Context, account string, req plate.GrantRequest) (plate.Grant, error)

	// AssetPurged reports whether assetID was once an asset of account that the
	// deleted-asset sweep has since purged: no asset row remains, but the
	// account's finalized ORIGINAL upload (whose id became the asset id) does.
	// Delivery uses it to answer `deleted` rather than a not-found for a purged
	// id inside a live grant. Account-scoped like every read.
	AssetPurged(ctx context.Context, account, assetID string) (bool, error)

	// ResolveGrantForDelivery looks a grant up BY GRANT ID ALONE — deliberately
	// NOT account-scoped — because a grant IS the capability: it carries its own
	// account, and granted delivery is the share-link case where the resolving
	// caller need not be the grant's owner (spec Q3.B). It reports whether the
	// grant exists, is live (not revoked AND not expired), and covers assetID.
	// The grant's own account is returned so the caller can build the delivery
	// URL against the right key space; it is never taken from the request. This
	// is the one intentional exception to "every method takes account first", and
	// it grants no cross-account read: it returns only a verdict + the grant's
	// account, and the handler still resolves the asset under THAT account.
	ResolveGrantForDelivery(ctx context.Context, grantID, assetID string) (GrantVerdict, error)

	// AssetOwnedBy reports whether assetID exists and belongs to account. Used by
	// endpoints that key off an asset id in the path (delivery, requestRendition,
	// finalizeUpload) before doing their work.
	AssetOwnedBy(ctx context.Context, account, assetID string) (bool, error)

	// RenditionStatusFor returns one (asset, intent) rendition's status, or
	// ("", false) if no row exists — the stored ROW only, not the job queue
	// (the renditions endpoint uses it to tell a recorded refusal from a
	// job-only failure).
	RenditionStatusFor(ctx context.Context, assetID string, intent plate.Intent) (plate.RenditionStatus, bool, error)

	// RenditionAuthored reports whether (asset, intent) has a READY rendition
	// that was itself authored (its producing job was a remux). The authored
	// upload path refuses to author over one (409) but replaces a derived one.
	RenditionAuthored(ctx context.Context, assetID string, intent plate.Intent) (bool, error)

	// ── exports (Tier 1: the export capability) ─────────────────────────────

	// GetExport returns an export if it belongs to account; otherwise ErrNotFound.
	GetExport(ctx context.Context, account, exportID string) (plate.Export, error)

	// RevokeExport revokes an owned export; ErrNotFound if not owned.
	RevokeExport(ctx context.Context, account, exportID string) (plate.Export, error)

	// CreateExport creates an export over a set of assets, classified exactly
	// like CreateGrant (distinct ids; live / gone / refused). Any foreign or
	// never-existed id → ErrForeignAsset (no partial export, no leak of which).
	// The caller's deleted or purged ids are NOT frozen into the export — there
	// are no bytes it may serve for them — and are reported in the returned
	// Export's GoneAssets. If nothing live remains → ErrAssetsGone.
	CreateExport(ctx context.Context, account string, req plate.ExportRequest) (plate.Export, error)

	// ResolveExportForDelivery looks an export up BY EXPORT ID ALONE for the
	// download byte edge — the same deliberate exception to account-scoping as
	// ResolveGrantForDelivery, for the same reason: the signed URL is the
	// capability, and the fetcher holds no token. Unlike grants it is called on
	// every fetch with NO cache (exports are low-volume), so revocation is
	// immediate. Returns only a verdict + the export's own account.
	ResolveExportForDelivery(ctx context.Context, exportID, assetID string) (ExportVerdict, error)

	// ProvisionAccount ensures the CALLER's own account row exists (PUT
	// /v1/account). The account is the caller's token claim — like every method
	// here it takes no other account. Idempotent and non-destructive: INSERT …
	// ON CONFLICT DO NOTHING, so an existing row (and its operator-set storage
	// config) is never touched. created reports whether THIS call inserted it.
	// Who may call it at all (a namespace-bound key with accounts:provision) is
	// the service's check, not the store's.
	ProvisionAccount(ctx context.Context, account string) (acct plate.Account, created bool, err error)

	// ── write path (Phase 2) ────────────────────────────────────────────────

	// CreateUpload records a brokered upload the caller is about to PUT (spec
	// §5.1). Account-scoped: the row carries the caller's account (its token
	// claim), and the key is {account}/{id} — the isolation boundary at ingest.
	CreateUpload(ctx context.Context, account string, u Upload) error

	// GetUpload returns a pending upload if it belongs to account; else ErrNotFound.
	// finalizeUpload uses it to recover the key/type/size to verify against R2.
	GetUpload(ctx context.Context, account, uploadID string) (Upload, error)

	// FinalizeUpload creates the asset + vault object from a finalized upload and
	// its probed metadata, and marks the upload finalized — in ONE transaction, so
	// there is no "asset created but upload not marked" split (spec §5.3). Scoped
	// to account. Returns the created asset.
	FinalizeUpload(ctx context.Context, account, uploadID string, v VaultRecord) (plate.Asset, error)

	// ReclaimableUploads returns uploads that were never finalized, not yet swept,
	// and older than the grace window — the orphans the reconciliation sweep cleans
	// up (spec §5.1). Excluding swept rows is what makes the sweep clean each orphan
	// exactly once instead of re-deleting the same (already gone) objects forever.
	ReclaimableUploads(ctx context.Context, olderThan time.Time, limit int32) ([]Upload, error)

	// MarkUploadSwept records that an orphan's object was deleted (swept_at = now),
	// so it drops out of ReclaimableUploads. Called by the sweep AFTER a successful
	// object delete — a failed delete leaves the row unmarked so the next pass
	// retries it. The row is kept as the record of a started-then-abandoned upload
	// and to stop finalize from resurrecting it (FinalizeUpload → ErrUploadGone).
	MarkUploadSwept(ctx context.Context, uploadID string) error

	// EnqueueJob queues an A/V derivation job for an owned asset (spec §5.2).
	// Idempotent per (asset, intent). Account-scoped; the caller confirms
	// ownership before enqueue.
	EnqueueJob(ctx context.Context, account, assetID string, intent plate.Intent) (plate.Job, error)

	// EnqueueRemuxJob queues a REMUX job for an authored rendition (Tier 2 V4.1):
	// mode='remux', reading the authored file at sourceKey and copying it into the
	// intent's delivery object. One job per (asset, intent): the authored file
	// SUPERSEDES the intent's latest job whatever its state (reset to a fresh
	// queued remux; a running claim loses its lease and cannot land its result).
	EnqueueRemuxJob(ctx context.Context, account, assetID string, intent plate.Intent, sourceKey string) (plate.Job, error)

	// MarkNotDerived records an intent as terminally not-derived-automatically,
	// for an upload that declined derivation (skip_derivations). Never
	// overwrites an existing rendition row.
	MarkNotDerived(ctx context.Context, assetID string, intent plate.Intent) error
}

// GrantVerdict is the outcome of resolving a grant for delivery. It exists to
// keep the reasons DISTINCT so the handler can answer honestly: an absent grant
// or one that does not cover the asset is a leak-safe not-found (a recipient
// must not be able to probe which grant ids or assets exist); a revoked or
// expired grant is a definite refusal with its own reason. Account is set only
// when the grant exists (regardless of liveness) — the delivery URL is built
// against it.
type GrantVerdict struct {
	Found   bool   // a grant with this id exists
	Covers  bool   // the grant's frozen set includes assetID
	Revoked bool   // revoked_at is set
	Expired bool   // expires <= now
	Account string // the grant's own account (empty if !Found)
}

// Live reports whether the grant may serve delivery right now: it must exist,
// cover the asset, and be neither revoked nor expired.
func (v GrantVerdict) Live() bool {
	return v.Found && v.Covers && !v.Revoked && !v.Expired
}

// ExportVerdict is the outcome of resolving an export at the download edge. It
// mirrors GrantVerdict deliberately (same fields, same leak-safe collapse at the
// handler) but is its own type: a grant and an export are different capabilities
// with different lifetimes, and sharing the type would invite passing one where
// the other is meant.
type ExportVerdict struct {
	Found   bool   // an export with this id exists
	Covers  bool   // the export's frozen set includes assetID
	Revoked bool   // revoked_at is set
	Expired bool   // expires <= now
	Account string // the export's own account (empty if !Found)
}

// Live reports whether the export may serve a download right now: it must
// exist, cover the asset, and be neither revoked nor expired.
func (v ExportVerdict) Live() bool {
	return v.Found && v.Covers && !v.Revoked && !v.Expired
}

// Upload is a brokered upload record (spec §5.1). The account is derived from the
// caller's token, never a parameter.
type Upload struct {
	ID          string
	Account     string
	Key         string // {account}/{asset-id}
	ContentType string
	SizeBytes   int64
	Filename    string
	// SkipDerivations is declared at createUpload and acted on at finalize (two
	// different requests), so it rides on the upload row in between: no auto
	// enqueue, and every derivable intent recorded `not_derived` instead.
	SkipDerivations bool
	// RenditionAsset + RenditionIntent bind an AUTHORED-RENDITION upload (Tier 2
	// V4.1) to the asset + intent it provides a file for. Both empty for an
	// ordinary original upload. When set, finalize enqueues a `remux` job that
	// stream-copies this file into the intent's delivery object instead of
	// creating a new asset. Rides the row for the same reason SkipDerivations does.
	RenditionAsset  string
	RenditionIntent string
	// SweptAt is set once the reconcile sweep has reclaimed this upload's orphaned
	// object. A non-nil SweptAt means the bytes are gone: finalize must refuse
	// (410), not treat it as a never-uploaded 409.
	SweptAt *time.Time
}

// VaultRecord is the probed truth finalize writes onto the asset's vault object
// (spec §5.3): checksum + size from the stored object, dimensions/duration/codec/
// container from the probe.
type VaultRecord struct {
	Kind      plate.MediaKind
	Checksum  string // the verified checksum, or "" if not yet verified (never the raw client claim)
	SizeBytes int64
	Width     *int32
	Height    *int32
	DurationS *float64
	Codec     *string
	Container *string

	// ProbeStatus is "ready" (probed — images at finalize, documents trivially),
	// "pending" (A/V, probed later by the worker), or "failed". Empty defaults to
	// "ready" (review ruling 1).
	ProbeStatus string
	// ChecksumVerified is true only when the stored object's checksum was actually
	// confirmed (server-side at PUT, ETag compare, or worker hash) — never from an
	// unverified client claim (review ruling 2).
	ChecksumVerified bool
}
