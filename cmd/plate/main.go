// Command plate is Plate's single binary with two commands (spec Q4): `plate
// serve` (the API) and `plate work` (the worker). Splitting them from day one —
// same binary, different command — is what keeps the API's HA profile and the
// worker's fat, retryable, CPU-bound profile from contaminating each other.
//
// Phase 1 (spec §8) is the read path only: `serve` runs; `work` is a stub that
// refuses, so the shape exists but no worker is claimed to work yet.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/chuckyatsuk/plate/internal/auth"
	"github.com/chuckyatsuk/plate/internal/mediaspec"
	"github.com/chuckyatsuk/plate/internal/service"
	"github.com/chuckyatsuk/plate/internal/store"
	"github.com/chuckyatsuk/plate/internal/worker"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: plate <serve|work|accounts|checksums|renditions|token|keypair|imgproxy-presets>")
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)) // structured logs to stdout (twelve-factor)

	switch os.Args[1] {
	case "serve":
		if err := serve(log); err != nil {
			log.Error("serve failed", "err", err)
			os.Exit(1)
		}
	case "work":
		if err := work(log); err != nil {
			log.Error("work failed", "err", err)
			os.Exit(1)
		}
	case "imgproxy-presets":
		// Print the IMGPROXY_PRESETS value from mediaspec — the SINGLE source of
		// truth the tests verify against (spec C1). The imgproxy deploy sources its
		// presets from this, so the presets production serves cannot drift from the
		// ones the image-clamp tests prove. Not a running mode; a config emitter.
		fmt.Println(mediaspec.PresetDefs())
	case "accounts":
		if err := accounts(log); err != nil {
			log.Error("accounts failed", "err", err)
			os.Exit(1)
		}
	case "checksums":
		if err := checksums(log); err != nil {
			log.Error("checksums failed", "err", err)
			os.Exit(1)
		}
	case "renditions":
		if err := renditions(); err != nil {
			log.Error("renditions failed", "err", err)
			os.Exit(1)
		}
	case "token":
		if err := mintToken(); err != nil {
			log.Error("token failed", "err", err)
			os.Exit(1)
		}
	case "keypair":
		if err := genKeypair(); err != nil {
			log.Error("keypair failed", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "plate: unknown command %q (want serve|work|accounts|checksums|renditions|token|keypair|imgproxy-presets)\n", os.Args[1])
		os.Exit(2)
	}
}

// accounts is the control-plane subcommand for account lifecycle. Today it does
// one thing — `plate accounts create <id> [--bucket B] [--prefix P]` — the
// out-of-band provisioning step an account needs before its first upload (there
// is deliberately no POST /v1/accounts yet; account lifecycle is an operator
// action, not a data-plane verb — spec Q2). Reuses the same DATABASE_URL the
// server does.
func accounts(log *slog.Logger) error {
	fs := flag.NewFlagSet("accounts", flag.ExitOnError)
	bucket := fs.String("bucket", "", "per-account storage bucket (optional; defaults to the deployment bucket)")
	prefix := fs.String("prefix", "", "per-account storage prefix (optional)")
	// os.Args: plate accounts create <id> [flags]
	if len(os.Args) < 4 || os.Args[2] != "create" {
		return fmt.Errorf("usage: plate accounts create <account-id> [--bucket B] [--prefix P]")
	}
	accountID := os.Args[3]
	if err := fs.Parse(os.Args[4:]); err != nil {
		return err
	}
	if accountID == "" {
		return fmt.Errorf("account id is required: plate accounts create <account-id>")
	}

	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.CreateAccount(ctx, accountID, *bucket, *prefix); err != nil {
		return err
	}
	log.Info("account provisioned", "id", accountID, "bucket", *bucket, "prefix", *prefix)
	return nil
}

// knownScopes is the closed set of scopes the token model understands (spec Q3,
// mirrored in internal/auth). Minting a token with a scope outside this set would
// silently produce a credential that grants nothing — a typo that looks configured
// but isn't — so `plate token` rejects unknown scopes up front.
var knownScopes = map[string]bool{
	"assets:read":         true,
	"assets:write":        true,
	"renditions:generate": true,
	"grants:manage":       true,
	"assets:export":       true,
	// accounts:provision lets a NAMESPACE issuer create accounts inside its
	// namespace (PUT /v1/account). The server honours it only from a key bound
	// by a prefix pattern in PLATE_JWT_KEY_ACCOUNTS (e.g. registry=reg_*); from
	// an unbound or exact-bound key it is refused 403.
	"accounts:provision": true,
}

// mintToken is the operator subcommand that issues a scoped service token:
//
//	plate token <account> --scopes assets:read,assets:write [--ttl 90d] [--sub label]
//
// It is deliberately an OPERATOR action, run out-of-band, NOT a data-plane verb —
// the same posture as `plate accounts create`. Issuance is separable from
// validation (spec Q3): the deployed SERVICE holds only the public key and never
// mints; this command signs with the PRIVATE key, which the operator supplies via
// PLATE_JWT_PRIVATE_B64 (base64 of the Ed25519 private key; see docs/SECRETS.md).
// It never touches the database and never runs on the server.
//
// The token is a bounded credential: it always carries an expiry (--ttl), so a
// leak has a horizon and the credential is rotatable. Plate has no revocation
// list — killing a token before its ttl means rotating the signing key, which
// invalidates every token — so keep the ttl to the shortest that is operationally
// tolerable. This replaces the ad-hoc 2h mint in .scratch/smoketool for anything
// beyond a throwaway smoke.
func mintToken() error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	scopesCSV := fs.String("scopes", "", "comma-separated scopes (assets:read,assets:write,renditions:generate,grants:manage,assets:export,accounts:provision)")
	ttlStr := fs.String("ttl", "720h", "token lifetime, e.g. 90d, 720h, 30m (bounded; the token always expires)")
	sub := fs.String("sub", "operator", "the token's subject claim (a label for who/what it is for)")
	kid := fs.String("kid", "", "key id: names the signing key in the token's kid header, so the server verifies it against PLATE_JWT_PUBLIC_KEYS[kid] — retiring that kid revokes the token. Empty mints a legacy no-kid token (verified by PLATE_JWT_PUBLIC_KEY).")
	// os.Args: plate token <account> [flags]
	if len(os.Args) < 3 {
		return fmt.Errorf("usage: plate token <account> --scopes s1,s2 [--ttl 90d] [--sub label] [--kid name]")
	}
	account := os.Args[2]
	if account == "" || strings.HasPrefix(account, "-") {
		return fmt.Errorf("account id is required: plate token <account> --scopes ...")
	}
	if err := fs.Parse(os.Args[3:]); err != nil {
		return err
	}

	// Scopes: required, and every one must be known.
	scopes := splitCSV(*scopesCSV)
	if len(scopes) == 0 {
		return fmt.Errorf("--scopes is required (e.g. --scopes assets:read,assets:write)")
	}
	for _, s := range scopes {
		if !knownScopes[s] {
			return fmt.Errorf("unknown scope %q (known: assets:read, assets:write, renditions:generate, grants:manage, assets:export, accounts:provision)", s)
		}
	}

	ttl, err := parseTTL(*ttlStr)
	if err != nil {
		return err
	}
	if ttl <= 0 {
		return fmt.Errorf("--ttl must be positive")
	}

	privB64 := os.Getenv("PLATE_JWT_PRIVATE_B64")
	if privB64 == "" {
		return fmt.Errorf("PLATE_JWT_PRIVATE_B64 is required (base64 of the Ed25519 private key that signs tokens; supply it from your secrets manager, see docs/SECRETS.md)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return fmt.Errorf("PLATE_JWT_PRIVATE_B64 is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return fmt.Errorf("PLATE_JWT_PRIVATE_B64 decodes to %d bytes, want %d (an Ed25519 private key)", len(raw), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(raw)

	now := time.Now()
	claims := auth.Claims{
		Account: account,
		Scope:   scopes,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   *sub,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	var tok string
	if *kid != "" {
		// A kid names the key — mint-side validation mirrors the server's boot
		// check (PLATE_JWT_PUBLIC_KEYS parsing), so we cannot mint a token whose
		// kid the server could never have configured.
		if !validKidArg(*kid) {
			return fmt.Errorf("--kid %q must be [A-Za-z0-9_-]{1,64}", *kid)
		}
		tok, err = auth.SignWithKid(priv, *kid, claims)
	} else {
		tok, err = auth.Sign(priv, claims)
	}
	if err != nil {
		return err
	}

	// The token itself is the ONLY thing on STDOUT, so `plate token ... > file`
	// captures a clean credential with no log lines mixed in. The process logger
	// writes JSON to stdout (main()), which would pollute that pipe — so the
	// human-readable summary goes explicitly to STDERR instead. No secret in the
	// summary — just its shape.
	fmt.Println(tok)
	kidNote := *kid
	if kidNote == "" {
		kidNote = "(none — legacy key)"
	}
	fmt.Fprintf(os.Stderr, "token minted: account=%s scopes=%s sub=%s kid=%s expires=%s (ttl %s)\n",
		account, strings.Join(scopes, ","), *sub, kidNote,
		now.Add(ttl).UTC().Format(time.RFC3339), ttl.String())
	return nil
}

// validKidArg mirrors the server's kid rule (internal/service parseKeyset):
// plain [A-Za-z0-9_-]{1,64} names only, so a minted kid is always one the
// server's PLATE_JWT_PUBLIC_KEYS parser would accept.
func validKidArg(kid string) bool {
	if len(kid) == 0 || len(kid) > 64 {
		return false
	}
	for _, r := range kid {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// genKeypair generates a fresh Ed25519 keypair for the credential model: the
// PUBLIC half goes into the server's trusted set (PLATE_JWT_PUBLIC_KEYS as
// `<kid>=<public>`, or legacy PLATE_JWT_PUBLIC_KEY), the PRIVATE half is the
// consumer/operator-held signing key (PLATE_JWT_PRIVATE_B64 for `plate token`).
// Promoted from the .scratch smoketool so key generation is a first-class,
// documented operator step instead of a scratch script.
//
// Output shape follows `plate token`: machine-readable halves on STDOUT (two
// labeled lines, stable format), guidance on STDERR. The private half is a
// SECRET — capture it straight into a secret store or env file, never a repo.
func genKeypair() error {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	fmt.Printf("public=%s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Printf("private=%s\n", base64.StdEncoding.EncodeToString(priv))
	fmt.Fprintln(os.Stderr, "keypair generated. public → the server's trusted set (PLATE_JWT_PUBLIC_KEYS entry `<kid>=<public>`, or PLATE_JWT_PUBLIC_KEY); private → the issuer's PLATE_JWT_PRIVATE_B64. The private half is a SECRET — store it in a secret manager or a gitignored env file, never a repo.")
	return nil
}

// splitCSV splits a comma list, trimming spaces and dropping empties.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseTTL extends time.ParseDuration with a `d` (days) suffix — operators think
// in days for a credential lifetime, and Go's parser stops at hours. `90d` →
// 90*24h; everything else defers to time.ParseDuration (h/m/s).
func parseTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		var days float64
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, "d"), "%g", &days); err != nil {
			return 0, fmt.Errorf("invalid --ttl %q: %w", s, err)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid --ttl %q (use e.g. 90d, 720h, 30m): %w", s, err)
	}
	return d, nil
}

func serve(log *slog.Logger) error {
	ctx := context.Background()

	cfg, err := service.LoadEnv()
	if err != nil {
		return err
	}

	// Run migrations at boot — the SAME migrations the test container runs, so
	// there is one schema and no drift (spec §6).
	if err := store.Migrate(ctx, cfg.DatabaseURL); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	// Write-path deps (storage + prober) are opt-in by config: absent R2 config
	// means a read-path-only deployment (write endpoints answer 503). A PARTIAL R2
	// config fails fast here rather than accepting traffic and erroring per request
	// (review ruling 7).
	sc, err := service.LoadStorage(ctx)
	if err != nil {
		return err
	}
	if sc.Storage != nil {
		log.Info("write path enabled (storage configured)")
	} else {
		log.Info("read-path-only (no storage configured; write endpoints return 503)")
	}

	// Loud-at-boot for the looks-configured-but-isn't traps (the empty Fly
	// secret, 2026-09-13): these states are LEGAL (the quickstart .env.example
	// ships them empty) but must never be silent — the failure otherwise
	// surfaces as a bare 503/401 at first use, far from its cause.
	if !cfg.Verifier.Configured() {
		log.Warn("no token validation key configured (PLATE_JWT_PUBLIC_KEY / PLATE_JWT_PUBLIC_KEYS empty) — every authenticated request will 401")
	}
	// Key → account bindings: WARN for every trusted key that can still sign for
	// any account (unset PLATE_JWT_KEY_ACCOUNTS leaves them all unbound, which is
	// legal and unchanged — but never silent).
	service.LogKeyBindings(log, cfg.Verifier)
	if cfg.DeliverySigningKey == "" {
		log.Warn("PLATE_DELIVERY_SIGNING_KEY is empty — granted A/V, owner-original downloads, and exports will refuse (503); check the deployed secret is not present-but-empty")
	}

	svc := service.New(service.Config{
		Store:              st,
		Verifier:           cfg.Verifier,
		URLs:               cfg.URLs,
		Storage:            sc.Storage,
		Prober:             sc.Prober,
		UploadTTL:          sc.UploadTTL,
		UploadMaxBytes:     sc.UploadMaxBytes,
		DeliverySigningKey: cfg.DeliverySigningKey,
		ImgproxyKey:        cfg.ImgproxyKey,
		ImgproxySalt:       cfg.ImgproxySalt,
		GrantURLTTL:        cfg.GrantURLTTL,
		GrantCacheTTL:      cfg.GrantCacheTTL,
		Health:             cfg.Health,
		Log:                log,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           svc.Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Graceful SIGTERM shutdown (K8s-ready, spec Q4).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		log.Info("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Info("plate serve", "addr", cfg.HTTPAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// work runs the transcode worker (spec §5.2, Q4). Unlike serve, storage is
// REQUIRED — the worker's whole job is pulling originals and writing renditions.
func work(log *slog.Logger) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := service.LoadEnv()
	if err != nil {
		return err
	}
	sc, err := service.LoadStorage(ctx)
	if err != nil {
		return err
	}
	if sc.Storage == nil {
		return fmt.Errorf("plate work: storage is required (set R2_ENDPOINT / R2_DEFAULT_BUCKET)")
	}

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	w := worker.New(worker.Config{
		Store:              st,
		Storage:            sc.Storage,
		Transcoder:         worker.NewFFmpegTranscoder(os.Getenv("PLATE_FFMPEG_PATH"), "", 0),
		Prober:             sc.Prober,
		Log:                log,
		ScratchDir:         os.Getenv("PLATE_WORKER_SCRATCH_DIR"),
		DetailMaxDurationS: service.DetailMaxDurationSeconds(), // PLATE_DETAIL_MAX_DURATION, default 720
	})

	// The reconciliation sweeps (orphaned uploads + two-step deleted-asset purge,
	// spec §5.1/§Q2) run on a ticker inside the worker — the scheduler they were
	// built for but never had. Kept in-process (not a separate Fly cron machine):
	// the worker already holds the store + storage, and the sweeps are periodic
	// housekeeping. Interval + grace are env-tunable; defaults are safe.
	reconciler := worker.NewReconciler(st, sc.Storage, log,
		parseDurationEnv("PLATE_SWEEP_GRACE", 0), // 0 → 6h default
		0,                                        // batch size default (100)
	)
	go reconciler.SweepLoop(ctx, parseDurationEnv("PLATE_SWEEP_EVERY", 15*time.Minute))

	// The checksum sweep (Exit support): hashes every vault object that lacks a
	// verified sha256 — new images/documents within about one interval, and the
	// pre-existing backlog (the backfill) in its first passes — streaming, at a
	// rate cap. PLATE_CHECKSUM_EVERY=0s turns it off (the operator can still
	// run `plate checksums run`); PLATE_CHECKSUM_RATE_MBPS caps it (MiB/s).
	if every := parseDurationEnv("PLATE_CHECKSUM_EVERY", time.Minute); every > 0 {
		cs := worker.NewChecksummer(st, sc.Storage, log, worker.ChecksumConfig{
			RateBytesPerSec: parseMiBpsEnv("PLATE_CHECKSUM_RATE_MBPS", worker.DefaultChecksumRate),
		})
		go cs.Loop(ctx, every)
	} else {
		log.Warn("checksum sweep disabled (PLATE_CHECKSUM_EVERY=0): new images and documents get no server-side sha256 until it is re-enabled or `plate checksums run` is used")
	}

	// Liveness heartbeat (Tier 1 monitoring): the worker has no HTTP surface, so
	// this row in worker_heartbeats is the ONLY way /readyz — and therefore the
	// external monitor — can tell a running worker from zero machines. Worker id
	// is the Fly machine id (else hostname); version is the image ref.
	workerID := os.Getenv("FLY_MACHINE_ID")
	if workerID == "" {
		workerID, _ = os.Hostname()
	}
	if workerID == "" {
		workerID = "worker"
	}
	version := os.Getenv("PLATE_VERSION")
	if version == "" {
		version = os.Getenv("FLY_IMAGE_REF")
	}
	go worker.HeartbeatLoop(ctx, st, log, workerID, version,
		parseDurationEnv("PLATE_WORKER_HEARTBEAT_EVERY", 30*time.Second), reconciler.LastSweep)

	// Graceful SIGTERM: cancel the loop's context so an in-flight job finishes or
	// releases its lease, then exit (K8s-ready, spec Q4). This also stops SweepLoop.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		log.Info("worker: signal received, stopping")
		cancel()
	}()

	log.Info("plate work")
	if err := w.Run(ctx); err != nil && err != context.Canceled {
		return err
	}
	return nil
}

// parseMiBpsEnv reads a throughput in MiB/s from an env var as bytes/s,
// falling back to def on absent/invalid. "0" means unthrottled.
func parseMiBpsEnv(key string, def int64) int64 {
	if v := os.Getenv(key); v != "" {
		var mib float64
		if _, err := fmt.Sscanf(v, "%g", &mib); err == nil && mib >= 0 {
			if mib == 0 {
				return -1
			}
			return int64(mib * (1 << 20))
		}
	}
	return def
}

// checksums is the operator subcommand for the server-side sha256 of vault
// objects (Exit support):
//
//	plate checksums status
//	plate checksums run [--rate-mbps 16] [--max N]
//
// status reports the backlog (counts and bytes, no ids). run is the BACKFILL:
// it hashes every live asset still lacking a verified sha256, one streamed
// object at a time at the rate cap, and exits when none remain. It is the same
// Checksummer the worker's sweep runs, so running it beside the worker is safe
// (claims are SKIP LOCKED) and stopping it anywhere is safe (progress is the
// column itself; a rerun resumes). Needs DATABASE_URL and the R2_* storage
// variables — run it on the worker machine, which has both:
//
//	fly ssh console -a esf-plate-worker -C "plate checksums status"
func checksums(log *slog.Logger) error {
	usage := fmt.Errorf("usage: plate checksums <status|run> [--rate-mbps 16] [--max N]")
	if len(os.Args) < 3 {
		return usage
	}
	sub := os.Args[2]
	fs := flag.NewFlagSet("checksums", flag.ExitOnError)
	rate := fs.Float64("rate-mbps", float64(worker.DefaultChecksumRate)/(1<<20), "read throughput cap in MiB/s (0 = unthrottled)")
	max := fs.Int("max", 0, "stop after this many objects (0 = until none remain)")
	if err := fs.Parse(os.Args[3:]); err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()

	report := func() error {
		b, err := st.ChecksumBacklogStatus(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("live=%d verified_sha256=%d pending=%d pending_bytes=%d (%.1f GiB) attempted_and_failed=%d\n",
			b.Live, b.Verified, b.Pending, b.PendingBytes, float64(b.PendingBytes)/(1<<30), b.Attempted)
		return nil
	}

	switch sub {
	case "status":
		return report()
	case "run":
		sc, err := service.LoadStorage(ctx)
		if err != nil {
			return err
		}
		if sc.Storage == nil {
			return fmt.Errorf("plate checksums run: storage is required (set R2_ENDPOINT / R2_DEFAULT_BUCKET / R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY)")
		}
		bps := int64(*rate * (1 << 20))
		if *rate <= 0 {
			bps = -1
		}
		if err := report(); err != nil {
			return err
		}
		cs := worker.NewChecksummer(st, sc.Storage, log, worker.ChecksumConfig{RateBytesPerSec: bps})
		start := time.Now()
		res, err := cs.RunPass(ctx, *max)
		fmt.Printf("hashed=%d failed=%d mismatched=%d bytes=%d elapsed=%s\n",
			res.Hashed, res.Failed, res.Mismatched, res.Bytes, time.Since(start).Round(time.Second))
		if err != nil {
			return err
		}
		return report()
	default:
		return usage
	}
}

// renditions is the operator subcommand for video posters:
//
//	plate renditions status
//	plate renditions backfill-posters [--max N] [--retry-failed]
//
// finalize queues a video's `poster` together with its `detail`. Videos
// finalized by an earlier version got only `detail`, so their poster — the still
// every image intent of a video is served from — was never queued and answers
// `not_derived` until someone requests it. After upgrading, run the backfill
// once to queue those posters; the worker then derives them (each is a seconds-
// long job, claimed ahead of any detail transcode).
//
// status counts live videos by poster state: ready, queued (or running),
// failed, and the backlog (no poster row and no poster job). Videos uploaded
// with skip_derivations are counted on their own and never touched — their
// uploader declined derivation. backfill-posters queues a poster for every
// video in the backlog, prints `enqueued=N already=N retried=N`, then the
// status again. It is idempotent: a rerun enqueues 0. On a large deployment run
// it in batches (--max N, repeated until backlog=0): backfilled posters share
// the queue's first tier with new uploads' posters, so one huge pass delays
// those. FAILED posters are not retried unless --retry-failed is given, which
// re-queues every video whose latest poster job failed (poster jobs only). One
// asset's poster can also be retried by requesting the rendition
// (POST /v1/assets/{assetId}/renditions with intent `poster`). A retry runs the
// job's attempts again straight away; there is no backoff between attempts.
//
// Output is counts only, never ids. Needs DATABASE_URL; run it on the worker
// machine (it has the database and runs the jobs it queues).
func renditions() error {
	sub, opt, err := parseRenditionsArgs(os.Args[2:])
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()

	report := func() error {
		b, err := st.PosterBacklogStatus(ctx)
		if err != nil {
			return err
		}
		fmt.Println(formatPosterBacklog(b))
		return nil
	}

	switch sub {
	case "status":
		return report()
	case "backfill-posters":
		res, err := st.BackfillPosters(ctx, opt)
		fmt.Println(formatPosterBackfill(res))
		if err != nil {
			return err
		}
		return report()
	}
	return nil
}

// parseRenditionsArgs parses `plate renditions <sub> [flags]` (args without the
// leading "renditions"). --max must be >= 0 (0 = no cap).
func parseRenditionsArgs(args []string) (string, store.PosterBackfillOptions, error) {
	var opt store.PosterBackfillOptions
	usage := fmt.Errorf("usage: plate renditions <status|backfill-posters> [--max N] [--retry-failed]")
	if len(args) < 1 || (args[0] != "status" && args[0] != "backfill-posters") {
		return "", opt, usage
	}
	fs := flag.NewFlagSet("renditions", flag.ContinueOnError)
	fs.IntVar(&opt.Max, "max", 0, "backfill-posters: handle at most this many videos (0 = no cap)")
	fs.BoolVar(&opt.RetryFailed, "retry-failed", false, "backfill-posters: also re-queue videos whose latest poster job failed")
	if err := fs.Parse(args[1:]); err != nil {
		return "", opt, err
	}
	if opt.Max < 0 {
		return "", opt, fmt.Errorf("--max must be >= 0 (0 = no cap), got %d", opt.Max)
	}
	return args[0], opt, nil
}

func formatPosterBacklog(b store.PosterBacklog) string {
	return fmt.Sprintf("live_videos=%d poster_ready=%d poster_queued=%d poster_failed=%d backlog=%d other=%d skip_derivations=%d",
		b.LiveVideos, b.Ready, b.Queued, b.Failed, b.Backlog, b.Other, b.SkipDerivations)
}

func formatPosterBackfill(r store.PosterBackfillResult) string {
	return fmt.Sprintf("enqueued=%d already=%d retried=%d", r.Enqueued, r.Already, r.Retried)
}

// parseDurationEnv reads a Go duration from an env var, falling back to def on
// absent/invalid. Small local helper so the worker's tunables read from one place.
func parseDurationEnv(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}
