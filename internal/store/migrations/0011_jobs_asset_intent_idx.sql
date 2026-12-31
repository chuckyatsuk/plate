-- Plate — index the jobs table by (asset, intent).
--
-- An asset read now merges its rendition rows with its job queue (a queued job
-- has no rendition row until the worker finishes it, and an intent answers
-- `pending` only while a job for it is queued or running). That lookup, and
-- EnqueueJob's idempotency check, key on (asset, intent) and take the latest job;
-- without this index each is a scan of the whole jobs table, once per asset on a
-- listing page.
--
-- Additive: code that predates this migration simply does not use it (safe to
-- roll the image back).

-- +goose Up
CREATE INDEX IF NOT EXISTS jobs_asset_intent_idx ON jobs (asset, intent, created DESC);

-- +goose Down
DROP INDEX IF EXISTS jobs_asset_intent_idx;
