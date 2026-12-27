-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Wave 3 Batched PR Heats & Federated 2-of-3 Quorum
-- Migration: migrations/0004_wave3_batch_heats_and_quorum.sql
--
-- D1-safe schema migration (PRAGMA defer_foreign_keys = ON; zero explicit BEGIN/COMMIT).
-- Creates:
--   - `batch_heats` + 3 composite covering indexes
--   - `federated_operators` + status index (zero hardcoded secrets or keys)
--   - `federated_quorum_votes` + 4 composite covering indexes
-- Rebuilds `submissions` cleanly (alongside its 7 FK-dependent tables via temp copies so
-- Cloudflare D1 / SQLite DO does NOT abort on DROP TABLE with populated child rows):
--   - `eval_trust IN ('ci_oidc_verified', 'federated_attested', 'unranked_self_hosted', 'unranked_local')`
--   - `runner_environment IN ('github-hosted', 'self-hosted', 'federated')`
--   - nullable `batch_heat_id TEXT REFERENCES batch_heats(heat_id)`
-- Preserves ALL existing columns (including `elo_version`), rows, triggers, FKs, and indexes
-- from 0001 & 0002, and adds `idx_sub_batch_heat` and `idx_sub_swarm_pr_commit`.

PRAGMA defer_foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- 1. batch_heats (Tier-1 Merkle-batched PR heat envelopes)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS batch_heats (
  heat_id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  epoch_pack_id TEXT NOT NULL,
  merkle_root TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL UNIQUE,
  entry_count INTEGER NOT NULL CHECK (entry_count >= 1 AND entry_count <= 64),
  runner_environment TEXT NOT NULL
    CHECK (runner_environment IN ('github-hosted', 'self-hosted', 'federated')),
  run_id INTEGER NOT NULL,
  run_attempt INTEGER NOT NULL DEFAULT 1 CHECK (run_attempt >= 1),
  r2_manifest_key TEXT NOT NULL,
  attested_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_batch_heats_swarm_attested
  ON batch_heats(swarm_id, attested_at DESC);

CREATE INDEX IF NOT EXISTS idx_batch_heats_swarm_epoch
  ON batch_heats(swarm_id, epoch_pack_id, attested_at DESC);

CREATE INDEX IF NOT EXISTS idx_batch_heats_merkle
  ON batch_heats(merkle_root);

-- ---------------------------------------------------------------------------
-- 2. federated_operators (Tier-2 quorum operator public keys; zero secrets)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS federated_operators (
  operator_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  public_key_jwk_json TEXT NOT NULL,
  key_alg TEXT NOT NULL CHECK (key_alg IN ('Ed25519', 'ES256', 'RS256')),
  key_fingerprint_sha256 TEXT NOT NULL,
  runner_pool_kind TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'suspended', 'revoked')),
  created_by TEXT REFERENCES users(id),
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fed_ops_status
  ON federated_operators(status, operator_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fed_ops_key_fp_active
  ON federated_operators(key_fingerprint_sha256)
  WHERE status != 'revoked';

-- ---------------------------------------------------------------------------
-- 3. Snapshot and drop tables with FKs referencing submissions (leaf-first)
--    This avoids D1/SQLite DO's deferred-FK counter bug on DROP TABLE parent.
-- ---------------------------------------------------------------------------
CREATE TABLE _w3_tmp_broadcast_queue AS SELECT * FROM broadcast_queue;
CREATE TABLE _w3_tmp_cred_ledger AS SELECT * FROM cred_ledger;
CREATE TABLE _w3_tmp_notable_results AS SELECT * FROM notable_results;
CREATE TABLE _w3_tmp_pairwise_votes AS SELECT * FROM pairwise_votes;
CREATE TABLE _w3_tmp_bounties AS SELECT * FROM bounties;
CREATE TABLE _w3_tmp_tournament_matches AS SELECT * FROM tournament_matches;
CREATE TABLE _w3_tmp_provisional_challenges AS SELECT * FROM provisional_challenges;

DROP TABLE broadcast_queue;
DROP TABLE cred_ledger;
DROP TABLE notable_results;
DROP TABLE pairwise_votes;
DROP TABLE bounties;
DROP TABLE tournament_matches;
DROP TABLE provisional_challenges;

-- ---------------------------------------------------------------------------
-- 4. Rebuild submissions to widen eval_trust/runner_environment & add batch_heat_id
-- ---------------------------------------------------------------------------
CREATE TABLE submissions_new (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  repo_full_name TEXT NOT NULL,
  github_repo_id INTEGER NOT NULL,
  pr_number INTEGER NOT NULL CHECK (pr_number > 0),
  commit_sha TEXT NOT NULL,
  git_ref TEXT,
  workflow_ref TEXT,
  job_workflow_sha TEXT,
  runner_environment TEXT NOT NULL
    CHECK (runner_environment IN ('github-hosted', 'self-hosted', 'federated')),
  run_id INTEGER NOT NULL,
  triggering_run_id INTEGER,
  run_attempt INTEGER NOT NULL DEFAULT 1 CHECK (run_attempt >= 1),
  eval_trust TEXT NOT NULL
    CHECK (eval_trust IN ('ci_oidc_verified', 'federated_attested', 'unranked_self_hosted', 'unranked_local')),
  telemetry_trust TEXT NOT NULL DEFAULT 'none'
    CHECK (telemetry_trust IN ('runner_metered', 'no_net_sandbox_attested', 'self_reported_local', 'none')),
  verification_oracle TEXT NOT NULL DEFAULT 'deterministic_sandbox'
    CHECK (verification_oracle IN ('lean4_kernel', 'deterministic_sandbox', 'empirical_repro', 'oss_catalyst')),
  verdict TEXT NOT NULL,
  passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
  primary_metric_value REAL,
  verified_cost_usd_micros INTEGER CHECK (verified_cost_usd_micros IS NULL OR verified_cost_usd_micros >= 0),
  wall_clock_s REAL CHECK (wall_clock_s IS NULL OR wall_clock_s >= 0),
  substantive_diff_lines INTEGER NOT NULL DEFAULT 0 CHECK (substantive_diff_lines >= 0),
  cross_model_distinct INTEGER NOT NULL DEFAULT 0 CHECK (cross_model_distinct IN (0, 1)),
  writer_model_family TEXT,
  auditor_model_family TEXT,
  skeptic_github_id INTEGER,
  signed_commits INTEGER NOT NULL DEFAULT 0 CHECK (signed_commits IN (0, 1)),
  weight_class TEXT NOT NULL DEFAULT 'open'
    CHECK (weight_class IN ('open', 'efficiency', 'local_open_weight', 'bot_bracket')),
  rig_json TEXT NOT NULL DEFAULT '{}',
  lean_audit_json TEXT,
  replay_r2_key TEXT,
  r2_proof_key TEXT,
  proof_sha256 TEXT,
  duel_elo REAL,
  status TEXT NOT NULL DEFAULT 'provisional'
    CHECK (status IN ('provisional', 'verified', 'unranked_self_hosted', 'disputed', 'refuted', 'disqualified')),
  provisional_expires_at INTEGER,
  provisional_extensions_count INTEGER NOT NULL DEFAULT 0 CHECK (provisional_extensions_count >= 0),
  verified_at INTEGER,
  attested_at INTEGER NOT NULL,
  elo_version INTEGER NOT NULL DEFAULT 0,
  batch_heat_id TEXT REFERENCES batch_heats(heat_id),
  UNIQUE (swarm_id, github_repo_id, run_id, run_attempt, pr_number, commit_sha)
);

INSERT INTO submissions_new (
  id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
  commit_sha, git_ref, workflow_ref, job_workflow_sha, runner_environment,
  run_id, triggering_run_id, run_attempt, eval_trust, telemetry_trust,
  verification_oracle, verdict, passed, primary_metric_value,
  verified_cost_usd_micros, wall_clock_s, substantive_diff_lines,
  cross_model_distinct, writer_model_family, auditor_model_family,
  skeptic_github_id, signed_commits, weight_class, rig_json,
  lean_audit_json, replay_r2_key, r2_proof_key, proof_sha256, duel_elo,
  status, provisional_expires_at, provisional_extensions_count,
  verified_at, attested_at, elo_version, batch_heat_id
)
SELECT
  id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
  commit_sha, git_ref, workflow_ref, job_workflow_sha, runner_environment,
  run_id, triggering_run_id, run_attempt, eval_trust, telemetry_trust,
  verification_oracle, verdict, passed, primary_metric_value,
  verified_cost_usd_micros, wall_clock_s, substantive_diff_lines,
  cross_model_distinct, writer_model_family, auditor_model_family,
  skeptic_github_id, signed_commits, weight_class, rig_json,
  lean_audit_json, replay_r2_key, r2_proof_key, proof_sha256, duel_elo,
  status, provisional_expires_at, provisional_extensions_count,
  verified_at, attested_at, elo_version, NULL
FROM submissions;

DROP TABLE submissions;

ALTER TABLE submissions_new RENAME TO submissions;

CREATE INDEX IF NOT EXISTS idx_sub_swarm_bracket_desc
  ON submissions(swarm_id, weight_class, status, primary_metric_value DESC);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_bracket_asc
  ON submissions(swarm_id, weight_class, status, primary_metric_value ASC);

CREATE INDEX IF NOT EXISTS idx_sub_provisional_exp
  ON submissions(status, provisional_expires_at ASC);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_status_user
  ON submissions(swarm_id, status, user_id);

CREATE INDEX IF NOT EXISTS idx_sub_user_status
  ON submissions(user_id, status);

CREATE INDEX IF NOT EXISTS idx_sub_batch_heat
  ON submissions(batch_heat_id);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_pr_commit
  ON submissions(swarm_id, pr_number, commit_sha);

CREATE INDEX IF NOT EXISTS idx_sub_attested_at
  ON submissions(attested_at DESC, swarm_id);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_attested_at
  ON submissions(swarm_id, attested_at DESC);

-- ---------------------------------------------------------------------------
-- 5. Restore the 7 FK-dependent tables, constraints, triggers, and indexes
-- ---------------------------------------------------------------------------
CREATE TABLE cred_ledger (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  counterparty_user_id TEXT REFERENCES users(id),
  swarm_id TEXT REFERENCES swarms(id),
  submission_id TEXT REFERENCES submissions(id),
  bucket TEXT NOT NULL CHECK (bucket IN ('ranked', 'community')),
  axis TEXT NOT NULL CHECK (axis IN ('duelist', 'builder', 'skeptic', 'host')),
  settlement_state TEXT NOT NULL DEFAULT 'settled'
    CHECK (settlement_state IN ('settled', 'held_review', 'revoked')),
  event_type TEXT NOT NULL,
  delta INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  reason_code TEXT,
  revokes_entry_id TEXT REFERENCES cred_ledger(id),
  actor_user_id TEXT REFERENCES users(id),
  entry_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

INSERT INTO cred_ledger (
  id, user_id, counterparty_user_id, swarm_id, submission_id, bucket, axis,
  settlement_state, event_type, delta, idempotency_key, reason_code,
  revokes_entry_id, actor_user_id, entry_hash, created_at
)
SELECT
  id, user_id, counterparty_user_id, swarm_id, submission_id, bucket, axis,
  settlement_state, event_type, delta, idempotency_key, reason_code,
  revokes_entry_id, actor_user_id, entry_hash, created_at
FROM _w3_tmp_cred_ledger
ORDER BY (revokes_entry_id IS NOT NULL) ASC, created_at ASC;

CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete
BEFORE DELETE ON cred_ledger
BEGIN
  SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry');
END;

CREATE INDEX IF NOT EXISTS idx_cred_user_recent
  ON cred_ledger(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cred_collusion
  ON cred_ledger(user_id, counterparty_user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cred_user_bucket_state_axis
  ON cred_ledger(user_id, bucket, settlement_state, axis, delta);

CREATE INDEX IF NOT EXISTS idx_cred_user_swarm_axis_created
  ON cred_ledger(user_id, swarm_id, axis, created_at);

CREATE TABLE notable_results (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  submission_id TEXT REFERENCES submissions(id),
  kind TEXT NOT NULL
    CHECK (kind IN (
      'record_broken', 'efficiency_upset', 'proof_cracked',
      'mega_swarm_shipped', 'skeptic_catch', 'bot_match_of_the_day',
      'weekly_duel_kickoff'
    )),
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  hero_delta TEXT,
  og_r2_key TEXT,
  is_featured INTEGER NOT NULL DEFAULT 0 CHECK (is_featured IN (0, 1)),
  created_at INTEGER NOT NULL
);

INSERT INTO notable_results (
  id, swarm_id, submission_id, kind, title, summary, hero_delta,
  og_r2_key, is_featured, created_at
)
SELECT
  id, swarm_id, submission_id, kind, title, summary, hero_delta,
  og_r2_key, is_featured, created_at
FROM _w3_tmp_notable_results;

CREATE INDEX IF NOT EXISTS idx_notable_featured
  ON notable_results(is_featured DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_notable_created_at
  ON notable_results(created_at DESC);

CREATE TABLE pairwise_votes (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  submission_a_id TEXT NOT NULL REFERENCES submissions(id),
  submission_b_id TEXT NOT NULL REFERENCES submissions(id),
  voter_user_id TEXT NOT NULL REFERENCES users(id),
  winner TEXT NOT NULL CHECK (winner IN ('a', 'b', 'tie', 'both_bad')),
  created_at INTEGER NOT NULL,
  CHECK (submission_a_id < submission_b_id),
  UNIQUE (swarm_id, submission_a_id, submission_b_id, voter_user_id)
);

INSERT INTO pairwise_votes (
  id, swarm_id, submission_a_id, submission_b_id, voter_user_id, winner, created_at
)
SELECT
  id, swarm_id, submission_a_id, submission_b_id, voter_user_id, winner, created_at
FROM _w3_tmp_pairwise_votes;

CREATE TABLE bounties (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  sponsor_user_id TEXT REFERENCES users(id),
  sponsor_name TEXT NOT NULL,
  sponsor_verified_org INTEGER NOT NULL DEFAULT 0 CHECK (sponsor_verified_org IN (0, 1)),
  amount_display TEXT NOT NULL,
  amount_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (amount_usd_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  payout_rail TEXT NOT NULL
    CHECK (payout_rail IN (
      'github_sponsors', 'polar', 'algora', 'opencollective',
      'issuehunt', 'direct_verified_org'
    )),
  payout_url TEXT NOT NULL,
  terms_url TEXT,
  attribution_status TEXT NOT NULL DEFAULT 'open'
    CHECK (attribution_status IN ('open', 'attributed', 'sponsor_marked_paid', 'disputed_external')),
  winner_submission_id TEXT REFERENCES submissions(id),
  attribution_receipt_r2_key TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

INSERT INTO bounties (
  id, swarm_id, sponsor_user_id, sponsor_name, sponsor_verified_org,
  amount_display, amount_usd_cents, currency, payout_rail, payout_url,
  terms_url, attribution_status, winner_submission_id,
  attribution_receipt_r2_key, created_at, updated_at
)
SELECT
  id, swarm_id, sponsor_user_id, sponsor_name, sponsor_verified_org,
  amount_display, amount_usd_cents, currency, payout_rail, payout_url,
  terms_url, attribution_status, winner_submission_id,
  attribution_receipt_r2_key, created_at, updated_at
FROM _w3_tmp_bounties;

CREATE TABLE tournament_matches (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  epoch_pack_id TEXT NOT NULL,
  round_number INTEGER NOT NULL CHECK (round_number >= 0),
  seed INTEGER NOT NULL,
  bot_a_submission_id TEXT NOT NULL REFERENCES submissions(id),
  bot_b_submission_id TEXT NOT NULL REFERENCES submissions(id),
  winner TEXT NOT NULL CHECK (winner IN ('a', 'b', 'draw')),
  score_a REAL NOT NULL,
  score_b REAL NOT NULL,
  replay_r2_key TEXT,
  attested_run_id INTEGER,
  created_at INTEGER NOT NULL
);

INSERT INTO tournament_matches (
  id, swarm_id, epoch_pack_id, round_number, seed, bot_a_submission_id,
  bot_b_submission_id, winner, score_a, score_b, replay_r2_key,
  attested_run_id, created_at
)
SELECT
  id, swarm_id, epoch_pack_id, round_number, seed, bot_a_submission_id,
  bot_b_submission_id, winner, score_a, score_b, replay_r2_key,
  attested_run_id, created_at
FROM _w3_tmp_tournament_matches;

CREATE INDEX IF NOT EXISTS idx_matches_swarm_round
  ON tournament_matches(swarm_id, epoch_pack_id, round_number DESC);

CREATE TABLE broadcast_queue (
  id TEXT PRIMARY KEY,
  notable_result_id TEXT REFERENCES notable_results(id),
  channel TEXT NOT NULL
    CHECK (channel IN ('atom_feed', 'x_grokbot', 'updates_digest', 'github_discussion')),
  status TEXT NOT NULL DEFAULT 'awaiting_approval'
    CHECK (status IN (
      'awaiting_approval', 'approved', 'leased', 'published',
      'rejected', 'skipped_rate_cap', 'failed'
    )),
  rendered_text TEXT NOT NULL,
  og_image_url TEXT,
  replay_url TEXT,
  receipt_url TEXT,
  dedupe_key TEXT NOT NULL UNIQUE,
  leased_until INTEGER,
  approved_by TEXT REFERENCES users(id),
  external_post_id TEXT,
  external_url TEXT,
  published_at INTEGER,
  created_at INTEGER NOT NULL
);

INSERT INTO broadcast_queue (
  id, notable_result_id, channel, status, rendered_text, og_image_url,
  replay_url, receipt_url, dedupe_key, leased_until, approved_by,
  external_post_id, external_url, published_at, created_at
)
SELECT
  id, notable_result_id, channel, status, rendered_text, og_image_url,
  replay_url, receipt_url, dedupe_key, leased_until, approved_by,
  external_post_id, external_url, published_at, created_at
FROM _w3_tmp_broadcast_queue;

CREATE INDEX IF NOT EXISTS idx_broadcast_status_chan
  ON broadcast_queue(channel, status, created_at ASC);

CREATE TABLE provisional_challenges (
  id TEXT PRIMARY KEY,
  submission_id TEXT NOT NULL REFERENCES submissions(id),
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  challenger_user_id TEXT NOT NULL REFERENCES users(id),
  challenge_tier TEXT NOT NULL
    CHECK (challenge_tier IN ('machine_verifiable', 'steward_triaged')),
  claim_kind TEXT NOT NULL
    CHECK (claim_kind IN (
      'axiom_smuggle', 'statement_mismatch', 'vacuous_proof',
      'data_leakage', 'counterexample', 'repro_failure'
    )),
  ci_verification_run_id INTEGER,
  evidence_r2_key TEXT,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'upheld_refuted', 'dismissed_good_faith', 'dismissed_frivolous')),
  resolution_notes TEXT,
  resolved_by TEXT REFERENCES users(id),
  window_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  resolved_at INTEGER,
  UNIQUE (submission_id, challenger_user_id, claim_kind)
);

INSERT INTO provisional_challenges (
  id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind,
  ci_verification_run_id, evidence_r2_key, status, resolution_notes,
  resolved_by, window_expires_at, created_at, resolved_at
)
SELECT
  id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind,
  ci_verification_run_id, evidence_r2_key, status, resolution_notes,
  resolved_by, window_expires_at, created_at, resolved_at
FROM _w3_tmp_provisional_challenges;

CREATE INDEX IF NOT EXISTS idx_prov_chal_sub
  ON provisional_challenges(submission_id, status);

DROP TABLE _w3_tmp_broadcast_queue;
DROP TABLE _w3_tmp_cred_ledger;
DROP TABLE _w3_tmp_notable_results;
DROP TABLE _w3_tmp_pairwise_votes;
DROP TABLE _w3_tmp_bounties;
DROP TABLE _w3_tmp_tournament_matches;
DROP TABLE _w3_tmp_provisional_challenges;

-- ---------------------------------------------------------------------------
-- 6. federated_quorum_votes (Tier-2 2-of-3 quorum ledger)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS federated_quorum_votes (
  submission_digest TEXT NOT NULL,
  operator_id TEXT NOT NULL REFERENCES federated_operators(operator_id),
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  pr_number INTEGER NOT NULL CHECK (pr_number > 0),
  commit_sha TEXT NOT NULL,
  author_github_id INTEGER NOT NULL CHECK (author_github_id > 0),
  verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail')),
  metric_value REAL,
  attestation_sha256 TEXT NOT NULL,
  signature_b64url TEXT NOT NULL,
  quorum_state TEXT NOT NULL DEFAULT 'pending'
    CHECK (quorum_state IN ('pending', 'quorum_promoted', 'quorum_conflict', 'rejected')),
  promoted_submission_id TEXT REFERENCES submissions(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (submission_digest, operator_id)
);

CREATE INDEX IF NOT EXISTS idx_fed_quorum_digest_state
  ON federated_quorum_votes(submission_digest, quorum_state, verdict);

CREATE INDEX IF NOT EXISTS idx_fed_quorum_swarm_created
  ON federated_quorum_votes(swarm_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_fed_quorum_operator_created
  ON federated_quorum_votes(operator_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_fed_quorum_attestation
  ON federated_quorum_votes(attestation_sha256);

CREATE INDEX IF NOT EXISTS idx_fed_quorum_created_at
  ON federated_quorum_votes(created_at DESC, swarm_id);

CREATE INDEX IF NOT EXISTS idx_admin_audit_og_rerender
  ON admin_audit_log(action, created_at DESC)
  WHERE action = 'og_rerender';
