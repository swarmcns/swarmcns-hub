-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Initial D1 SQLite Schema (migrations/0001_init.sql)
-- 19 logical sections / 20 physical tables + 16 required composite indexes + 6 supporting indexes.
-- Timestamps are integer Unix milliseconds. All mutations execute atomically via env.DB.batch([...]).

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- 1. users (GitHub-anchored identity; supports shadow_unclaimed auto-upsert)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  github_id INTEGER NOT NULL UNIQUE,
  handle TEXT NOT NULL COLLATE NOCASE UNIQUE,
  display_name TEXT,
  avatar_url TEXT,
  github_created_at INTEGER,
  account_state TEXT NOT NULL DEFAULT 'shadow_unclaimed'
    CHECK (account_state IN ('shadow_unclaimed', 'active', 'suspended')),
  claimed_at INTEGER,
  is_par_bot INTEGER NOT NULL DEFAULT 0 CHECK (is_par_bot IN (0, 1)),
  eligibility_tier TEXT NOT NULL DEFAULT 'probationary'
    CHECK (eligibility_tier IN ('probationary', 'voter_eligible', 'ranked_eligible', 'suspended')),
  is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
  duelist_cred INTEGER NOT NULL DEFAULT 0,
  builder_cred INTEGER NOT NULL DEFAULT 0,
  skeptic_cred INTEGER NOT NULL DEFAULT 0,
  host_cred INTEGER NOT NULL DEFAULT 0,
  total_cred INTEGER NOT NULL DEFAULT 0,
  community_cred INTEGER NOT NULL DEFAULT 0,
  rig_badges_json TEXT NOT NULL DEFAULT '[]',
  slop_flags_30d INTEGER NOT NULL DEFAULT 0 CHECK (slop_flags_30d >= 0),
  challenge_cooldown_until INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 2. sessions (opaque 256-bit cookie SHA-256 hash; CSRF secret hash)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_secret_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 3. swarms (repo_full_name nullable for Path B proposed/needs_host ideas)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS swarms (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL COLLATE NOCASE UNIQUE,
  repo_full_name TEXT,
  github_repo_id INTEGER,
  default_branch TEXT NOT NULL DEFAULT 'main',
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  mode TEXT NOT NULL
    CHECK (mode IN ('duel', 'open_build', 'research', 'bug_hunt', 'game_jam', 'catalyst')),
  status TEXT NOT NULL DEFAULT 'proposed'
    CHECK (status IN (
      'proposed', 'needs_host', 'moderating', 'active', 'judging', 'provisional',
      'paused', 'completed', 'resolved_externally', 'superseded', 'archived',
      'quarantined', 'removed'
    )),
  editorial_lane TEXT NOT NULL DEFAULT 'community'
    CHECK (editorial_lane IN ('frontier_curated', 'community')),
  verification_oracle TEXT NOT NULL DEFAULT 'deterministic_sandbox'
    CHECK (verification_oracle IN ('lean4_kernel', 'deterministic_sandbox', 'empirical_repro', 'oss_catalyst')),
  evaluator_kind TEXT NOT NULL DEFAULT 'github_action'
    CHECK (evaluator_kind IN ('github_action', 'pr_proof_only', 'pairwise_jury', 'bot_tournament')),
  metric_name TEXT,
  metric_direction TEXT NOT NULL DEFAULT 'maximize'
    CHECK (metric_direction IN ('maximize', 'minimize', 'pass_fail')),
  auto_merge_mode TEXT NOT NULL DEFAULT 'none'
    CHECK (auto_merge_mode IN ('none', 'pr_eval_only', 'author_slot_dir', 'lean_oracle', 'skeptic_verified')),
  locked_statement_sha256 TEXT,
  pinned_workflow_sha TEXT,
  active_seed_pack_id TEXT,
  continuous_frontier INTEGER NOT NULL DEFAULT 0 CHECK (continuous_frontier IN (0, 1)),
  provisional_window_days INTEGER NOT NULL DEFAULT 0
    CHECK (provisional_window_days >= 0 AND provisional_window_days <= 14),
  trust_tier TEXT NOT NULL DEFAULT 'community'
    CHECK (trust_tier IN ('official', 'verified_oss', 'community', 'unranked')),
  weight_classes_json TEXT NOT NULL DEFAULT '["open"]',
  external_refs_json TEXT NOT NULL DEFAULT '{}',
  external_resolution_json TEXT,
  last_featured_at INTEGER,
  creator_user_id TEXT REFERENCES users(id),
  verified_scan_sha TEXT,
  cns_min_version TEXT,
  has_bounty INTEGER NOT NULL DEFAULT 0 CHECK (has_bounty IN (0, 1)),
  bounty_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (bounty_usd_cents >= 0),
  vote_count INTEGER NOT NULL DEFAULT 0 CHECK (vote_count >= 0),
  ready_card_count INTEGER NOT NULL DEFAULT 0 CHECK (ready_card_count >= 0),
  done_card_count INTEGER NOT NULL DEFAULT 0 CHECK (done_card_count >= 0),
  submission_count INTEGER NOT NULL DEFAULT 0 CHECK (submission_count >= 0),
  verified_submission_count INTEGER NOT NULL DEFAULT 0 CHECK (verified_submission_count >= 0),
  github_stars INTEGER NOT NULL DEFAULT 0 CHECK (github_stars >= 0),
  github_etag TEXT,
  tags_json TEXT NOT NULL DEFAULT '[]',
  r2_manifest_key TEXT,
  duel_closes_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  synced_at INTEGER
);

-- ---------------------------------------------------------------------------
-- 4. swarm_votes (only voter_eligible+ accounts count toward promotion)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS swarm_votes (
  swarm_id TEXT NOT NULL REFERENCES swarms(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (swarm_id, user_id)
);

-- ---------------------------------------------------------------------------
-- 5. submissions (OIDC-attested PR runs, replay metadata & provisional window)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS submissions (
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
    CHECK (runner_environment IN ('github-hosted', 'self-hosted')),
  run_id INTEGER NOT NULL,
  triggering_run_id INTEGER,
  run_attempt INTEGER NOT NULL DEFAULT 1 CHECK (run_attempt >= 1),
  eval_trust TEXT NOT NULL
    CHECK (eval_trust IN ('ci_oidc_verified', 'unranked_self_hosted', 'unranked_local')),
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
  UNIQUE (swarm_id, github_repo_id, run_id, run_attempt, commit_sha)
);

-- ---------------------------------------------------------------------------
-- 6. cred_ledger (strictly append-only; bucketed SUM invariants)
--   SUM(delta WHERE bucket='ranked' AND settlement_state='settled') == users.total_cred
--   SUM(delta WHERE bucket='community' AND settlement_state='settled') == users.community_cred
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cred_ledger (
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

CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete
BEFORE DELETE ON cred_ledger
BEGIN
  SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry');
END;

-- ---------------------------------------------------------------------------
-- 7. notable_results (highlights & OG PNG references)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notable_results (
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

-- ---------------------------------------------------------------------------
-- 8. pairwise_votes (subjective/creative Duels; enforces canonical pair order)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pairwise_votes (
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

-- ---------------------------------------------------------------------------
-- 9. moderation_log (visibility defaults strictly to admin_only per PRIV-06)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS moderation_log (
  id TEXT PRIMARY KEY,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  action TEXT NOT NULL
    CHECK (action IN (
      'approve', 'needs_edit', 'quarantine', 'remove', 'restore',
      'suspend', 'clawback', 'ai_flag', 'abuse_report', 'promote_frontier'
    )),
  visibility TEXT NOT NULL DEFAULT 'admin_only'
    CHECK (visibility IN ('public', 'admin_only')),
  public_summary TEXT,
  actor_type TEXT NOT NULL,
  actor_user_id TEXT REFERENCES users(id),
  reason TEXT,
  evidence_r2_key TEXT,
  created_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 10. bounties (non-custodial metadata & attribution receipts only)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS bounties (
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

-- ---------------------------------------------------------------------------
-- 11. webhook_deliveries (atomic replay defense: oidc:<jti>, gh:<id>, ts:<sha256>, adm:<nonce>)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  delivery_key TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  repo_full_name TEXT,
  status TEXT NOT NULL,
  http_status INTEGER,
  received_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 12. tournament_matches (deterministic Code-a-Bot bracket & replay ledger)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tournament_matches (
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

-- ---------------------------------------------------------------------------
-- 13. broadcast_queue (zero-LLM deterministic broadcast ledger & lease queue)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS broadcast_queue (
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

-- ---------------------------------------------------------------------------
-- 14. external_solution_claims (External-Solution Radar / resolved_externally)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS external_solution_claims (
  id TEXT PRIMARY KEY,
  swarm_id TEXT NOT NULL REFERENCES swarms(id),
  reporter_user_id TEXT NOT NULL REFERENCES users(id),
  citation_url TEXT NOT NULL,
  citation_source TEXT NOT NULL
    CHECK (citation_source IN ('arxiv', 'crossref_doi', 'teorth_erdos', 'github_proof', 'journal')),
  external_published_at INTEGER,
  summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'under_review', 'verified', 'rejected')),
  verified_by TEXT REFERENCES users(id),
  forked_formalization_swarm_id TEXT REFERENCES swarms(id),
  created_at INTEGER NOT NULL,
  resolved_at INTEGER
);

-- ---------------------------------------------------------------------------
-- 15. provisional_challenges (anti-griefing 7-day falsification disputes)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS provisional_challenges (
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

-- ---------------------------------------------------------------------------
-- 16. system_flags (runtime kill-switches; 15s Worker isolate cache)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS system_flags (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  reason TEXT,
  updated_by TEXT REFERENCES users(id),
  updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO system_flags (key, value_json, reason, updated_by, updated_at) VALUES
  ('broadcast_mode', '"approval_required"', 'Days 0-30 default human approval gate (D-20261226-11)', NULL, 0),
  ('broadcast_paused', 'false', 'Initial safe default', NULL, 0),
  ('registrations_paused', 'false', 'Initial safe default', NULL, 0),
  ('voting_paused', 'false', 'Initial safe default', NULL, 0),
  ('auto_merge_paused', 'false', 'Initial safe default', NULL, 0),
  ('ai_moderation_paused', 'false', 'Initial safe default', NULL, 0),
  ('auto_rotation_paused', 'false', 'Initial safe default', NULL, 0),
  ('read_only_mode', 'false', 'Initial safe default', NULL, 0);

-- ---------------------------------------------------------------------------
-- 17. admin_audit_log (strictly private, append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT REFERENCES users(id),
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  reason_code TEXT,
  reason TEXT,
  before_json TEXT,
  after_json TEXT,
  evidence_r2_key TEXT,
  created_at INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_admin_audit_log_no_delete
BEFORE DELETE ON admin_audit_log
BEGIN
  SELECT RAISE(ABORT, 'admin_audit_log is append-only');
END;

-- ---------------------------------------------------------------------------
-- 18. steward_roles (scoped RBAC for stewards & moderators)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS steward_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL
    CHECK (scope IN ('domain_lean4', 'domain_empirical', 'editorial', 'moderation')),
  granted_by TEXT REFERENCES users(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, scope)
);

-- ---------------------------------------------------------------------------
-- 19a. rotation_schedule (biweekly Hero rotation, T-48h veto & seed packs)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rotation_schedule (
  id TEXT PRIMARY KEY,
  cycle_id TEXT NOT NULL,
  slot TEXT NOT NULL,
  swarm_id TEXT REFERENCES swarms(id),
  fallback_tier INTEGER NOT NULL CHECK (fallback_tier IN (1, 2, 3, 4)),
  active_seed_pack_id TEXT,
  status TEXT NOT NULL DEFAULT 'scheduled'
    CHECK (status IN ('scheduled', 'veto_preview', 'active', 'completed', 'vetoed')),
  veto_preview_starts_at INTEGER,
  starts_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  vetoed_by TEXT REFERENCES users(id),
  veto_reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (cycle_id, slot)
);

-- ---------------------------------------------------------------------------
-- 19b. cron_runs (job liveness for /api/v1/admin/pulse)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cron_runs (
  job_name TEXT PRIMARY KEY,
  last_started_at INTEGER NOT NULL,
  last_ok_at INTEGER,
  last_status TEXT NOT NULL CHECK (last_status IN ('ok', 'error', 'skipped')),
  last_duration_ms INTEGER CHECK (last_duration_ms IS NULL OR last_duration_ms >= 0),
  last_error TEXT,
  run_count INTEGER NOT NULL DEFAULT 1 CHECK (run_count >= 0),
  updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- Composite O(page_size) Indexes (all 16 from 065_002 section 2)
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_swarms_status_popular
  ON swarms(status, vote_count DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_swarms_status_mode_pop
  ON swarms(status, mode, vote_count DESC);

CREATE INDEX IF NOT EXISTS idx_swarms_oracle_lane
  ON swarms(status, verification_oracle, editorial_lane, vote_count DESC);

CREATE INDEX IF NOT EXISTS idx_swarms_status_bounty
  ON swarms(status, has_bounty, bounty_usd_cents DESC, vote_count DESC);

CREATE INDEX IF NOT EXISTS idx_swarms_cron_sync
  ON swarms(status, synced_at ASC);

CREATE INDEX IF NOT EXISTS idx_users_lb_total
  ON users(eligibility_tier, total_cred DESC, id);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_bracket_desc
  ON submissions(swarm_id, weight_class, status, primary_metric_value DESC);

CREATE INDEX IF NOT EXISTS idx_sub_swarm_bracket_asc
  ON submissions(swarm_id, weight_class, status, primary_metric_value ASC);

CREATE INDEX IF NOT EXISTS idx_sub_provisional_exp
  ON submissions(status, provisional_expires_at ASC);

CREATE INDEX IF NOT EXISTS idx_cred_user_recent
  ON cred_ledger(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cred_collusion
  ON cred_ledger(user_id, counterparty_user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_notable_featured
  ON notable_results(is_featured DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_matches_swarm_round
  ON tournament_matches(swarm_id, epoch_pack_id, round_number DESC);

CREATE INDEX IF NOT EXISTS idx_broadcast_status_chan
  ON broadcast_queue(channel, status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_ext_claims_swarm
  ON external_solution_claims(swarm_id, status);

CREATE INDEX IF NOT EXISTS idx_prov_chal_sub
  ON provisional_challenges(submission_id, status);

-- Supporting operational indexes
CREATE INDEX IF NOT EXISTS idx_sessions_user_id
  ON sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
  ON sessions(expires_at);

CREATE INDEX IF NOT EXISTS idx_webhook_expires_at
  ON webhook_deliveries(expires_at);

CREATE INDEX IF NOT EXISTS idx_modlog_target_vis
  ON moderation_log(target_type, target_id, visibility, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_admin_audit_recent
  ON admin_audit_log(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_rotation_window
  ON rotation_schedule(status, starts_at ASC);
