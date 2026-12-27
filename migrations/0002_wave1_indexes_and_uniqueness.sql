-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Wave 1 Composite Covering Indexes & Uniqueness
-- Migration: migrations/0002_wave1_indexes_and_uniqueness.sql
--
-- Idempotent (IF NOT EXISTS). Never modifies 0001_init.sql.
-- Addresses 066_002_HSC §2.2 missing covering indexes, per-actor abuse-report
-- deduplication at the D1 layer, and steward-escalation cooldown lookups.
--
-- Rollback SQL (manual, run only if reverting this migration):
--   DROP INDEX IF EXISTS idx_cred_user_bucket_state_axis;
--   DROP INDEX IF EXISTS idx_cred_user_swarm_axis_created;
--   DROP INDEX IF EXISTS idx_sub_swarm_status_user;
--   DROP INDEX IF EXISTS idx_sub_user_status;
--   DROP INDEX IF EXISTS idx_swarm_votes_user_created;
--   DROP INDEX IF EXISTS idx_modlog_abuse_report_unique;
--   DROP INDEX IF EXISTS idx_swarms_creator_status_created;

-- (a) Covering index for bucketed/settled Cred balance recomputation per axis
CREATE INDEX IF NOT EXISTS idx_cred_user_bucket_state_axis
  ON cred_ledger(user_id, bucket, settlement_state, axis, delta);

-- (b) Per-user, per-swarm, per-axis Cred cap & recent-entry lookup
CREATE INDEX IF NOT EXISTS idx_cred_user_swarm_axis_created
  ON cred_ledger(user_id, swarm_id, axis, created_at);

-- (c) Covering index for swarm submission status & distinct-participant counts
CREATE INDEX IF NOT EXISTS idx_sub_swarm_status_user
  ON submissions(swarm_id, status, user_id);

-- (d) Per-user submission history / eligibility checks filtered by status
CREATE INDEX IF NOT EXISTS idx_sub_user_status
  ON submissions(user_id, status);

-- (e) Per-user vote rate-limit & recent-vote lookup
CREATE INDEX IF NOT EXISTS idx_swarm_votes_user_created
  ON swarm_votes(user_id, created_at);

-- (f) Atomic abuse-report deduplication per actor & target (preserves multiple
--     non-abuse-report actions and NULL actor_user_id system/anonymous entries)
CREATE UNIQUE INDEX IF NOT EXISTS idx_modlog_abuse_report_unique
  ON moderation_log(target_type, target_id, action, actor_user_id)
  WHERE action = 'abuse_report' AND actor_user_id IS NOT NULL;

-- (g) Per-actor steward escalation cooldown & moderation status lookup
CREATE INDEX IF NOT EXISTS idx_swarms_creator_status_created
  ON swarms(creator_user_id, status, created_at);
