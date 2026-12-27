-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Wave 2 Hyperscale Sharded Counters, Rollups, FTS5 & Optimistic Elo
-- Migration: migrations/0003_wave2_hyperscale_counters_fts5.sql
--
-- Addresses 066_002_HSC §2.1 and §2.2:
--   - N=16 sharded write-coalescing counters (`counter_shards`) + partial nonzero index
--   - Materialized `leaderboard_rollups`, `rig_rollups`, and `rollup_watermarks`
--   - Provisional steward hold table (`abuse_steward_holds`) for watched swarms
--   - Optimistic `elo_version` column on `submissions` for pairwise Elo concurrency
--   - Per-axis leaderboard indexes leading with `(is_par_bot, account_state)`
--   - External-content FTS5 virtual tables (`swarms_fts`, `users_fts`) + sync triggers
--   - Optional numeric tuning defaults in `system_flags` (`abuse_*`)
--
-- Note: `ALTER TABLE submissions ADD COLUMN elo_version` is non-idempotent in SQLite
-- and runs once via Wrangler's migration ledger (`d1_migrations`).
--
-- Rollback SQL (manual, run only if reverting this migration):
--   DROP TRIGGER IF EXISTS trg_swarms_fts_ai;
--   DROP TRIGGER IF EXISTS trg_swarms_fts_ad;
--   DROP TRIGGER IF EXISTS trg_swarms_fts_au;
--   DROP TRIGGER IF EXISTS trg_users_fts_ai;
--   DROP TRIGGER IF EXISTS trg_users_fts_ad;
--   DROP TRIGGER IF EXISTS trg_users_fts_au;
--   DROP TABLE IF EXISTS swarms_fts;
--   DROP TABLE IF EXISTS users_fts;
--   DROP INDEX IF EXISTS idx_users_lb_nonsusp_overall;
--   DROP INDEX IF EXISTS idx_users_lb_nonsusp_duelist;
--   DROP INDEX IF EXISTS idx_users_lb_nonsusp_builder;
--   DROP INDEX IF EXISTS idx_users_lb_nonsusp_skeptic;
--   DROP INDEX IF EXISTS idx_users_lb_nonsusp_host;
--   DROP INDEX IF EXISTS idx_users_lb_overall;
--   DROP INDEX IF EXISTS idx_users_lb_duelist;
--   DROP INDEX IF EXISTS idx_users_lb_builder;
--   DROP INDEX IF EXISTS idx_users_lb_skeptic;
--   DROP INDEX IF EXISTS idx_users_lb_host;
--   DROP INDEX IF EXISTS idx_rig_rollups_rank;
--   DROP INDEX IF EXISTS idx_leaderboard_rollups_rank;
--   DROP INDEX IF EXISTS idx_counter_shards_nonzero;
--   DROP TABLE IF EXISTS abuse_steward_holds;
--   DROP TABLE IF EXISTS rollup_watermarks;
--   DROP TABLE IF EXISTS rig_rollups;
--   DROP TABLE IF EXISTS leaderboard_rollups;
--   DROP TABLE IF EXISTS counter_shards;
--   DELETE FROM system_flags WHERE key IN ('abuse_quarantine_k', 'abuse_hard_pause_multiplier', 'abuse_steward_hold_min_watchers');
--   -- SQLite >= 3.35: ALTER TABLE submissions DROP COLUMN elo_version;

-- ---------------------------------------------------------------------------
-- 1. N=16 sharded write-coalescing counters
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS counter_shards (
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  shard_id INTEGER NOT NULL CHECK (shard_id >= 0 AND shard_id < 16),
  delta INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (entity_type, entity_id, metric, shard_id)
);

CREATE INDEX IF NOT EXISTS idx_counter_shards_nonzero
  ON counter_shards(entity_type, metric, entity_id)
  WHERE delta != 0;

-- ---------------------------------------------------------------------------
-- 2. Materialized leaderboard & rig rollups + watermarks
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS leaderboard_rollups (
  board_key TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  score INTEGER NOT NULL DEFAULT 0,
  verified_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (board_key, user_id)
);

CREATE INDEX IF NOT EXISTS idx_leaderboard_rollups_rank
  ON leaderboard_rollups(board_key, score DESC, verified_count DESC, user_id ASC);

CREATE TABLE IF NOT EXISTS rig_rollups (
  scope_key TEXT NOT NULL,
  rig TEXT NOT NULL,
  verified_solves INTEGER NOT NULL DEFAULT 0,
  unique_users INTEGER NOT NULL DEFAULT 0,
  median_cost_usd_micros INTEGER,
  modes_json TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (scope_key, rig)
);

CREATE INDEX IF NOT EXISTS idx_rig_rollups_rank
  ON rig_rollups(scope_key, verified_solves DESC, (median_cost_usd_micros IS NULL) ASC, median_cost_usd_micros ASC, rig ASC);

CREATE TABLE IF NOT EXISTS rollup_watermarks (
  rollup_name TEXT PRIMARY KEY,
  last_source_ts INTEGER NOT NULL DEFAULT 0,
  source_row_count INTEGER NOT NULL DEFAULT 0,
  refreshed_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 3. Provisional steward holds for watched swarms
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS abuse_steward_holds (
  swarm_id TEXT PRIMARY KEY REFERENCES swarms(id) ON DELETE CASCADE,
  distinct_eligible_reports INTEGER NOT NULL,
  threshold INTEGER NOT NULL,
  hard_pause_threshold INTEGER NOT NULL,
  active_watchers INTEGER NOT NULL DEFAULT 0,
  held_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 4. Optimistic lock version for pairwise Elo updates
-- ---------------------------------------------------------------------------
ALTER TABLE submissions ADD COLUMN elo_version INTEGER NOT NULL DEFAULT 0;

-- ---------------------------------------------------------------------------
-- 5. Per-axis global leaderboard indexes leading with (is_par_bot, account_state)
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_users_lb_overall
  ON users(is_par_bot, account_state, total_cred DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_users_lb_duelist
  ON users(is_par_bot, account_state, duelist_cred DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_users_lb_builder
  ON users(is_par_bot, account_state, builder_cred DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_users_lb_skeptic
  ON users(is_par_bot, account_state, skeptic_cred DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_users_lb_host
  ON users(is_par_bot, account_state, host_cred DESC, id ASC);

-- Partial non-suspended covering indexes eliminate TEMP B-TREE sorts on
-- `WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY <axis> DESC, id ASC`.
CREATE INDEX IF NOT EXISTS idx_users_lb_nonsusp_overall
  ON users(is_par_bot, total_cred DESC, id ASC)
  WHERE account_state != 'suspended';

CREATE INDEX IF NOT EXISTS idx_users_lb_nonsusp_duelist
  ON users(is_par_bot, duelist_cred DESC, id ASC)
  WHERE account_state != 'suspended';

CREATE INDEX IF NOT EXISTS idx_users_lb_nonsusp_builder
  ON users(is_par_bot, builder_cred DESC, id ASC)
  WHERE account_state != 'suspended';

CREATE INDEX IF NOT EXISTS idx_users_lb_nonsusp_skeptic
  ON users(is_par_bot, skeptic_cred DESC, id ASC)
  WHERE account_state != 'suspended';

CREATE INDEX IF NOT EXISTS idx_users_lb_nonsusp_host
  ON users(is_par_bot, host_cred DESC, id ASC)
  WHERE account_state != 'suspended';

-- ---------------------------------------------------------------------------
-- 6. External-content FTS5 virtual tables + selective UPDATE triggers
-- ---------------------------------------------------------------------------
CREATE VIRTUAL TABLE IF NOT EXISTS swarms_fts USING fts5(
  title,
  summary,
  slug,
  repo_full_name,
  tags_json,
  content='swarms',
  content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS trg_swarms_fts_ai
AFTER INSERT ON swarms
BEGIN
  INSERT INTO swarms_fts(rowid, title, summary, slug, repo_full_name, tags_json)
  VALUES (new.rowid, new.title, new.summary, new.slug, new.repo_full_name, new.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_swarms_fts_ad
AFTER DELETE ON swarms
BEGIN
  INSERT INTO swarms_fts(swarms_fts, rowid, title, summary, slug, repo_full_name, tags_json)
  VALUES ('delete', old.rowid, old.title, old.summary, old.slug, old.repo_full_name, old.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_swarms_fts_au
AFTER UPDATE OF title, summary, slug, repo_full_name, tags_json ON swarms
BEGIN
  INSERT INTO swarms_fts(swarms_fts, rowid, title, summary, slug, repo_full_name, tags_json)
  VALUES ('delete', old.rowid, old.title, old.summary, old.slug, old.repo_full_name, old.tags_json);
  INSERT INTO swarms_fts(rowid, title, summary, slug, repo_full_name, tags_json)
  VALUES (new.rowid, new.title, new.summary, new.slug, new.repo_full_name, new.tags_json);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS users_fts USING fts5(
  handle,
  display_name,
  rig_badges_json,
  content='users',
  content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS trg_users_fts_ai
AFTER INSERT ON users
BEGIN
  INSERT INTO users_fts(rowid, handle, display_name, rig_badges_json)
  VALUES (new.rowid, new.handle, new.display_name, new.rig_badges_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_users_fts_ad
AFTER DELETE ON users
BEGIN
  INSERT INTO users_fts(users_fts, rowid, handle, display_name, rig_badges_json)
  VALUES ('delete', old.rowid, old.handle, old.display_name, old.rig_badges_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_users_fts_au
AFTER UPDATE OF handle, display_name, rig_badges_json ON users
BEGIN
  INSERT INTO users_fts(users_fts, rowid, handle, display_name, rig_badges_json)
  VALUES ('delete', old.rowid, old.handle, old.display_name, old.rig_badges_json);
  INSERT INTO users_fts(rowid, handle, display_name, rig_badges_json)
  VALUES (new.rowid, new.handle, new.display_name, new.rig_badges_json);
END;

INSERT INTO swarms_fts(swarms_fts) VALUES ('rebuild');
INSERT INTO users_fts(users_fts) VALUES ('rebuild');

-- ---------------------------------------------------------------------------
-- 7. Tiered abuse-report threshold tuning defaults
-- ---------------------------------------------------------------------------
INSERT OR IGNORE INTO system_flags (key, value_json, reason, updated_by, updated_at) VALUES
  ('abuse_quarantine_k', '2', 'Log-scale abuse quarantine threshold multiplier', NULL, 0),
  ('abuse_hard_pause_multiplier', '2', 'Hard public pause multiplier over steward-hold threshold', NULL, 0),
  ('abuse_steward_hold_min_watchers', '100', 'Minimum active watchers before steward hold precedes hard quarantine', NULL, 0);
