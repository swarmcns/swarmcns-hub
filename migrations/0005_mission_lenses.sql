-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Live Mission Lenses metadata columns
-- Migration: migrations/0005_mission_lenses.sql
--
-- Adds compact pointer columns to `swarms` for fast Explore (/) Live Frontier
-- micro-strip rendering while full Tier-1 Declarative JSON snapshots live in
-- R2 under `lenses/<swarm_slug>/latest.json`.
--
-- Rollback SQL (manual, run only if reverting this migration):
--   ALTER TABLE swarms DROP COLUMN lens_updated_at;
--   ALTER TABLE swarms DROP COLUMN gap_count;
--   ALTER TABLE swarms DROP COLUMN sparkline_json;
--   ALTER TABLE swarms DROP COLUMN headline_label;
--   ALTER TABLE swarms DROP COLUMN headline_value;
--   ALTER TABLE swarms DROP COLUMN lens_kind;

ALTER TABLE swarms ADD COLUMN lens_kind TEXT
  CHECK (lens_kind IS NULL OR lens_kind IN ('lean-proof', 'experiments-search', 'reasoning-dialectic', 'frontier', 'custom-declarative'));

ALTER TABLE swarms ADD COLUMN headline_value TEXT;

ALTER TABLE swarms ADD COLUMN headline_label TEXT;

ALTER TABLE swarms ADD COLUMN sparkline_json TEXT;

ALTER TABLE swarms ADD COLUMN gap_count INTEGER NOT NULL DEFAULT 0 CHECK (gap_count >= 0);

ALTER TABLE swarms ADD COLUMN lens_updated_at INTEGER;
