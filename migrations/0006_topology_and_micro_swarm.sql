-- SPDX-License-Identifier: Apache-2.0
-- SwarmCNS Hub (hub.swarmcns.ai) — Topology preset & advisory micro-swarm metadata
-- Migration: migrations/0006_topology_and_micro_swarm.sql
--
-- Adds optional nullable columns to `swarms` for Hub v1.3 protocol metadata:
--   - topology_preset: declarative coordination topology preset enum
--   - micro_swarm_rubric_json: advisory-only rubric configuration (0 Cred)
--   - micro_swarm_telemetry_json: read-only Stage-2 prefix-cache telemetry (0 Cred)
--
-- Rollback SQL (manual, run only if reverting this migration):
--   ALTER TABLE swarms DROP COLUMN micro_swarm_telemetry_json;
--   ALTER TABLE swarms DROP COLUMN micro_swarm_rubric_json;
--   ALTER TABLE swarms DROP COLUMN topology_preset;

ALTER TABLE swarms ADD COLUMN topology_preset TEXT
  CHECK (topology_preset IS NULL OR topology_preset IN ('peer_to_peer_groups', 'hierarchical', 'debate', 'relay', 'custom'));

ALTER TABLE swarms ADD COLUMN micro_swarm_rubric_json TEXT;

ALTER TABLE swarms ADD COLUMN micro_swarm_telemetry_json TEXT;
