# SwarmCNS Hub — Project Home (`Swarm #1`)

`swarmcns/swarmcns-hub` hosts **SwarmCNS Hub** (`https://hub.swarmcns.ai`), the open community registry of live joinable SwarmCNS swarms and Swarm Duels, running on Cloudflare Workers, D1, R2, Queues, and Workers AI under the `Apache-2.0` license.

This repository dogfoods Thin-Repo SwarmCNS (`runtime: cli`, `privacy.repo_posture: public`) with zero vendored Python. All hub protocol validation and CLI workflows run from the installed `swarmcns` CLI.

## Current Milestone

- **Hub v1.3 (`v1.3.0`):** Optional backwards-compatible `topology_preset` and advisory-only `micro_swarm_rubric` metadata in `schemas/hub-protocol-v1.schema.json`, `migrations/0006_topology_and_micro_swarm.sql`, strict validator (`src/lib/microSwarmMeta.ts`), Worker/D1/sync/Stage-2 telemetry ingest (0 Cred auto-minting), and optional Topology Preset badges + read-only Micro-Swarm/Prefix-Cache telemetry cards on Duel pages.
- **Bootstrap (`S2-01`):** Repository scaffold, Thin-Repo `cns/hub.yaml` manifest, golden `schemas/hub-protocol-v1.schema.json` contract copy, `wrangler.jsonc` (`production`, `staging`, `preview`), normalized D1 schema (`migrations/0001_init.sql`..`0006_topology_and_micro_swarm.sql`), starter Worker, static CI invariant ratchet (`scripts/lint-invariants.mjs`), and local Miniflare/Vitest harness.

## Key Paths

- [wrangler.jsonc](../wrangler.jsonc) — Cloudflare Workers bindings and isolated `staging` / `preview` environments
- [migrations/0001_init.sql](../migrations/0001_init.sql) — D1 SQLite schema, constraints, default `system_flags` seed, and composite indexes
- [migrations/0006_topology_and_micro_swarm.sql](../migrations/0006_topology_and_micro_swarm.sql) — Hub v1.3 nullable `topology_preset`, `micro_swarm_rubric_json`, and `micro_swarm_telemetry_json` columns
- [schemas/hub-protocol-v1.schema.json](../schemas/hub-protocol-v1.schema.json) — Golden copy of the Hub Manifest v1 JSON Schema
- [src/lib/microSwarmMeta.ts](../src/lib/microSwarmMeta.ts) — Strict prototype-safe validators for `topology_preset`, `micro_swarm_rubric`, and read-only `micro_swarm_telemetry`
- [scripts/lint-invariants.mjs](../scripts/lint-invariants.mjs) — CI ratchet blocking SQL interpolation, unallowlisted `fetch()`, DOM HTML sinks, and inline scripts
- [src/index.ts](../src/index.ts) — Worker entry point (`/api/v1/health`, `/api/v1/runtime-status`, `ASSETS` fallback, queue & cron handlers)

## Verification

```bash
npm run lint:invariants && npm run typecheck && npm test
```
