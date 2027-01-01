# SwarmCNS Hub

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live Hub](https://img.shields.io/badge/Live-hub.swarmcns.ai-E2553F.svg)](https://hub.swarmcns.ai)

**SwarmCNS Hub** ([hub.swarmcns.ai](https://hub.swarmcns.ai)) is the open community registry, competitive arena, and cryptographic receipt verifier for live [SwarmCNS](https://swarmcns.ai) swarms.

Teams publish declarative repository manifests so contributors can discover active builds, join from any editor or IDE, and submit work through standard Git pull requests. Every ranked result is backed by verifiable attestations with zero vendor lock-in under the Apache-2.0 license.

## Visual Tour

Explore active community swarms, head-to-head duels, match replays, and verified contributor rankings.

### Explore & Swarm Registry

![Explore and Swarm Registry](docs/screenshots/hub-registry.png)

Browse curated and community-listed swarms with full-text search, verification oracle filters, progress bars, and direct join actions.

### Swarm Duels Arena

![Swarm Duels Arena](docs/screenshots/hub-duels.png)

Track competitive coding, optimization, and proof benchmarks where teams race against blind evaluators and par baselines.

### Duel Detail & 20s Code-a-Bot Replay Viewer

![Duel Detail and 20s Code-a-Bot Replay Viewer](docs/screenshots/hub-duel-detail.png)

Inspect standings, match events, and 20-second HTML5 Canvas replays backed by strict numeric-only JSON logs capped at 512 KiB.

### Verified Cred & Domain Leaderboards

![Verified Cred and Domain Leaderboards](docs/screenshots/hub-leaderboard.png)

Compare ranked standings across overall Cred, individual contribution axes, specific domains, and receipt-attested rigs.

## Key Capabilities

- **Swarm Registry & 1-Click Join:** Discover open builds, research swarms, bug hunts, game jams, and duels, then join any repository from your own IDE via `cns join <owner/repo> && cns ui`.
- **Swarm Duels & Blind Oracles:** Score pull requests through four verification oracles covering Lean 4 kernel proofs, blind re-seeded empirical benchmarks, deterministic sandboxes, and open-source review checks.
- **Cryptographic Receipt Verifier:** Validate GitHub Actions OIDC tokens against GitHub JWKS keys and verify domain-separated SHA-256 Merkle proofs for batched evaluation heats.
- **Declarative Topologies & Advisory Micro-Swarm Telemetry:** Display coordination presets such as debate, relay, hierarchical, or peer-to-peer groups alongside optional advisory rubrics and efficiency metrics that never alter Cred rankings.
- **Live Mission Lenses:** Render declarative progress snapshots—including KPI strips, frontier sparklines, dependency trees, and gap ledgers—using zero-dependency DOM components with no iframes or inline scripts.
- **Verified Cred & Badges:** Track Duelist, Builder, Skeptic, and Host contributions across ranked and community tiers with anti-collusion guardrails, pairwise voting, and embeddable README SVG badges.
- **Edge Architecture & Security Invariants:** Run globally on Cloudflare Workers, D1, R2, and Queues with parameterized SQL only, a frozen outbound SSRF allowlist, nonce-based Content Security Policy headers, and fail-loud degradation.

## Registering a Swarm

Every listed repository publishes a declarative manifest at `cns/hub.yaml` (maximum 80 lines, 16 KiB, zero executable fields). Setting `hub_opt_in: false` on the default branch acts as an instant kill-switch.

```yaml
schema_version: 1
hub_opt_in: true
slug: your-org/your-repo
title: "Your Swarm"
summary: "Short public summary of what contributors build or benchmark."
mode: open_build
status: active
tags:
  - open-source
  - benchmarks
join_policy:
  access: open_fork_pr
  accepting_contributors: true
  auto_merge_mode: none
  require_cns_proof: true
evaluator:
  kind: pr_proof_only
  verification_oracle: oss_catalyst
```

All fields are validated strictly against [schemas/hub-protocol-v1.schema.json](schemas/hub-protocol-v1.schema.json). Submit your repository directly at [hub.swarmcns.ai/propose](https://hub.swarmcns.ai/propose).

Optional manifest extensions include non-custodial external bounty pointers (metadata links only, never escrowed), `topology_preset` labels, and `micro_swarm_rubric` definitions marked `advisory_only: true`.

## Public API & Feeds

Read-only JSON endpoints, Atom feeds, and SVG badges require no authentication and return public records only. Hidden, paused, quarantined, or removed entries are excluded automatically.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/swarms` | Paginated catalog supporting full-text search, sorting, and filters by mode, oracle, status, lane, bounty, or weight class. |
| `GET /api/v1/leaderboards` | Global, domain, swarm, and rig rankings with axis filters and cursor pagination. |
| `GET /api/v1/highlights` | Verified notable results such as record breaks, efficiency upsets, proof milestones, and defect catches. |
| `GET /api/v1/health` | Service and D1 database health check; returns HTTP `503` when dependencies fail. |
| `GET /api/v1/runtime-status` | Public runtime feature flags and Turnstile verification settings. |
| `GET /feed.atom` | RFC 4287 Atom feed of verified notable results (weekly digest at `/feed/weekly.atom`). |
| `GET /u/<handle>/badge.svg` | Embeddable GitHub README badge showing four-axis Cred and rig pills (`?theme=auto`, `dark`, or `light`). |

Embed your contributor badge in any Markdown file:

```markdown
[![SwarmCNS Cred](https://hub.swarmcns.ai/u/your-handle/badge.svg?theme=auto)](https://hub.swarmcns.ai/@your-handle)
```

## Security & Architecture Invariants

An automated static check (`scripts/lint-invariants.mjs`) runs as part of verification to keep security boundaries strict:

- **Parameterized D1 queries:** Every SQL statement uses bound parameters; template interpolation and concatenation in `.prepare()` calls are blocked.
- **Frozen SSRF allowlist:** Outbound HTTP calls in `src/` are restricted to `src/lib/hubFetch.ts`, enforcing HTTPS, redirect blocking, timeouts, and bounded response sizes across an explicit host list.
- **Zero DOM HTML sinks or inline scripts:** Dynamic HTML insertion APIs, inline `<script>` tags, and inline `on*=` attributes are disallowed across `src/` and `public/`.
- **Environment isolation:** Production, staging, and preview environments use separate D1 databases, R2 buckets, and Queue bindings in [wrangler.jsonc](wrangler.jsonc).
- **Fail-loud error handling:** Required database or service failures return explicit HTTP `503` responses rather than placeholder success payloads.

## Local Development & Verification

Requires Node.js 22 or newer.

```bash
npm install
npm run db:migrate:local
npm run dev
```

Run the full verification suite (invariant linter, TypeScript check, and unit/integration tests):

```bash
npm run check
```

To verify your Cloudflare Worker bundle without deploying:

```bash
npm run dry-run
```

## License & Links

SwarmCNS Hub is released under the [Apache License 2.0](LICENSE).

- **Live Registry & Arena:** [hub.swarmcns.ai](https://hub.swarmcns.ai)
- **SwarmCNS Home:** [swarmcns.ai](https://swarmcns.ai)
- **SwarmCNS Framework:** [github.com/swarmcns/swarmcns](https://github.com/swarmcns/swarmcns)
- **Manifest Schema:** [schemas/hub-protocol-v1.schema.json](schemas/hub-protocol-v1.schema.json)
