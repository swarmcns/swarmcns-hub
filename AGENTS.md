<!-- cns:start -->
# SwarmCNS — Repo Pointer

This repo uses SwarmCNS (`cns/cns_repo_config.yaml`, `specs/CNS_HOME.md`).

1. **First run (ask first):** If `cns` is missing, ask the user before installing (`pip install swarmcns` or `uvx swarmcns`). Never install or run `cns join` silently.
2. **Rehydrate first:** Read `specs/CNS_HOME.md` and any active card before editing.
3. **Ownership:** Claim via `cns claim <ID> --agent <you> --epic <EPIC> --owns-paths <files>`, stage explicit paths, then `cns release` and `cns checkpoint`.
<!-- cns:end -->

# SwarmCNS Hub (`swarmcns/swarmcns-hub`)

- **License:** `Apache-2.0` (`LICENSE`).
- **Privacy Posture:** `public` (`cns/cns_repo_config.yaml`). Never commit secrets, OAuth client secrets, GitHub App private keys, moderation dossiers, or reporter PII.
- **Thin-Repo Footprint:** Keep `cns/` purely declarative (`cns_repo_config.yaml`, `hub.yaml`). Never vendor Python scripts into `cns/`.

## Standing Edge & Security Invariants

1. **Parameterized D1 queries only:** Every SQL statement in `src/` must use `.prepare("... ? ...").bind(...)`. Template interpolation or concatenation in `.prepare()` is blocked by `scripts/lint-invariants.mjs`.
2. **Frozen SSRF allowlist:** Outbound HTTP requests in `src/` may only call `fetch()` inside `src/lib/hubFetch.ts`. Use `env.ASSETS.fetch()` for static assets.
3. **Zero DOM HTML sinks & zero inline scripts:** Never use `innerHTML`, `outerHTML`, `dangerouslySetInnerHTML`, `document.write`, `insertAdjacentHTML`, inline `<script>` tags, or inline `on*=` attributes in `src/` or `public/`.
4. **Keep Wrangler bindings & types in sync:** Run `npm run types` (or update `src/types.ts`) whenever changing `wrangler.jsonc`, and keep `observability.enabled` + `observability.traces.enabled` set to `true`.
5. **Isolated environments:** Keep `env.staging` (Wave 3.5 Private Sim Lab) and `env.preview` bindings strictly separate from production `DB`, `ARTIFACTS`, and `HUB_SYNC_QUEUE`.
6. **Fail loudly:** Never return fake `200 OK` responses when D1 or a required dependency is unavailable.

## Verification

```bash
npm run lint:invariants
npm run typecheck
npm test
npm run db:migrate:local
```
