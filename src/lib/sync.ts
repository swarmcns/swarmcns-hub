// SPDX-License-Identifier: Apache-2.0
/**
 * Rate-limit-safe Cron & Queue repository synchronization.
 *
 * Strategy:
 *   - Batches up to 50 public repositories per GitHub GraphQL request (~1 point / 50 repos).
 *   - Supports REST conditional `If-None-Match` (`304 Not Modified` = 0 quota).
 *   - Checks `X-RateLimit-Remaining` / `X-RateLimit-Limit` (<10% triggers backoff).
 *   - Enforces instant `hub_opt_in: false` kill-switch and `verified_scan_sha` drift re-scans.
 */

import type { Env, HubQueueMessage } from "../types";
import { coalesceCounterShards } from "./counters";
import { purgeHubEdgeCache } from "./edgeCache";
import { getCachedGitHubAppToken } from "./githubAppAuth";
import { MicroSwarmMetaError } from "./microSwarmMeta";
import { hubFetch, readResponseJsonBounded } from "./hubFetch";
import {
  applyKillSwitch,
  enqueueLayerBRetry,
  parseHubYaml,
  persistModerationVerdict,
  retryLayerBModeration,
  runLayerBClassifier,
  scanRepositoryLayerA,
  verifyRepoManifest,
} from "./moderation";
import { finalizeGraduatedSubmission } from "./provisional";
import { invalidateRollupWatermarks, refreshAllRollups } from "./rollups";

export const GRAPHQL_BATCH_SIZE = 50;
export const SYNC_FANOUT_MAX_REPOS_PER_TICK = 500;
export const SYNC_FANOUT_PAGE_SIZE = 100;
export const QUOTA_BACKOFF_THRESHOLD = 0.1;
export const DEFAULT_BACKOFF_SECONDS = 300;
export const MIN_BACKOFF_SECONDS = 60;
export const MAX_BACKOFF_SECONDS = 3_600;

const GITHUB_GRAPHQL_URL = "https://api.github.com/graphql";
const GITHUB_API_BASE = "https://api.github.com";
const OWNER_REPO_SEG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export interface SyncSwarmRow {
  id: string;
  slug: string;
  repo_full_name: string;
  default_branch: string;
  status: string;
  github_etag: string | null;
  verified_scan_sha: string | null;
  github_stars: number;
  synced_at: number | null;
}

export interface ScheduledSyncResult {
  synced: number;
  notModified: number;
  killSwitched: number;
  reScanEnqueued: number;
  backoffSeconds: number | null;
  skippedReason?: string;
}

export interface PagedSyncFanoutResult {
  scanned: number;
  batchesEnqueued: number;
  swarmIdsEnqueued: number;
}

export interface QueueSyncOptions {
  githubToken?: string;
  nowMs?: number;
}

type SyncEnv = Pick<
  Env,
  "DB" | "HUB_ENV" | "HUB_SYNC_QUEUE" | "GITHUB_APP_ID" | "GITHUB_APP_PRIVATE_KEY" | "GITHUB_SYNC_TOKEN"
> & { HUB_ORIGIN?: string };

/**
 * Mint (or return cached) short-lived GitHub App installation access token
 * using the shared `githubAppAuth` helper with fallback to `/app/installations?per_page=1`.
 */
export async function mintGitHubAppInstallationToken(
  env: Pick<Env, "HUB_ENV" | "GITHUB_APP_ID" | "GITHUB_APP_PRIVATE_KEY">,
  options: { repoFullName?: string; nowMs?: number } = {},
): Promise<string | null> {
  return getCachedGitHubAppToken(env, {
    ...options,
    allowFallbackFirstInstallation: true,
  });
}

async function resolveSyncGitHubToken(
  env: Pick<Env, "HUB_ENV" | "GITHUB_APP_ID" | "GITHUB_APP_PRIVATE_KEY" | "GITHUB_SYNC_TOKEN">,
  options?: { explicitToken?: string | undefined; repoFullName?: string | undefined; nowMs?: number | undefined },
): Promise<string> {
  const explicit = options?.explicitToken?.trim() ?? "";
  if (explicit.length > 0) {
    return explicit;
  }

  if (
    (env.GITHUB_APP_ID?.trim() ?? "").length > 0 &&
    (env.GITHUB_APP_PRIVATE_KEY?.trim() ?? "").length > 0
  ) {
    try {
      const mintOpts: { repoFullName?: string; nowMs?: number } = {};
      if (options?.repoFullName !== undefined) mintOpts.repoFullName = options.repoFullName;
      if (options?.nowMs !== undefined) mintOpts.nowMs = options.nowMs;
      const minted = await mintGitHubAppInstallationToken(env, mintOpts);
      if (minted) {
        return minted;
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "sync_github_app_token_mint_failed",
          error: err instanceof Error ? err.message : "unknown_error",
        }),
      );
    }
  }

  return env.GITHUB_SYNC_TOKEN?.trim() ?? "";
}

function splitOwnerRepo(repoFullName: string): { owner: string; repo: string } | null {
  const parts = repoFullName.trim().split("/");
  if (parts.length !== 2) return null;
  const owner = parts[0] ?? "";
  const repo = parts[1] ?? "";
  if (!OWNER_REPO_SEG_RE.test(owner) || !OWNER_REPO_SEG_RE.test(repo)) {
    return null;
  }
  return { owner, repo };
}

/**
 * Compute backoff delay in seconds if GitHub rate-limit remaining drops below 10%
 * (or HTTP 429 / 403 exhausted). Returns `null` when quota is healthy.
 */
export function computeQuotaBackoffSeconds(
  headers: Headers,
  status: number = 200,
  nowMs: number = Date.now(),
): number | null {
  const remainingRaw = headers.get("X-RateLimit-Remaining");
  const limitRaw = headers.get("X-RateLimit-Limit");
  const resetRaw = headers.get("X-RateLimit-Reset");
  const retryAfterRaw = headers.get("Retry-After");

  const computeFromReset = (): number => {
    if (retryAfterRaw !== null && /^\d+$/.test(retryAfterRaw.trim())) {
      const retrySec = Number.parseInt(retryAfterRaw.trim(), 10);
      return Math.min(MAX_BACKOFF_SECONDS, Math.max(MIN_BACKOFF_SECONDS, retrySec));
    }
    if (resetRaw !== null && /^\d+$/.test(resetRaw.trim())) {
      const resetSec = Number.parseInt(resetRaw.trim(), 10);
      const deltaSec = Math.ceil(resetSec - nowMs / 1000);
      if (deltaSec > 0) {
        return Math.min(MAX_BACKOFF_SECONDS, Math.max(MIN_BACKOFF_SECONDS, deltaSec));
      }
    }
    return DEFAULT_BACKOFF_SECONDS;
  };

  if (status === 429) {
    return computeFromReset();
  }

  if (remainingRaw !== null && /^\d+$/.test(remainingRaw.trim())) {
    const remaining = Number.parseInt(remainingRaw.trim(), 10);
    if (status === 403 && remaining === 0) {
      return computeFromReset();
    }
    if (limitRaw !== null && /^\d+$/.test(limitRaw.trim())) {
      const limit = Number.parseInt(limitRaw.trim(), 10);
      if (limit > 0 && remaining / limit < QUOTA_BACKOFF_THRESHOLD) {
        return computeFromReset();
      }
    }
  }

  return null;
}

function sanitizeBranchForGraphqlExpression(branch: string): string {
  // GraphQL object expression uses a variable, so just trim leading/trailing whitespace.
  return branch.trim().length > 0 ? branch.trim() : "main";
}

interface GraphqlRepoNode {
  stargazerCount?: number;
  isArchived?: boolean;
  isFork?: boolean;
  defaultBranchRef?: {
    name?: string;
    target?: { oid?: string };
  } | null;
  hubYaml?: {
    oid?: string;
    text?: string;
  } | null;
}

interface GraphqlBatchResponse {
  data?: Record<string, GraphqlRepoNode | null>;
  errors?: Array<{ message?: string }>;
}

function buildBatchGraphqlPayload(swarms: readonly SyncSwarmRow[]): {
  query: string;
  variables: Record<string, string>;
  indexMap: Array<{ alias: string; swarm: SyncSwarmRow }>;
} {
  const varDefs: string[] = [];
  const fields: string[] = [];
  const variables: Record<string, string> = {};
  const indexMap: Array<{ alias: string; swarm: SyncSwarmRow }> = [];

  for (let i = 0; i < swarms.length; i += 1) {
    const swarm = swarms[i];
    if (!swarm) continue;
    const parsed = splitOwnerRepo(swarm.repo_full_name);
    if (!parsed) continue;
    const alias = `r${i}`;
    varDefs.push(`$owner${i}: String!`, `$name${i}: String!`, `$expr${i}: String!`);
    variables[`owner${i}`] = parsed.owner;
    variables[`name${i}`] = parsed.repo;
    variables[`expr${i}`] = `${sanitizeBranchForGraphqlExpression(swarm.default_branch)}:cns/hub.yaml`;
    fields.push(
      `${alias}: repository(owner: $owner${i}, name: $name${i}) {`,
      `  stargazerCount`,
      `  isArchived`,
      `  isFork`,
      `  defaultBranchRef { name target { oid } }`,
      `  hubYaml: object(expression: $expr${i}) { ... on Blob { oid text } }`,
      `}`,
    );
    indexMap.push({ alias, swarm });
  }

  const query = `query HubBatchSync(${varDefs.join(", ")}) {\n${fields.join("\n")}\n}`;
  return { query, variables, indexMap };
}

/**
 * Shared 50-repo batched GitHub GraphQL sync executor used by both
 * `runScheduledRepoSync` and the `sync_repo_batch` queue consumer.
 */
async function syncSwarmBatchGraphql(
  swarms: readonly SyncSwarmRow[],
  env: SyncEnv,
  options?: QueueSyncOptions,
): Promise<ScheduledSyncResult> {
  const nowMs = options?.nowMs ?? Date.now();
  if (swarms.length === 0) {
    return { synced: 0, notModified: 0, killSwitched: 0, reScanEnqueued: 0, backoffSeconds: null };
  }

  const { query, variables, indexMap } = buildBatchGraphqlPayload(swarms);
  if (indexMap.length === 0) {
    return { synced: 0, notModified: 0, killSwitched: 0, reScanEnqueued: 0, backoffSeconds: null };
  }

  const token = await resolveSyncGitHubToken(env, {
    explicitToken: options?.githubToken,
    repoFullName: indexMap[0]?.swarm.repo_full_name,
    nowMs,
  });
  if (token.length === 0 && env.HUB_ENV !== "test") {
    return {
      synced: 0,
      notModified: 0,
      killSwitched: 0,
      reScanEnqueued: 0,
      backoffSeconds: null,
      skippedReason: "github_token_unconfigured",
    };
  }

  const headers = new Headers({
    "Content-Type": "application/json",
    Accept: "application/vnd.github+json",
  });
  if (token.length > 0) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await hubFetch(
    GITHUB_GRAPHQL_URL,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ query, variables }),
    },
    env,
    { maxBytes: 1024 * 1024 },
  );

  const immediateBackoff = computeQuotaBackoffSeconds(res.headers, res.status, nowMs);
  if (res.status === 429 || (res.status === 403 && immediateBackoff !== null)) {
    return {
      synced: 0,
      notModified: 0,
      killSwitched: 0,
      reScanEnqueued: 0,
      backoffSeconds: immediateBackoff ?? DEFAULT_BACKOFF_SECONDS,
    };
  }
  if (!res.ok) {
    throw new Error(`github_graphql_http_${res.status}`);
  }

  const payload = await readResponseJsonBounded<GraphqlBatchResponse>(res, 1024 * 1024);
  const data = payload.data ?? {};
  const statements: D1PreparedStatement[] = [];
  const killSwitchIds: Array<{
    id: string;
    slug: string;
    repoFullName: string;
    reason: string;
    summary: string;
  }> = [];
  const reScanIds: string[] = [];
  let synced = 0;

  for (const { alias, swarm } of indexMap) {
    const node = data[alias];
    if (!node) {
      // Missing or inaccessible repository triggers kill-switch for active listings.
      if (swarm.status !== "paused" && swarm.status !== "removed" && swarm.status !== "quarantined") {
        killSwitchIds.push({
          id: swarm.id,
          slug: swarm.slug,
          repoFullName: swarm.repo_full_name,
          reason: "repo_missing_or_inaccessible",
          summary: "Repository is missing or inaccessible; listing paused automatically.",
        });
      }
      continue;
    }

    const stars = typeof node.stargazerCount === "number" ? Math.max(0, node.stargazerCount) : swarm.github_stars;
    const headSha = node.defaultBranchRef?.target?.oid ?? null;
    const yamlText = node.hubYaml?.text ?? null;

    if (node.isArchived === true || node.isFork === true || yamlText === null) {
      if (swarm.status !== "paused" && swarm.status !== "removed" && swarm.status !== "quarantined") {
        const reason =
          node.isArchived === true
            ? "repo_archived"
            : node.isFork === true
              ? "repo_became_fork"
              : "missing_hub_yaml";
        killSwitchIds.push({
          id: swarm.id,
          slug: swarm.slug,
          repoFullName: swarm.repo_full_name,
          reason,
          summary: `Listing paused automatically (${reason}).`,
        });
      }
      statements.push(
        env.DB.prepare("UPDATE swarms SET github_stars = ?, synced_at = ?, updated_at = ? WHERE id = ?").bind(
          stars,
          nowMs,
          nowMs,
          swarm.id,
        ),
      );
      continue;
    }

    let manifest: ReturnType<typeof parseHubYaml>;
    try {
      manifest = parseHubYaml(yamlText);
    } catch (err) {
      if (err instanceof MicroSwarmMetaError) {
        console.warn(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "warn",
            event: "sync_manifest_meta_rejected",
            swarm_id: swarm.id,
            code: err.code,
            error: err.message,
          }),
        );
        statements.push(
          env.DB.prepare("UPDATE swarms SET github_stars = ?, synced_at = ?, updated_at = ? WHERE id = ?").bind(
            stars,
            nowMs,
            nowMs,
            swarm.id,
          ),
        );
        continue;
      }
      throw err;
    }
    if (!manifest.hub_opt_in) {
      if (swarm.status !== "paused" && swarm.status !== "removed" && swarm.status !== "quarantined") {
        killSwitchIds.push({
          id: swarm.id,
          slug: swarm.slug,
          repoFullName: swarm.repo_full_name,
          reason: "hub_opt_in_false",
          summary: "Maintainer flipped hub_opt_in: false; listing hidden immediately.",
        });
      }
      statements.push(
        env.DB.prepare("UPDATE swarms SET github_stars = ?, synced_at = ?, updated_at = ? WHERE id = ?").bind(
          stars,
          nowMs,
          nowMs,
          swarm.id,
        ),
      );
      continue;
    }

    const topologyPreset = manifest.topology_preset ?? null;
    const rubricJson = manifest.micro_swarm_rubric
      ? JSON.stringify(manifest.micro_swarm_rubric)
      : null;
    statements.push(
      env.DB.prepare(
        "UPDATE swarms SET github_stars = ?, topology_preset = ?, micro_swarm_rubric_json = ?, synced_at = ?, updated_at = ? WHERE id = ?",
      ).bind(
        stars,
        topologyPreset,
        rubricJson,
        nowMs,
        nowMs,
        swarm.id,
      ),
    );
    synced += 1;

    if (headSha !== null && swarm.verified_scan_sha !== null && headSha !== swarm.verified_scan_sha) {
      reScanIds.push(swarm.id);
    }
  }

  if (statements.length > 0) {
    await env.DB.batch(statements);
  }

  for (const ks of killSwitchIds) {
    await applyKillSwitch(env.DB, ks.id, {
      actorUserId: null,
      actorType: "system",
      reason: ks.reason,
      publicSummary: ks.summary,
      nowMs,
      ...(env.HUB_ORIGIN ? { cacheEnv: { HUB_ORIGIN: env.HUB_ORIGIN } } : {}),
      slug: ks.slug,
      repoFullName: ks.repoFullName,
    });
  }

  for (const swarmId of reScanIds) {
    await env.HUB_SYNC_QUEUE.send({
      kind: "moderate_listing",
      swarm_id: swarmId,
      enqueued_at: nowMs,
    });
  }

  return {
    synced,
    notModified: 0,
    killSwitched: killSwitchIds.length,
    reScanEnqueued: reScanIds.length,
    backoffSeconds: immediateBackoff,
  };
}

/**
 * Cron-triggered 50-repo batched GitHub GraphQL sync.
 * Enforces `hub_opt_in: false` kill-switch, updates star counts / `synced_at`,
 * and enqueues Layer A/B re-scans when default-branch HEAD SHA drifts from `verified_scan_sha`.
 */
export async function runScheduledRepoSync(
  env: SyncEnv,
  options?: QueueSyncOptions,
): Promise<ScheduledSyncResult> {
  const rowsRes = await env.DB.prepare(
    `SELECT id, slug, repo_full_name, default_branch, status,
            github_etag, verified_scan_sha, github_stars, synced_at
     FROM swarms
     WHERE status IN ('active', 'judging', 'provisional', 'paused', 'needs_host')
       AND repo_full_name IS NOT NULL
     ORDER BY COALESCE(synced_at, 0) ASC
     LIMIT ?`,
  )
    .bind(GRAPHQL_BATCH_SIZE)
    .all<SyncSwarmRow>();

  return syncSwarmBatchGraphql(rowsRes.results, env, options);
}

/**
 * Keyset-paged background queue fan-out for up to `maxRepos` (default 500) stale
 * repositories per cron tick, enqueuing 50-repo `sync_repo_batch` messages onto
 * `HUB_SYNC_QUEUE`.
 */
export async function runPagedRepoSyncFanout(
  env: Pick<Env, "DB" | "HUB_SYNC_QUEUE">,
  options?: { maxRepos?: number; pageSize?: number; nowMs?: number },
): Promise<PagedSyncFanoutResult> {
  const nowMs = options?.nowMs ?? Date.now();
  const maxRepos = Math.max(
    1,
    Math.min(2_000, Math.floor(options?.maxRepos ?? SYNC_FANOUT_MAX_REPOS_PER_TICK)),
  );
  const pageSize = Math.max(
    1,
    Math.min(200, Math.floor(options?.pageSize ?? SYNC_FANOUT_PAGE_SIZE)),
  );

  const collectedIds: string[] = [];
  let cursorSyncTs = -1;
  let cursorId = "";

  while (collectedIds.length < maxRepos) {
    const remaining = maxRepos - collectedIds.length;
    const limit = Math.min(pageSize, remaining);
    const pageRes = await env.DB.prepare(
      `SELECT id, COALESCE(synced_at, 0) AS sync_ts
       FROM swarms
       WHERE status IN ('active', 'judging', 'provisional', 'paused', 'needs_host')
         AND repo_full_name IS NOT NULL
         AND (
           COALESCE(synced_at, 0) > ?
           OR (COALESCE(synced_at, 0) = ? AND id > ?)
         )
       ORDER BY COALESCE(synced_at, 0) ASC, id ASC
       LIMIT ?`,
    )
      .bind(cursorSyncTs, cursorSyncTs, cursorId, limit)
      .all<{ id: string; sync_ts: number }>();

    const rows = pageRes.results ?? [];
    if (rows.length === 0) break;

    for (const row of rows) {
      collectedIds.push(row.id);
    }
    const last = rows[rows.length - 1];
    if (!last || rows.length < limit) break;
    cursorSyncTs = Number(last.sync_ts ?? 0);
    cursorId = last.id;
  }

  let batchesEnqueued = 0;
  for (let i = 0; i < collectedIds.length; i += GRAPHQL_BATCH_SIZE) {
    const chunk = collectedIds.slice(i, i + GRAPHQL_BATCH_SIZE);
    if (chunk.length === 0) continue;
    await env.HUB_SYNC_QUEUE.send({
      kind: "sync_repo_batch",
      swarm_ids: chunk,
      enqueued_at: nowMs,
    });
    batchesEnqueued += 1;
  }

  return {
    scanned: collectedIds.length,
    batchesEnqueued,
    swarmIdsEnqueued: collectedIds.length,
  };
}

export interface SingleRestSyncResult {
  action: "ack" | "retry";
  notModified?: boolean;
  killSwitched?: boolean;
  reScanned?: boolean;
  delaySeconds?: number;
}

/**
 * Sync a single repository via conditional REST `If-None-Match` (`304 Not Modified` = 0 quota),
 * checking quota headers (<10% backoff), `hub_opt_in: false` kill-switch, and scan drift.
 */
export async function syncSingleRepoRest(
  swarmId: string,
  env: Pick<
    Env,
    | "DB"
    | "HUB_ENV"
    | "HUB_ALLOW_PRIVATE_REPOS"
    | "HUB_ALLOWED_ORGS"
    | "HUB_SYNC_QUEUE"
    | "GITHUB_APP_ID"
    | "GITHUB_APP_PRIVATE_KEY"
    | "GITHUB_SYNC_TOKEN"
  > & { HUB_ORIGIN?: string },
  options?: QueueSyncOptions,
): Promise<SingleRestSyncResult> {
  const nowMs = options?.nowMs ?? Date.now();
  const swarm = await env.DB.prepare(
    `SELECT id, slug, repo_full_name, default_branch, status,
            github_etag, verified_scan_sha, github_stars, synced_at
     FROM swarms
     WHERE id = ?`,
  )
    .bind(swarmId)
    .first<SyncSwarmRow>();

  if (!swarm || !swarm.repo_full_name) {
    return { action: "ack" };
  }
  const parsed = splitOwnerRepo(swarm.repo_full_name);
  if (!parsed) {
    return { action: "ack" };
  }

  const headers = new Headers({
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  });
  const resolvedToken = await resolveSyncGitHubToken(env, {
    explicitToken: options?.githubToken,
    repoFullName: swarm.repo_full_name,
    nowMs,
  });
  if (resolvedToken.length > 0) {
    headers.set("Authorization", `Bearer ${resolvedToken}`);
  }
  if (swarm.github_etag && swarm.github_etag.trim().length > 0) {
    headers.set("If-None-Match", swarm.github_etag.trim());
  }

  const branch = sanitizeBranchForGraphqlExpression(swarm.default_branch);
  const contentUrl = `${GITHUB_API_BASE}/repos/${parsed.owner}/${parsed.repo}/contents/cns/hub.yaml?ref=${encodeURIComponent(branch)}`;
  const res = await hubFetch(contentUrl, { method: "GET", headers }, env, { maxBytes: 64 * 1024 });

  const backoff = computeQuotaBackoffSeconds(res.headers, res.status, nowMs);
  if (res.status === 429 || (res.status === 403 && backoff !== null)) {
    return { action: "retry", delaySeconds: backoff ?? DEFAULT_BACKOFF_SECONDS };
  }

  if (res.status === 304) {
    await env.DB.prepare("UPDATE swarms SET synced_at = ? WHERE id = ?")
      .bind(nowMs, swarm.id)
      .run();
    return { action: "ack", notModified: true };
  }

  if (res.status === 404) {
    await applyKillSwitch(env.DB, swarm.id, {
      actorUserId: null,
      actorType: "system",
      reason: "missing_hub_yaml",
      publicSummary: "cns/hub.yaml removed from default branch; listing hidden immediately.",
      nowMs,
      ...(env.HUB_ORIGIN ? { cacheEnv: { HUB_ORIGIN: env.HUB_ORIGIN } } : {}),
      slug: swarm.slug,
      repoFullName: swarm.repo_full_name,
    });
    return { action: "ack", killSwitched: true };
  }

  const manifestOpts: Parameters<typeof verifyRepoManifest>[3] = {
    expectedDefaultBranch: branch,
  };
  if (resolvedToken.length > 0) manifestOpts.githubToken = resolvedToken;
  const manifestCheck = await verifyRepoManifest(parsed.owner, parsed.repo, env, manifestOpts);

  if (manifestCheck.killSwitch) {
    await applyKillSwitch(env.DB, swarm.id, {
      actorUserId: null,
      actorType: "system",
      reason: manifestCheck.reason ?? "hub_opt_in_false",
      publicSummary: "Maintainer disabled hub_opt_in; listing hidden immediately.",
      nowMs,
      ...(env.HUB_ORIGIN ? { cacheEnv: { HUB_ORIGIN: env.HUB_ORIGIN } } : {}),
      slug: swarm.slug,
      repoFullName: swarm.repo_full_name,
    });
    return { action: "ack", killSwitched: true };
  }

  if (manifestCheck.ok) {
    const newEtag = res.headers.get("ETag") ?? manifestCheck.etag ?? swarm.github_etag;
    const stars = manifestCheck.stars ?? swarm.github_stars;
    const topologyPreset = manifestCheck.manifest?.topology_preset ?? null;
    const rubricJson = manifestCheck.manifest?.micro_swarm_rubric
      ? JSON.stringify(manifestCheck.manifest.micro_swarm_rubric)
      : null;
    await env.DB.prepare(
      "UPDATE swarms SET github_etag = ?, github_stars = ?, topology_preset = ?, micro_swarm_rubric_json = ?, synced_at = ?, updated_at = ? WHERE id = ?",
    )
      .bind(newEtag, stars, topologyPreset, rubricJson, nowMs, nowMs, swarm.id)
      .run();
  }

  return { action: "ack" };
}

/**
 * Pure queue message processor (returns ack/retry decision for easy testing).
 */
export async function processSyncQueueBody(
  body: HubQueueMessage,
  env: Env,
  options?: QueueSyncOptions,
): Promise<SingleRestSyncResult> {
  const nowMs = options?.nowMs ?? Date.now();

  if (body.kind === "github_sync") {
    if (body.swarm_id) {
      return syncSingleRepoRest(body.swarm_id, env, options);
    }
    const batchResult = await runScheduledRepoSync(env, options);
    if (batchResult.synced === 0 && batchResult.killSwitched === 0 && batchResult.backoffSeconds !== null) {
      return { action: "retry", delaySeconds: batchResult.backoffSeconds };
    }
    return { action: "ack" };
  }

  if (body.kind === "sync_repo_batch") {
    const rawIds = Array.isArray(body.swarm_ids) ? body.swarm_ids : [];
    const ids: string[] = [];
    for (const item of rawIds) {
      if (typeof item === "string" && item.trim().length > 0 && ids.length < GRAPHQL_BATCH_SIZE) {
        const trimmed = item.trim();
        if (!ids.includes(trimmed)) ids.push(trimmed);
      }
    }
    if (ids.length === 0) {
      return { action: "ack" };
    }
    const rowsRes = await env.DB.prepare(
      `SELECT id, slug, repo_full_name, default_branch, status,
              github_etag, verified_scan_sha, github_stars, synced_at
       FROM swarms
       WHERE id IN (SELECT value FROM json_each(?))
         AND repo_full_name IS NOT NULL`,
    )
      .bind(JSON.stringify(ids))
      .all<SyncSwarmRow>();
    const batchResult = await syncSwarmBatchGraphql(rowsRes.results ?? [], env, options);
    if (batchResult.synced === 0 && batchResult.killSwitched === 0 && batchResult.backoffSeconds !== null) {
      return { action: "retry", delaySeconds: batchResult.backoffSeconds };
    }
    return { action: "ack" };
  }

  if (body.kind === "coalesce_counters") {
    const coalesceOpts: { entityId?: string; nowMs?: number } = { nowMs };
    if (body.swarm_id) coalesceOpts.entityId = body.swarm_id;
    await coalesceCounterShards(env.DB, coalesceOpts);
    return { action: "ack" };
  }

  if (body.kind === "refresh_rollups") {
    await refreshAllRollups(env.DB, nowMs);
    return { action: "ack" };
  }

  if (body.kind === "graduate_submission" && body.submission_id) {
    await finalizeGraduatedSubmission(env, body.submission_id, nowMs);
    return { action: "ack" };
  }

  if (body.kind === "retry_layer_b" && body.swarm_id) {
    await retryLayerBModeration(env, body.swarm_id, body.attempt ?? 1, nowMs);
    return { action: "ack" };
  }

  if (body.kind === "moderate_listing" && body.swarm_id) {
    const swarm = await env.DB.prepare(
      "SELECT id, slug, repo_full_name, default_branch, title, summary, status FROM swarms WHERE id = ?",
    )
      .bind(body.swarm_id)
      .first<{
        id: string;
        slug: string;
        repo_full_name: string | null;
        default_branch: string;
        title: string;
        summary: string;
        status: string;
      }>();

    if (!swarm || !swarm.repo_full_name) {
      return { action: "ack" };
    }
    const parsed = splitOwnerRepo(swarm.repo_full_name);
    if (!parsed) {
      return { action: "ack" };
    }

    const resolvedToken = await resolveSyncGitHubToken(env, {
      explicitToken: options?.githubToken,
      repoFullName: swarm.repo_full_name,
      nowMs,
    });

    const manifestOpts: Parameters<typeof verifyRepoManifest>[3] = {
      expectedDefaultBranch: swarm.default_branch,
    };
    if (resolvedToken.length > 0) manifestOpts.githubToken = resolvedToken;
    const manifestCheck = await verifyRepoManifest(parsed.owner, parsed.repo, env, manifestOpts);
    if (manifestCheck.killSwitch) {
      await applyKillSwitch(env.DB, swarm.id, {
        actorUserId: null,
        actorType: "system",
        reason: manifestCheck.reason ?? "hub_opt_in_false",
        publicSummary: "Maintainer disabled hub_opt_in or removed manifest; listing hidden immediately.",
        nowMs,
        cacheEnv: env,
        slug: swarm.slug,
        repoFullName: swarm.repo_full_name,
      });
      return { action: "ack", killSwitched: true };
    }

    if (!manifestCheck.ok || !manifestCheck.manifest) {
      console.warn(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "warn",
          event: "moderate_listing_manifest_invalid",
          swarm_id: swarm.id,
          reason: manifestCheck.reason ?? "manifest_verification_failed",
        }),
      );
      return { action: "ack" };
    }

    const scanOpts: Parameters<typeof scanRepositoryLayerA>[4] = {};
    if (resolvedToken.length > 0) scanOpts.githubToken = resolvedToken;
    const layerA = await scanRepositoryLayerA(parsed.owner, parsed.repo, swarm.default_branch, env, scanOpts);
    const modClassifierInput: Parameters<typeof runLayerBClassifier>[1] = {
      title: swarm.title,
      summary: swarm.summary,
      repoFullName: swarm.repo_full_name,
    };
    const manifestCriteria = manifestCheck.manifest.micro_swarm_rubric?.criteria;
    if (manifestCriteria && manifestCriteria.length > 0) {
      modClassifierInput.rubricCriteria = manifestCriteria;
    }
    const layerB = await runLayerBClassifier(env, modClassifierInput);
    if (layerA.passed && layerB.transientError) {
      await enqueueLayerBRetry(env, swarm.id, 0, nowMs);
      return { action: "ack", reScanned: true };
    }
    await persistModerationVerdict(env.DB, swarm.id, layerA, layerB, nowMs);

    if (!layerA.passed) {
      await env.DB.prepare(
        "UPDATE swarms SET status = 'quarantined', verified_scan_sha = NULL, updated_at = ? WHERE id = ?",
      )
        .bind(nowMs, swarm.id)
        .run();
      await purgeHubEdgeCache(env, {
        swarmId: swarm.id,
        slug: swarm.slug,
        repoFullName: swarm.repo_full_name,
      });
      await invalidateRollupWatermarks(env.DB);
    } else if (layerB.verdict === "PASS") {
      const topologyPreset = manifestCheck.manifest.topology_preset ?? null;
      const rubricJson = manifestCheck.manifest.micro_swarm_rubric
        ? JSON.stringify(manifestCheck.manifest.micro_swarm_rubric)
        : null;
      await env.DB.prepare(
        "UPDATE swarms SET verified_scan_sha = ?, topology_preset = ?, micro_swarm_rubric_json = ?, updated_at = ? WHERE id = ?",
      )
        .bind(layerA.scannedSha, topologyPreset, rubricJson, nowMs, swarm.id)
        .run();
      await purgeHubEdgeCache(env, {
        swarmId: swarm.id,
        slug: swarm.slug,
        repoFullName: swarm.repo_full_name,
      });
      await invalidateRollupWatermarks(env.DB);
    } else {
      await env.DB.prepare(
        "UPDATE swarms SET status = 'moderating', verified_scan_sha = NULL, updated_at = ? WHERE id = ?",
      )
        .bind(nowMs, swarm.id)
        .run();
      await purgeHubEdgeCache(env, {
        swarmId: swarm.id,
        slug: swarm.slug,
        repoFullName: swarm.repo_full_name,
      });
      await invalidateRollupWatermarks(env.DB);
    }
    return { action: "ack", reScanned: true };
  }

  return { action: "ack" };
}

/**
 * Queue consumer entrypoint for `github_sync` and `moderate_listing` messages.
 */
export async function handleSyncQueueMessage(
  message: Message<HubQueueMessage>,
  env: Env,
  options?: QueueSyncOptions,
): Promise<void> {
  const result = await processSyncQueueBody(message.body, env, options);
  if (result.action === "retry") {
    message.retry({ delaySeconds: result.delaySeconds ?? DEFAULT_BACKOFF_SECONDS });
    return;
  }
  message.ack();
}
