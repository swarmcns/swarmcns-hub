// SPDX-License-Identifier: Apache-2.0
/**
 * GitHub App Webhook receiver (`POST /api/v1/webhooks/github`).
 *
 * Security & operational invariants:
 *   - Bounded body read (256 KiB cap) before HMAC verification.
 *   - Fails loudly with 503 if `GITHUB_WEBHOOK_SECRET` is unconfigured.
 *   - Verifies `X-Hub-Signature-256` (`sha256=<hex>`) using constant-time HMAC-SHA256.
 *   - Atomic replay defense via `webhook_deliveries` (`gh:<X-GitHub-Delivery>`).
 *   - Instant `hub_opt_in: false` / removed manifest kill-switch + edge SWR cache purge.
 *   - Enqueues `moderate_listing` when default-branch HEAD SHA drifts from `verified_scan_sha`.
 */

import { jsonWithHeaders } from "../lib/auth";
import { constantTimeEqual, decodeUtf8Strict, hmacSha256Hex } from "../lib/crypto";
import { getCachedGitHubAppToken } from "../lib/githubAppAuth";
import { applyKillSwitch, verifyRepoManifest } from "../lib/moderation";
import type { Env } from "../types";

export const MAX_WEBHOOK_BODY_BYTES = 256 * 1024;
export const WEBHOOK_REPLAY_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const DELIVERY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SIGNATURE_RE = /^sha256=([0-9a-f]{64})$/i;
const HEX40_SHA_RE = /^[0-9a-f]{40}$/i;
const OWNER_REPO_SEG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const HUB_YAML_PATH_LOWER = "cns/hub.yaml";

interface WebhookSwarmRow {
  id: string;
  slug: string;
  repo_full_name: string;
  default_branch: string;
  status: string;
  verified_scan_sha: string | null;
}

interface GitHubWebhookCommit {
  added?: unknown;
  modified?: unknown;
  removed?: unknown;
}

interface GitHubPushPayload {
  ref?: unknown;
  after?: unknown;
  forced?: unknown;
  zen?: unknown;
  repository?: {
    full_name?: unknown;
    default_branch?: unknown;
  } | null;
  commits?: unknown;
  head_commit?: unknown;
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

async function readBodyBytesBounded(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; error: string }> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
    const declared = Number.parseInt(contentLength.trim(), 10);
    if (declared > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large" };
    }
  }

  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel("payload_too_large");
        } catch {
          // Ignore stream cancel errors after limit check.
        }
        return { ok: false, status: 413, error: "payload_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "invalid_body" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

function listTouchesHubYaml(value: unknown): boolean {
  if (!Array.isArray(value)) return false;
  for (const item of value) {
    if (typeof item === "string" && item.trim().toLowerCase() === HUB_YAML_PATH_LOWER) {
      return true;
    }
  }
  return false;
}

function pushTouchesHubYaml(payload: GitHubPushPayload): boolean {
  if (Array.isArray(payload.commits)) {
    for (const entry of payload.commits) {
      if (!entry || typeof entry !== "object") continue;
      const c = entry as GitHubWebhookCommit;
      if (
        listTouchesHubYaml(c.added) ||
        listTouchesHubYaml(c.modified) ||
        listTouchesHubYaml(c.removed)
      ) {
        return true;
      }
    }
  }
  if (payload.head_commit && typeof payload.head_commit === "object") {
    const hc = payload.head_commit as GitHubWebhookCommit;
    if (
      listTouchesHubYaml(hc.added) ||
      listTouchesHubYaml(hc.modified) ||
      listTouchesHubYaml(hc.removed)
    ) {
      return true;
    }
  }
  return false;
}

async function resolveWebhookGitHubToken(
  env: Env,
  repoFullName: string,
  nowMs: number,
): Promise<string> {
  if (
    (env.GITHUB_APP_ID?.trim() ?? "").length > 0 &&
    (env.GITHUB_APP_PRIVATE_KEY?.trim() ?? "").length > 0
  ) {
    try {
      const minted = await getCachedGitHubAppToken(env, {
        repoFullName,
        nowMs,
        allowFallbackFirstInstallation: true,
      });
      if (minted) return minted;
    } catch (err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "webhook_github_app_token_failed",
          repo: repoFullName,
          error: err instanceof Error ? err.message : "unknown_error",
        }),
      );
    }
  }
  return env.GITHUB_SYNC_TOKEN?.trim() ?? "";
}

async function updateDeliveryStatus(
  db: D1Database,
  deliveryKey: string,
  status: string,
  httpStatus: number,
): Promise<void> {
  try {
    await db
      .prepare("UPDATE webhook_deliveries SET status = ?, http_status = ? WHERE delivery_key = ?")
      .bind(status, httpStatus, deliveryKey)
      .run();
  } catch (err) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "webhook_delivery_status_update_failed",
        delivery_key: deliveryKey,
        error: err instanceof Error ? err.message : "unknown_error",
      }),
    );
  }
}

export async function handleGitHubWebhook(
  request: Request,
  env: Env,
  nowMs: number = Date.now(),
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405, "no-store");
  }

  const webhookSecret = env.GITHUB_WEBHOOK_SECRET?.trim() ?? "";
  if (webhookSecret.length === 0) {
    return jsonWithHeaders({ ok: false, error: "webhook_secret_unconfigured" }, 503, "no-store");
  }

  const bodyRead = await readBodyBytesBounded(request, MAX_WEBHOOK_BODY_BYTES);
  if (!bodyRead.ok) {
    return jsonWithHeaders({ ok: false, error: bodyRead.error }, bodyRead.status, "no-store");
  }

  let rawBodyText: string;
  try {
    rawBodyText = decodeUtf8Strict(bodyRead.bytes);
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_utf8" }, 400, "no-store");
  }

  const sigHeader = request.headers.get("X-Hub-Signature-256")?.trim() ?? "";
  const sigMatch = SIGNATURE_RE.exec(sigHeader);
  if (!sigMatch || !sigMatch[1]) {
    return jsonWithHeaders({ ok: false, error: "invalid_signature" }, 401, "no-store");
  }

  const expectedHex = (await hmacSha256Hex(webhookSecret, rawBodyText)).toLowerCase();
  const providedHex = sigMatch[1].toLowerCase();
  if (!constantTimeEqual(expectedHex, providedHex)) {
    return jsonWithHeaders({ ok: false, error: "invalid_signature" }, 401, "no-store");
  }

  const deliveryId = request.headers.get("X-GitHub-Delivery")?.trim() ?? "";
  if (!DELIVERY_ID_RE.test(deliveryId)) {
    return jsonWithHeaders({ ok: false, error: "missing_delivery_id" }, 400, "no-store");
  }

  const eventName = request.headers.get("X-GitHub-Event")?.trim().toLowerCase() ?? "";
  if (eventName.length === 0 || eventName.length > 64) {
    return jsonWithHeaders({ ok: false, error: "missing_event_header" }, 400, "no-store");
  }

  let payload: GitHubPushPayload;
  try {
    const parsed: unknown = JSON.parse(rawBodyText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonWithHeaders({ ok: false, error: "expected_json_object" }, 400, "no-store");
    }
    payload = parsed as GitHubPushPayload;
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_json" }, 400, "no-store");
  }

  const repoFullNameRaw =
    typeof payload.repository?.full_name === "string"
      ? payload.repository.full_name.trim()
      : "";
  const repoFullName = repoFullNameRaw.length > 0 ? repoFullNameRaw.slice(0, 200) : null;
  const deliveryKey = `gh:${deliveryId}`;

  const claimRes = await env.DB.prepare(
    `INSERT OR IGNORE INTO webhook_deliveries (
       delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
     ) VALUES (?, 'github_webhook', ?, 'processing', NULL, ?, ?)`,
  )
    .bind(deliveryKey, repoFullName, nowMs, nowMs + WEBHOOK_REPLAY_TTL_MS)
    .run();

  if ((claimRes.meta?.changes ?? 0) === 0) {
    return jsonWithHeaders(
      { ok: true, duplicate: true, delivery_id: deliveryId },
      200,
      "no-store",
    );
  }

  try {
    if (eventName === "ping") {
      await updateDeliveryStatus(env.DB, deliveryKey, "ok", 200);
      return jsonWithHeaders(
        {
          ok: true,
          event: "ping",
          zen: typeof payload.zen === "string" ? payload.zen.slice(0, 200) : null,
        },
        200,
        "no-store",
      );
    }

    if (eventName !== "push") {
      await updateDeliveryStatus(env.DB, deliveryKey, "ignored", 200);
      return jsonWithHeaders(
        { ok: true, ignored: "unsupported_event", event: eventName },
        200,
        "no-store",
      );
    }

    if (!repoFullName) {
      await updateDeliveryStatus(env.DB, deliveryKey, "ignored", 200);
      return jsonWithHeaders({ ok: true, ignored: "missing_repository" }, 200, "no-store");
    }

    const parsedRepo = splitOwnerRepo(repoFullName);
    if (!parsedRepo) {
      await updateDeliveryStatus(env.DB, deliveryKey, "ignored", 200);
      return jsonWithHeaders({ ok: true, ignored: "invalid_repository" }, 200, "no-store");
    }

    const ref = typeof payload.ref === "string" ? payload.ref.trim() : "";

    const matchedRes = await env.DB.prepare(
      `SELECT id, slug, repo_full_name, default_branch, status, verified_scan_sha
       FROM swarms
       WHERE repo_full_name IS NOT NULL
         AND LOWER(repo_full_name) = LOWER(?)
         AND status != 'removed'`,
    )
      .bind(repoFullName)
      .all<WebhookSwarmRow>();

    const matched = matchedRes.results ?? [];
    if (matched.length === 0) {
      await updateDeliveryStatus(env.DB, deliveryKey, "ignored", 200);
      return jsonWithHeaders({ ok: true, ignored: "unknown_repo", repo: repoFullName }, 200, "no-store");
    }

    const defaultBranchTargets = matched.filter((swarm) => {
      const branch = swarm.default_branch.trim() || "main";
      return ref === `refs/heads/${branch}`;
    });

    if (defaultBranchTargets.length === 0) {
      await updateDeliveryStatus(env.DB, deliveryKey, "ignored", 200);
      return jsonWithHeaders(
        { ok: true, ignored: "non_default_branch", repo: repoFullName, ref },
        200,
        "no-store",
      );
    }

    const touchedHubYaml = pushTouchesHubYaml(payload);
    const commitsTruncated = Array.isArray(payload.commits) && payload.commits.length >= 20;
    const isForcedPush = payload.forced === true;
    const shouldVerifyManifest = touchedHubYaml || isForcedPush || commitsTruncated;
    const afterShaRaw = typeof payload.after === "string" ? payload.after.trim() : "";
    const afterSha = HEX40_SHA_RE.test(afterShaRaw) ? afterShaRaw.toLowerCase() : null;

    let killSwitched = 0;
    let reScanEnqueued = 0;
    let manifestChecked = false;
    const githubToken = shouldVerifyManifest
      ? await resolveWebhookGitHubToken(env, repoFullName, nowMs)
      : "";
    const manifestByBranch = new Map<string, { killSwitch: boolean; reason: string }>();

    for (const swarm of defaultBranchTargets) {
      let swarmKillSwitch = false;
      let swarmKillReason = "hub_opt_in_false";

      if (shouldVerifyManifest) {
        manifestChecked = true;
        const targetBranch = swarm.default_branch.trim() || "main";
        let cached = manifestByBranch.get(targetBranch);
        if (!cached) {
          const checkOpts: Parameters<typeof verifyRepoManifest>[3] = {
            expectedDefaultBranch: targetBranch,
          };
          if (githubToken.length > 0) {
            checkOpts.githubToken = githubToken;
          }
          const manifestCheck = await verifyRepoManifest(
            parsedRepo.owner,
            parsedRepo.repo,
            env,
            checkOpts,
          );
          cached = {
            killSwitch: Boolean(manifestCheck.killSwitch),
            reason: manifestCheck.reason ?? "hub_opt_in_false",
          };
          manifestByBranch.set(targetBranch, cached);
        }
        swarmKillSwitch = cached.killSwitch;
        swarmKillReason = cached.reason;
      }

      if (swarmKillSwitch) {
        if (swarm.status !== "paused" && swarm.status !== "removed" && swarm.status !== "quarantined") {
          await applyKillSwitch(env.DB, swarm.id, {
            actorUserId: null,
            actorType: "system",
            reason: swarmKillReason,
            publicSummary: "Maintainer removed cns/hub.yaml or flipped hub_opt_in: false; listing hidden immediately.",
            nowMs,
            cacheEnv: env,
            slug: swarm.slug,
            repoFullName: swarm.repo_full_name,
          });
          killSwitched += 1;
        }
        continue;
      }

      if (
        afterSha !== null &&
        swarm.verified_scan_sha?.toLowerCase() !== afterSha &&
        swarm.status !== "paused" &&
        swarm.status !== "removed" &&
        swarm.status !== "quarantined"
      ) {
        if (env.HUB_SYNC_QUEUE && typeof env.HUB_SYNC_QUEUE.send === "function") {
          await env.HUB_SYNC_QUEUE.send({
            kind: "moderate_listing",
            swarm_id: swarm.id,
            enqueued_at: nowMs,
          });
          reScanEnqueued += 1;
        }
      }
    }

    await updateDeliveryStatus(env.DB, deliveryKey, "ok", 200);
    return jsonWithHeaders(
      {
        ok: true,
        event: "push",
        repo: repoFullName,
        ref,
        matched: defaultBranchTargets.length,
        manifest_checked: manifestChecked,
        kill_switched: killSwitched,
        re_scan_enqueued: reScanEnqueued,
      },
      200,
      "no-store",
    );
  } catch (err) {
    try {
      await env.DB.prepare(
        "DELETE FROM webhook_deliveries WHERE delivery_key = ? AND status = 'processing'",
      )
        .bind(deliveryKey)
        .run();
    } catch {
      // Preserve original error if cleanup also fails.
    }
    throw err;
  }
}
