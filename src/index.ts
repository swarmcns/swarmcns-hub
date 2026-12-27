// SPDX-License-Identifier: Apache-2.0

import { resvgWasmModule } from "@cf-wasm/resvg/workerd";
import {
  checkDatabaseHealth,
  DAILY_PURGE_BATCH_LIMIT,
  DEFAULT_PURGE_BATCH_LIMIT,
  purgeExpiredOperationalRows,
  recordCronRun,
  type PurgeExpiredRowsResult,
} from "./db/client";
import {
  applySecurityHeaders,
  checkStagingGate,
  generateCspNonce,
  handleAuthLogout,
  handleAuthMe,
  handleGitHubOAuthCallback,
  handleGitHubOAuthStart,
  jsonWithHeaders,
} from "./lib/auth";
import { buildPublicRuntimeStatus, checkAndTripBacklogCircuitBreaker } from "./lib/adminControl";
import { compileWeeklyDigestBroadcast, reclaimExpiredBroadcastLeases } from "./lib/broadcasts";
import { coalesceCounterShards } from "./lib/counters";
import { runHorizonWatcherCron } from "./lib/horizon";
import { runProvisionalGraduationCron } from "./lib/provisional";
import { refreshAllRollups } from "./lib/rollups";
import { runBiweeklyRotationCron, runHeroHealthGuard } from "./lib/rotation";
import { handleAdminRoute } from "./routes/admin";
import {
  handlePostAttestation,
  handlePostBatchAttestation,
} from "./routes/attestations";
import {
  handleGetFederatedQuorum,
  handlePostFederatedAttestation,
} from "./lib/federatedQuorum";
import { handleBroadcastsRoute } from "./routes/broadcasts";
import { handleChallengesRoute } from "./routes/challenges";
import { handleLeaderboardRoute } from "./routes/leaderboards";
import { handleGetReplay, handleMediaRequest, isMediaRoute } from "./routes/media";
import { handleGetStatus } from "./routes/status";
import { handleSwarmsRoute } from "./routes/swarms";
import { handleUsersRoute } from "./routes/users";
import { handleGitHubWebhook } from "./routes/webhooks";
import { configureResvgWasm, processRenderOgQueueJob } from "./lib/ogRenderer";
import { handleSyncQueueMessage, runPagedRepoSyncFanout } from "./lib/sync";
import { handleOgRewriteRequest, isOgRewritePath } from "./lib/ogRewriter";
import { evaluateAndDispatchBudgetAlerts } from "./lib/spendGuard";
import { HUB_VERSION } from "./version";
import type { Env, HealthResponse, HubQueueMessage } from "./types";

function logEvent(level: "info" | "error", event: string, detail: Record<string, unknown>): void {
  const payload = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    event,
    ...detail,
  });
  if (level === "error") {
    console.error(payload);
  } else {
    console.log(payload);
  }
}

async function handleAuthRequest(request: Request, env: Env, pathname: string): Promise<Response> {
  if (pathname === "/auth/github/start") {
    return handleGitHubOAuthStart(request, env);
  }
  if (pathname === "/auth/github/callback") {
    return handleGitHubOAuthCallback(request, env);
  }
  if (pathname === "/auth/logout") {
    return handleAuthLogout(request, env);
  }
  if (pathname === "/auth/me") {
    return handleAuthMe(request, env);
  }
  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}

async function handleApiRequest(request: Request, env: Env, pathname: string): Promise<Response> {
  if (pathname === "/api/v1/webhooks/github") {
    return handleGitHubWebhook(request, env);
  }

  if (pathname === "/api/v1/attestations") {
    return handlePostAttestation(request, env);
  }

  if (pathname === "/api/v1/attestations/batch") {
    return handlePostBatchAttestation(request, env);
  }

  if (pathname === "/api/v1/attestations/federated") {
    return handlePostFederatedAttestation(request, env);
  }

  if (pathname.startsWith("/api/v1/attestations/federated/")) {
    const rawDigest = pathname.slice("/api/v1/attestations/federated/".length);
    return handleGetFederatedQuorum(request, env, rawDigest);
  }

  if (pathname.startsWith("/api/v1/replays/")) {
    const rawId = pathname.slice("/api/v1/replays/".length);
    return handleGetReplay(request, env, rawId);
  }

  if (pathname.startsWith("/api/v1/admin/")) {
    const res = await handleAdminRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (pathname === "/api/v1/broadcasts" || pathname.startsWith("/api/v1/broadcasts/")) {
    const res = await handleBroadcastsRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (
    (pathname.startsWith("/api/v1/submissions/") && pathname.endsWith("/challenges")) ||
    (pathname.startsWith("/api/v1/swarms/") && pathname.endsWith("/external-claims"))
  ) {
    const res = await handleChallengesRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (
    pathname.startsWith("/api/v1/leaderboards") ||
    pathname.startsWith("/api/v1/highlights") ||
    (pathname.startsWith("/api/v1/swarms/") && pathname.endsWith("/pairwise-votes"))
  ) {
    const res = await handleLeaderboardRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (pathname === "/api/v1/swarms" || pathname.startsWith("/api/v1/swarms/")) {
    const res = await handleSwarmsRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (pathname.startsWith("/api/v1/users/")) {
    const res = await handleUsersRoute(request, env, pathname);
    if (res) {
      return res;
    }
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  if (pathname === "/api/v1/status") {
    return handleGetStatus(request, env);
  }

  if (pathname === "/api/v1/health") {
    const nowMs = Date.now();
    try {
      await checkDatabaseHealth(env.DB);
      const body: HealthResponse = {
        ok: true,
        service: "swarmcns-hub",
        version: HUB_VERSION,
        env: env.HUB_ENV,
        db: "ok",
        timestamp_ms: nowMs,
      };
      return jsonWithHeaders(body, 200);
    } catch (err) {
      const message = err instanceof Error ? err.message : "unknown_database_error";
      logEvent("error", "health_check_failed", { env: env.HUB_ENV, error: message });
      const body: HealthResponse = {
        ok: false,
        service: "swarmcns-hub",
        version: HUB_VERSION,
        env: env.HUB_ENV,
        db: "error",
        timestamp_ms: nowMs,
        error: message,
      };
      return jsonWithHeaders(body, 503);
    }
  }

  if (pathname === "/api/v1/runtime-status") {
    try {
      const status = await buildPublicRuntimeStatus(env);
      return jsonWithHeaders(status, 200, "public, max-age=15, stale-while-revalidate=30");
    } catch (err) {
      const message = err instanceof Error ? err.message : "runtime_status_unavailable";
      logEvent("error", "runtime_status_failed", { env: env.HUB_ENV, error: message });
      return jsonWithHeaders({ ok: false, error: "runtime_status_unavailable", detail: message }, 503);
    }
  }

  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}

const KNOWN_QUEUE_KINDS = new Set<HubQueueMessage["kind"]>([
  "github_sync",
  "sync_repo_batch",
  "moderate_listing",
  "retry_layer_b",
  "coalesce_counters",
  "refresh_rollups",
  "graduate_submission",
  "render_og_png",
  "duel_finalize",
  "horizon_check",
]);

const SYNC_QUEUE_KINDS = new Set<HubQueueMessage["kind"]>([
  "github_sync",
  "sync_repo_batch",
  "moderate_listing",
  "retry_layer_b",
  "coalesce_counters",
  "refresh_rollups",
  "graduate_submission",
]);

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const gateBlock = await checkStagingGate(request, env, url.pathname);
    if (gateBlock) {
      return gateBlock;
    }

    if (url.pathname.startsWith("/auth/")) {
      return handleAuthRequest(request, env, url.pathname);
    }
    if (url.pathname.startsWith("/api/")) {
      return handleApiRequest(request, env, url.pathname);
    }

    if (isMediaRoute(url.pathname)) {
      return handleMediaRequest(request, env, url);
    }

    if (isOgRewritePath(url.pathname) && (request.method === "GET" || request.method === "HEAD")) {
      return handleOgRewriteRequest(request, env, url);
    }

    const assetRes = await env.ASSETS.fetch(request);
    const contentType = assetRes.headers.get("Content-Type") ?? "";
    if (contentType.toLowerCase().includes("text/html")) {
      const nonce = generateCspNonce();
      const headers = applySecurityHeaders(new Headers(assetRes.headers), nonce);
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) {
        headers.set("Cache-Control", "no-store");
        headers.set("Pragma", "no-cache");
        headers.set("X-Robots-Tag", "noindex, nofollow");
      }
      return new Response(assetRes.body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers,
      });
    }
    return assetRes;
  },

  async queue(batch: MessageBatch<HubQueueMessage>, env: Env): Promise<void> {
    for (const message of batch.messages) {
      const body = message.body;
      if (!body || typeof body !== "object" || !KNOWN_QUEUE_KINDS.has(body.kind)) {
        logEvent("error", "queue_unknown_message_kind", {
          env: env.HUB_ENV,
          queue: batch.queue,
          id: message.id,
        });
        message.ack();
        continue;
      }
      if (SYNC_QUEUE_KINDS.has(body.kind)) {
        try {
          await handleSyncQueueMessage(message, env);
        } catch (err) {
          const error = err instanceof Error ? err.message : "sync_queue_failed";
          logEvent("error", "queue_sync_message_failed", {
            env: env.HUB_ENV,
            queue: batch.queue,
            id: message.id,
            kind: body.kind,
            error,
          });
          message.retry({ delaySeconds: 30 });
        }
        continue;
      }
      if (body.kind === "render_og_png") {
        const notableResultId = body.notable_result_id?.trim() ?? "";
        if (!notableResultId) {
          logEvent("error", "queue_render_og_missing_id", {
            env: env.HUB_ENV,
            queue: batch.queue,
            id: message.id,
          });
          message.ack();
          continue;
        }
        try {
          await configureResvgWasm(resvgWasmModule);
          const result = await processRenderOgQueueJob(env, notableResultId);
          logEvent(result.ok ? "info" : "error", "queue_render_og_completed", {
            env: env.HUB_ENV,
            queue: batch.queue,
            id: message.id,
            notable_result_id: notableResultId,
            ok: result.ok,
            skipped_reason: result.skippedReason ?? null,
            key: result.key ?? null,
            bytes: result.bytes ?? null,
          });
          message.ack();
        } catch (err) {
          const error = err instanceof Error ? err.message : "render_og_failed";
          logEvent("error", "queue_render_og_failed", {
            env: env.HUB_ENV,
            queue: batch.queue,
            id: message.id,
            notable_result_id: notableResultId,
            error,
          });
          message.retry({ delaySeconds: 30 });
        }
        continue;
      }
      logEvent("info", "queue_message_received", {
        env: env.HUB_ENV,
        queue: batch.queue,
        id: message.id,
        kind: body.kind,
      });
      message.ack();
    }
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const startedAtMs = Date.now();
    const jobName = `cron:${controller.cron}`;
    const task = (async () => {
      try {
        await checkDatabaseHealth(env.DB);
        let purgeSummary: PurgeExpiredRowsResult | null = null;
        if (controller.cron === "*/15 * * * *") {
          purgeSummary = await purgeExpiredOperationalRows(env.DB, startedAtMs, {
            batchLimit: DEFAULT_PURGE_BATCH_LIMIT,
          });
          await coalesceCounterShards(env.DB, { nowMs: startedAtMs });
          await runPagedRepoSyncFanout(env, { nowMs: startedAtMs });
          await runProvisionalGraduationCron(env, startedAtMs);
          await refreshAllRollups(env.DB, startedAtMs);
          await reclaimExpiredBroadcastLeases(env);
          await runHeroHealthGuard(env);
          await checkAndTripBacklogCircuitBreaker(env);
          await evaluateAndDispatchBudgetAlerts(env, startedAtMs);
        } else if (controller.cron === "0 3 * * *") {
          purgeSummary = await purgeExpiredOperationalRows(env.DB, startedAtMs, {
            batchLimit: DAILY_PURGE_BATCH_LIMIT,
          });
          await runHorizonWatcherCron(env);
          await compileWeeklyDigestBroadcast(env);
          await runBiweeklyRotationCron(env);
        }
        await recordCronRun(env.DB, {
          jobName,
          startedAtMs,
          status: "ok",
          durationMs: Math.max(0, Date.now() - startedAtMs),
        });
        logEvent("info", "cron_completed", {
          env: env.HUB_ENV,
          cron: controller.cron,
          scheduled_time: controller.scheduledTime,
          ...(purgeSummary ?? {}),
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : "cron_failed";
        logEvent("error", "cron_failed", {
          env: env.HUB_ENV,
          cron: controller.cron,
          error: message,
        });
        await recordCronRun(env.DB, {
          jobName,
          startedAtMs,
          status: "error",
          durationMs: Math.max(0, Date.now() - startedAtMs),
          errorMessage: message,
        });
      }
    })();
    ctx.waitUntil(task);
  },
} satisfies ExportedHandler<Env, HubQueueMessage>;
