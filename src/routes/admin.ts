// SPDX-License-Identifier: Apache-2.0
/**
 * Authenticated Admin & Steward Control Plane HTTP router (`/api/v1/admin/*`).
 *
 * Routes:
 *   - GET  /api/v1/admin/escalations                          (`ops:read`, read-only)
 *   - GET  /api/v1/admin/pulse                                (`ops:read`)
 *   - GET  /api/v1/admin/flags                                (`ops:read`)
 *   - POST / PUT /api/v1/admin/flags/:key                     (`admin:full`)
 *   - GET  /api/v1/admin/abuse-steward-holds                  (`steward:moderate` [`moderation`] / `admin:full`)
 *   - POST /api/v1/admin/abuse-steward-holds/:swarm_id/resolve (`steward:moderate` [`moderation`] / `admin:full`)
 *   - GET  /api/v1/admin/maintenance/state                    (`ops:read`)
 *   - POST /api/v1/admin/maintenance/coalesce-and-refresh     (`admin:full`, 30s cooldown)
 *   - GET  /api/v1/admin/batch-heats                          (`ops:read`)
 *   - GET  /api/v1/admin/batch-heats/:heat_id                 (`ops:read`)
 *   - GET  /api/v1/admin/federated-quorum                     (`ops:read`, includes inactive op votes)
 *   - POST /api/v1/admin/federated-quorum/:digest/resolve     (`admin:full`, CAS, no promote bypass)
 *   - GET  /api/v1/admin/audit-log                            (`admin:full`)
 *   - GET  /api/v1/admin/stewards                             (`admin:full`)
 *   - POST /api/v1/admin/swarms/:id/moderate                  (`steward:moderate` / `admin:full`)
 *   - POST /api/v1/admin/cred/clawback                        (`admin:full`)
 *   - POST /api/v1/admin/users/:id/moderate                   (`admin:full`)
 *   - POST /api/v1/admin/provisional-challenges/:id/resolve   (`steward:moderate`)
 *   - POST /api/v1/admin/external-solutions/:id/resolve       (`steward:moderate`)
 *   - POST /api/v1/admin/bounties/:id/verify-sponsor          (`admin:full`)
 *   - POST /api/v1/admin/broadcasts/:id/decision              (`steward:moderate`)
 *   - POST /api/v1/admin/og/rerender                          (`admin:full`)
 *   - GET  /api/v1/admin/federated-operators                  (`ops:read`, masked below `admin:full`)
 *   - POST /api/v1/admin/federated-operators                  (`admin:full`)
 *   - POST /api/v1/admin/federated-operators/:id/revoke       (`admin:full`)
 */

import type { Env, HubQueueMessage } from "../types";
import { authenticateAdminRequest } from "../lib/adminAuth";
import {
  DEFAULT_ESCALATION_LIMIT,
  clawbackCred,
  decideBroadcast,
  getAdminBatchHeatDetail,
  getAdminEscalations,
  getAdminPulse,
  getMaintenanceState,
  listAbuseStewardHolds,
  listAdminAuditLog,
  listAdminBatchHeats,
  listAdminFlags,
  listAdminStewards,
  moderateSwarm,
  moderateUser,
  recordOgRerenderAudit,
  resolveAbuseStewardHold,
  resolveExternalSolution,
  resolveProvisionalChallenge,
  runManualMaintenance,
  setSystemFlag,
  validateAuditReason,
  verifySponsorBounty,
} from "../lib/adminControl";
import { jsonWithHeaders } from "../lib/auth";
import {
  listAdminFederatedQuorums,
  listFederatedOperators,
  registerFederatedOperator,
  resolveFederatedQuorumConflict,
  revokeFederatedOperator,
} from "../lib/federatedQuorum";
import { checkOgRenderVolumeCap } from "../lib/spendGuard";

const MAX_ADMIN_BODY_BYTES = 32 * 1024;

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

async function readRawBodyBounded(
  request: Request,
): Promise<{ ok: true; text: string } | { ok: false; response: Response }> {
  if (request.method === "GET" || request.method === "HEAD") {
    return { ok: true, text: "" };
  }
  const cl = request.headers.get("Content-Length");
  if (
    cl !== null &&
    /^\d+$/.test(cl.trim()) &&
    Number.parseInt(cl.trim(), 10) > MAX_ADMIN_BODY_BYTES
  ) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  let text: string;
  try {
    text = await request.text();
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_body" }, 400),
    };
  }
  if (text.length > MAX_ADMIN_BODY_BYTES) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  return { ok: true, text };
}

function parseJsonObjectText(
  rawText: string,
): { ok: true; data: Record<string, unknown> } | { ok: false; response: Response } {
  try {
    const parsed: unknown = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: jsonWithHeaders({ ok: false, error: "expected_json_object" }, 400),
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_json" }, 400),
    };
  }
}

export async function handleAdminRoute(
  request: Request,
  env: Env,
  pathname: string,
  nowMs: number = Date.now(),
): Promise<Response> {
  const prefix = "/api/v1/admin/";
  if (!pathname.startsWith(prefix)) {
    return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
  }

  const rest = pathname.slice(prefix.length).replace(/\/+$/, "");
  const segments = rest.length > 0 ? rest.split("/").map(decodeSegment) : [];

  const bodyRead = await readRawBodyBounded(request);
  if (!bodyRead.ok) return bodyRead.response;
  const rawBody = bodyRead.text;

  // 1. GET /api/v1/admin/escalations
  if (segments.length === 1 && segments[0] === "escalations") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const url = new URL(request.url);
    const sinceCursor = url.searchParams.get("since");
    const limitRaw = url.searchParams.get("limit");
    const limit =
      limitRaw && /^\d+$/.test(limitRaw)
        ? Number.parseInt(limitRaw, 10)
        : DEFAULT_ESCALATION_LIMIT;

    const feed = await getAdminEscalations(env, sinceCursor, limit, nowMs, auth.principal);
    if (!feed.ok) {
      return jsonWithHeaders({ ok: false, error: feed.error }, feed.status);
    }
    return jsonWithHeaders(feed, 200, "no-store");
  }

  // 2. GET /api/v1/admin/pulse
  if (segments.length === 1 && segments[0] === "pulse") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const pulse = await getAdminPulse(env, nowMs);
    return jsonWithHeaders(pulse, 200, "no-store");
  }

  // 3. POST /api/v1/admin/swarms/:id/moderate
  if (segments.length === 3 && segments[0] === "swarms" && segments[2] === "moderate" && segments[1]) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["moderation", "editorial"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await moderateSwarm(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 4. POST /api/v1/admin/cred/clawback
  if (segments.length === 2 && segments[0] === "cred" && segments[1] === "clawback") {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await clawbackCred(env, auth.principal, json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 5. POST /api/v1/admin/users/:id/moderate
  if (segments.length === 3 && segments[0] === "users" && segments[2] === "moderate" && segments[1]) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await moderateUser(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 6. POST /api/v1/admin/provisional-challenges/:id/resolve
  if (
    segments.length === 3 &&
    segments[0] === "provisional-challenges" &&
    segments[2] === "resolve" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["domain_lean4", "domain_empirical", "moderation"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await resolveProvisionalChallenge(
      env,
      auth.principal,
      segments[1],
      json.data,
      nowMs,
    );
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 7. POST /api/v1/admin/external-solutions/:id/resolve
  if (
    segments.length === 3 &&
    segments[0] === "external-solutions" &&
    segments[2] === "resolve" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["domain_lean4", "domain_empirical", "editorial"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await resolveExternalSolution(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 8. POST /api/v1/admin/bounties/:id/verify-sponsor
  if (
    segments.length === 3 &&
    segments[0] === "bounties" &&
    segments[2] === "verify-sponsor" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await verifySponsorBounty(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 9. POST /api/v1/admin/broadcasts/:id/decision
  if (
    segments.length === 3 &&
    segments[0] === "broadcasts" &&
    segments[2] === "decision" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["editorial", "moderation"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await decideBroadcast(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 10a. GET /api/v1/admin/flags
  if (segments.length === 1 && segments[0] === "flags") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const flagsRes = await listAdminFlags(env);
    return jsonWithHeaders(flagsRes, 200, "no-store");
  }

  // 10b. POST/PUT /api/v1/admin/flags/:key
  if (segments.length === 2 && segments[0] === "flags" && segments[1]) {
    if (request.method !== "POST" && request.method !== "PUT") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await setSystemFlag(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders(
        { ok: false, error: res.error, ...(res.detail ? { detail: res.detail } : {}) },
        res.status,
      );
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 11. POST /api/v1/admin/og/rerender — audited, chunked sendBatch re-enqueue
  if (segments.length === 2 && segments[0] === "og" && segments[1] === "rerender") {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const reasonCheck = validateAuditReason(json.data);
    if (!reasonCheck.ok) {
      return jsonWithHeaders({ ok: false, error: reasonCheck.error }, reasonCheck.status);
    }

    const rows = await env.DB.prepare(
      `SELECT id FROM notable_results ORDER BY created_at DESC LIMIT 200`,
    ).all<{ id: string }>();
    const allIds = (rows.results ?? []).map((r) => r.id);
    const ogBudget = await checkOgRenderVolumeCap(env, nowMs);
    const ids = allIds.slice(0, ogBudget.remaining);
    const skippedForCap = Math.max(0, allIds.length - ids.length);
    const ogQueue = env.HUB_OG_QUEUE ?? env.HUB_SYNC_QUEUE;
    const OG_BATCH_CHUNK_SIZE = 100;
    if (ogQueue && ids.length > 0) {
      for (let i = 0; i < ids.length; i += OG_BATCH_CHUNK_SIZE) {
        const chunk = ids.slice(i, i + OG_BATCH_CHUNK_SIZE);
        const messages: MessageSendRequest<HubQueueMessage>[] = chunk.map((id) => ({
          body: {
            kind: "render_og_png",
            notable_result_id: id,
            enqueued_at: nowMs,
          },
        }));
        if (typeof ogQueue.sendBatch === "function") {
          await ogQueue.sendBatch(messages);
        } else {
          for (const msg of messages) {
            await ogQueue.send(msg.body);
          }
        }
      }
    }
    await recordOgRerenderAudit(env, auth.principal, reasonCheck.value, ids, nowMs);
    return jsonWithHeaders(
      {
        ok: true,
        enqueued: ids.length,
        ids,
        capped: skippedForCap > 0,
        skipped_for_cap: skippedForCap,
        og_cap_24h: ogBudget.cap,
        og_used_24h: ogBudget.used_24h,
      },
      200,
      "no-store",
    );
  }

  // 12. GET / POST /api/v1/admin/federated-operators
  if (segments.length === 1 && segments[0] === "federated-operators") {
    if (request.method === "GET" || request.method === "HEAD") {
      const auth = await authenticateAdminRequest(request, env, rawBody, {
        requiredScope: "ops:read",
        nowMs,
      });
      if (!auth.ok) return auth.response;

      const res = await listFederatedOperators(env, {
        includeInternal: auth.principal.scopes.has("admin:full"),
      });
      return jsonWithHeaders(res, 200, "no-store");
    }
    if (request.method === "POST") {
      const auth = await authenticateAdminRequest(request, env, rawBody, {
        requiredScope: "admin:full",
        nowMs,
      });
      if (!auth.ok) return auth.response;

      const json = parseJsonObjectText(rawBody);
      if (!json.ok) return json.response;

      const res = await registerFederatedOperator(env, auth.principal, json.data, nowMs);
      if (!res.ok) {
        return jsonWithHeaders({ ok: false, error: res.error }, res.status);
      }
      return jsonWithHeaders(res, 201, "no-store");
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  // 13. POST /api/v1/admin/federated-operators/:id/revoke
  if (
    segments.length === 3 &&
    segments[0] === "federated-operators" &&
    segments[2] === "revoke" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await revokeFederatedOperator(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 14. GET /api/v1/admin/abuse-steward-holds
  if (segments.length === 1 && segments[0] === "abuse-steward-holds") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["moderation"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const res = await listAbuseStewardHolds(env);
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 15. POST /api/v1/admin/abuse-steward-holds/:swarm_id/resolve
  if (
    segments.length === 3 &&
    segments[0] === "abuse-steward-holds" &&
    segments[2] === "resolve" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "steward:moderate",
      requiredStewardScopes: ["moderation"],
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await resolveAbuseStewardHold(env, auth.principal, segments[1], json.data, nowMs);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 16. GET /api/v1/admin/maintenance/state
  if (segments.length === 2 && segments[0] === "maintenance" && segments[1] === "state") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const res = await getMaintenanceState(env, nowMs);
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 17. POST /api/v1/admin/maintenance/coalesce-and-refresh
  if (
    segments.length === 2 &&
    segments[0] === "maintenance" &&
    segments[1] === "coalesce-and-refresh"
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await runManualMaintenance(env, auth.principal, json.data, nowMs);
    if (!res.ok) {
      const extraHeaders =
        res.status === 429 && res.detail ? { "Retry-After": res.detail } : undefined;
      return jsonWithHeaders(
        {
          ok: false,
          error: res.error,
          ...(res.detail ? { retry_after_seconds: Number.parseInt(res.detail, 10) } : {}),
        },
        res.status,
        "no-store",
        extraHeaders,
      );
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 18. GET /api/v1/admin/batch-heats
  if (segments.length === 1 && segments[0] === "batch-heats") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const url = new URL(request.url);
    const limitRaw = url.searchParams.get("limit");
    const limit =
      limitRaw && /^\d+$/.test(limitRaw) ? Number.parseInt(limitRaw, 10) : 50;
    const res = await listAdminBatchHeats(env, {
      swarmId: url.searchParams.get("swarm_id"),
      slug: url.searchParams.get("slug"),
      limit,
    });
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 19. GET /api/v1/admin/batch-heats/:heat_id
  if (segments.length === 2 && segments[0] === "batch-heats" && segments[1]) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const res = await getAdminBatchHeatDetail(env, segments[1]);
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 20. GET /api/v1/admin/federated-quorum
  if (segments.length === 1 && segments[0] === "federated-quorum") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "ops:read",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const url = new URL(request.url);
    const limitRaw = url.searchParams.get("limit");
    const limit =
      limitRaw && /^\d+$/.test(limitRaw) ? Number.parseInt(limitRaw, 10) : 50;
    const res = await listAdminFederatedQuorums(env, {
      state: url.searchParams.get("state"),
      swarmId: url.searchParams.get("swarm_id"),
      digest: url.searchParams.get("digest"),
      limit,
    });
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 21. POST /api/v1/admin/federated-quorum/:digest/resolve
  if (
    segments.length === 3 &&
    segments[0] === "federated-quorum" &&
    segments[2] === "resolve" &&
    segments[1]
  ) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const json = parseJsonObjectText(rawBody);
    if (!json.ok) return json.response;

    const res = await resolveFederatedQuorumConflict(
      env,
      auth.principal,
      segments[1],
      json.data,
      nowMs,
    );
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 22. GET /api/v1/admin/audit-log
  if (segments.length === 1 && segments[0] === "audit-log") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const url = new URL(request.url);
    const limitRaw = url.searchParams.get("limit");
    const limit =
      limitRaw && /^\d+$/.test(limitRaw) ? Number.parseInt(limitRaw, 10) : 50;
    const res = await listAdminAuditLog(env, {
      since: url.searchParams.get("since"),
      limit,
      action: url.searchParams.get("action"),
      targetType: url.searchParams.get("target_type"),
      targetId: url.searchParams.get("target_id"),
      actorUserId: url.searchParams.get("actor_user_id"),
    });
    if (!res.ok) {
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 23. GET /api/v1/admin/stewards
  if (segments.length === 1 && segments[0] === "stewards") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const res = await listAdminStewards(env);
    return jsonWithHeaders(res, 200, "no-store");
  }

  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}
