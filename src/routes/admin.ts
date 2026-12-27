// SPDX-License-Identifier: Apache-2.0
/**
 * Authenticated Admin & Steward Control Plane HTTP router (`/api/v1/admin/*`).
 *
 * Routes:
 *   - GET  /api/v1/admin/escalations                          (`ops:read`)
 *   - GET  /api/v1/admin/pulse                                (`ops:read`)
 *   - POST /api/v1/admin/swarms/:id/moderate                  (`steward:moderate` / `admin:full`)
 *   - POST /api/v1/admin/cred/clawback                        (`admin:full`)
 *   - POST /api/v1/admin/users/:id/moderate                   (`admin:full`)
 *   - POST /api/v1/admin/provisional-challenges/:id/resolve   (`steward:moderate`)
 *   - POST /api/v1/admin/external-solutions/:id/resolve       (`steward:moderate`)
 *   - POST /api/v1/admin/bounties/:id/verify-sponsor          (`admin:full`)
 *   - POST /api/v1/admin/broadcasts/:id/decision              (`steward:moderate`)
 *   - POST / PUT /api/v1/admin/flags/:key                     (`admin:full`)
 *   - POST /api/v1/admin/og/rerender                          (`admin:full`)
 *   - GET  /api/v1/admin/federated-operators                  (`ops:read`)
 *   - POST /api/v1/admin/federated-operators                  (`admin:full`)
 *   - POST /api/v1/admin/federated-operators/:id/revoke       (`admin:full`)
 */

import type { Env } from "../types";
import { authenticateAdminRequest } from "../lib/adminAuth";
import {
  DEFAULT_ESCALATION_LIMIT,
  clawbackCred,
  decideBroadcast,
  getAdminEscalations,
  getAdminPulse,
  moderateSwarm,
  moderateUser,
  resolveExternalSolution,
  resolveProvisionalChallenge,
  setSystemFlag,
  verifySponsorBounty,
} from "../lib/adminControl";
import { jsonWithHeaders } from "../lib/auth";
import {
  listFederatedOperators,
  registerFederatedOperator,
  revokeFederatedOperator,
} from "../lib/federatedQuorum";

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

    const feed = await getAdminEscalations(env, sinceCursor, limit, nowMs);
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

  // 10. POST/PUT /api/v1/admin/flags/:key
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
      return jsonWithHeaders({ ok: false, error: res.error }, res.status);
    }
    return jsonWithHeaders(res, 200, "no-store");
  }

  // 11. POST /api/v1/admin/og/rerender — re-enqueue verified notable_results for OG PNG rendering
  if (segments.length === 2 && segments[0] === "og" && segments[1] === "rerender") {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, rawBody, {
      requiredScope: "admin:full",
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const rows = await env.DB.prepare(
      `SELECT id FROM notable_results ORDER BY created_at DESC LIMIT 200`,
    ).all<{ id: string }>();
    const ids = (rows.results ?? []).map((r) => r.id);
    const ogQueue = env.HUB_OG_QUEUE ?? env.HUB_SYNC_QUEUE;
    if (ogQueue) {
      for (const id of ids) {
        await ogQueue.send({
          kind: "render_og_png",
          notable_result_id: id,
          enqueued_at: nowMs,
        });
      }
    }
    return jsonWithHeaders({ ok: true, enqueued: ids.length, ids }, 200, "no-store");
  }

  // 12. GET / POST /api/v1/admin/federated-operators
  if (segments.length === 1 && segments[0] === "federated-operators") {
    if (request.method === "GET" || request.method === "HEAD") {
      const auth = await authenticateAdminRequest(request, env, rawBody, {
        requiredScope: "ops:read",
        nowMs,
      });
      if (!auth.ok) return auth.response;

      const res = await listFederatedOperators(env);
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

  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}
