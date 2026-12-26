// SPDX-License-Identifier: Apache-2.0
/**
 * Broadcast Queue HTTP router (`/api/v1/broadcasts*`).
 *
 * Routes:
 *   - GET  /api/v1/broadcasts          (`broadcast:consume` | `ops:read` | `admin:full`)
 *   - POST /api/v1/broadcasts/lease    (`broadcast:consume` | `admin:full`)
 *   - POST /api/v1/broadcasts/:id/ack  (`broadcast:consume` | `admin:full`)
 */

import type { Env } from "../types";
import { BROADCAST_HEADER_TOKEN, authenticateAdminRequest } from "../lib/adminAuth";
import { jsonWithHeaders } from "../lib/auth";
import {
  DEFAULT_BROADCAST_LEASE_MS,
  VALID_BROADCAST_CHANNELS,
  ackBroadcast,
  leaseNextBroadcast,
  listBroadcasts,
  type BroadcastChannel,
} from "../lib/broadcasts";

const MAX_BROADCAST_BODY_BYTES = 16 * 1024;

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function hasBroadcastCredentialHeader(headers: Headers): boolean {
  if (headers.has(BROADCAST_HEADER_TOKEN)) {
    return true;
  }
  const authHeader = headers.get("Authorization")?.trim().toLowerCase() ?? "";
  return authHeader.startsWith("bearer ");
}

async function readJsonObjectBounded(
  request: Request,
): Promise<{ ok: true; raw: string; data: Record<string, unknown> } | { ok: false; response: Response }> {
  const cl = request.headers.get("Content-Length");
  if (
    cl !== null &&
    /^\d+$/.test(cl.trim()) &&
    Number.parseInt(cl.trim(), 10) > MAX_BROADCAST_BODY_BYTES
  ) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  let raw: string;
  try {
    raw = await request.text();
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_body" }, 400),
    };
  }
  if (raw.length > MAX_BROADCAST_BODY_BYTES) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  if (raw.trim().length === 0) {
    return { ok: true, raw, data: {} };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: jsonWithHeaders({ ok: false, error: "expected_json_object" }, 400),
      };
    }
    return { ok: true, raw, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_json" }, 400),
    };
  }
}

export async function handleBroadcastsRoute(
  request: Request,
  env: Env,
  pathname: string,
  nowMs: number = Date.now(),
): Promise<Response | null> {
  if (pathname !== "/api/v1/broadcasts" && !pathname.startsWith("/api/v1/broadcasts/")) {
    return null;
  }

  const rest =
    pathname === "/api/v1/broadcasts"
      ? ""
      : pathname.slice("/api/v1/broadcasts/".length).replace(/\/+$/, "");
  const segments = rest.length > 0 ? rest.split("/").map(decodeSegment) : [];

  // 1. GET /api/v1/broadcasts
  if (segments.length === 0) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }

    const useBroadcastScope = hasBroadcastCredentialHeader(request.headers);
    const auth = await authenticateAdminRequest(request, env, "", {
      requiredScope: useBroadcastScope ? "broadcast:consume" : "ops:read",
      allowBroadcastToken: true,
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const url = new URL(request.url);
    const limitRaw = url.searchParams.get("limit");
    const limit =
      limitRaw && /^\d+$/.test(limitRaw) ? Number.parseInt(limitRaw, 10) : 50;

    const list = await listBroadcasts(env.DB, {
      channel: url.searchParams.get("channel"),
      status: url.searchParams.get("status"),
      limit,
    });
    if (!list.ok) {
      return jsonWithHeaders({ ok: false, error: list.error }, 400);
    }
    return jsonWithHeaders(list, 200, "no-store");
  }

  // 2. POST /api/v1/broadcasts/lease
  if (segments.length === 1 && segments[0] === "lease") {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }

    const body = await readJsonObjectBounded(request);
    if (!body.ok) return body.response;

    const auth = await authenticateAdminRequest(request, env, body.raw, {
      requiredScope: "broadcast:consume",
      allowBroadcastToken: true,
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const rawChannel =
      typeof body.data.channel === "string" ? body.data.channel.trim() : "x_grokbot";
    if (!VALID_BROADCAST_CHANNELS.has(rawChannel as BroadcastChannel)) {
      return jsonWithHeaders({ ok: false, error: "invalid_channel" }, 400);
    }

    let leaseDurationMs = DEFAULT_BROADCAST_LEASE_MS;
    if (body.data.lease_duration_ms !== undefined) {
      if (
        typeof body.data.lease_duration_ms !== "number" ||
        !Number.isFinite(body.data.lease_duration_ms)
      ) {
        return jsonWithHeaders({ ok: false, error: "invalid_lease_duration_ms" }, 400);
      }
      leaseDurationMs = body.data.lease_duration_ms;
    }

    const leased = await leaseNextBroadcast(
      env,
      rawChannel as BroadcastChannel,
      leaseDurationMs,
      nowMs,
    );
    if (!leased.ok) {
      return jsonWithHeaders({ ok: false, error: leased.error ?? "lease_failed" }, 422);
    }
    return jsonWithHeaders(leased, 200, "no-store");
  }

  // 3. POST /api/v1/broadcasts/:id/ack
  if (segments.length === 2 && segments[1] === "ack" && segments[0]) {
    if (request.method !== "POST") {
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }

    const body = await readJsonObjectBounded(request);
    if (!body.ok) return body.response;

    const auth = await authenticateAdminRequest(request, env, body.raw, {
      requiredScope: "broadcast:consume",
      allowBroadcastToken: true,
      nowMs,
    });
    if (!auth.ok) return auth.response;

    const outcome = typeof body.data.outcome === "string" ? body.data.outcome.trim() : "";
    if (outcome !== "published" && outcome !== "failed") {
      return jsonWithHeaders({ ok: false, error: "invalid_ack_outcome" }, 400);
    }

    const externalPostId =
      typeof body.data.external_post_id === "string" ? body.data.external_post_id : null;
    const externalUrl =
      typeof body.data.external_url === "string" ? body.data.external_url : null;

    const acked = await ackBroadcast(
      env,
      segments[0],
      outcome,
      externalPostId,
      externalUrl,
      nowMs,
    );
    if (!acked.ok) {
      return jsonWithHeaders(
        { ok: false, error: acked.error ?? "ack_failed" },
        acked.statusCode,
      );
    }
    return jsonWithHeaders({ ok: true, item: acked.item }, 200, "no-store");
  }

  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}
