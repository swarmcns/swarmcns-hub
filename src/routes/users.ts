// SPDX-License-Identifier: Apache-2.0

import { jsonWithHeaders } from "../lib/auth";
import { extractRigBadgesFromJson } from "../lib/cred";
import type { Env } from "../types";

const USER_ROUTE_RE = /^\/api\/v1\/users\/([^/]+)$/;
const HANDLE_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

interface UserProfileRow {
  id: string;
  github_id: number;
  handle: string;
  display_name: string | null;
  avatar_url: string | null;
  account_state: string;
  eligibility_tier: string;
  is_par_bot: number;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
  total_cred: number;
  community_cred: number;
  rig_badges_json: string;
  created_at: number;
  claimed_at: number | null;
}

interface VerifiedSubmissionRow {
  id: string;
  swarm_id: string;
  swarm_slug: string;
  swarm_title: string;
  swarm_mode: string;
  swarm_trust_tier: string;
  repo_full_name: string;
  pr_number: number;
  commit_sha: string;
  weight_class: string;
  verification_oracle: string;
  verdict: string;
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  wall_clock_s: number | null;
  cross_model_distinct: number;
  telemetry_trust: string;
  proof_sha256: string | null;
  replay_r2_key: string | null;
  rig_json: string;
  verified_at: number | null;
  attested_at: number;
}

export async function handleUsersRoute(
  request: Request,
  env: Env,
  pathname: string,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  const match = USER_ROUTE_RE.exec(pathname);
  if (!match || !match[1]) {
    return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
  }

  let handle: string;
  try {
    handle = decodeURIComponent(match[1]).trim();
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_handle" }, 400);
  }
  if (!HANDLE_RE.test(handle)) {
    return jsonWithHeaders({ ok: false, error: "invalid_handle" }, 400);
  }

  const user = await env.DB.prepare(
    `SELECT id, github_id, handle, display_name, avatar_url, account_state,
            eligibility_tier, is_par_bot, duelist_cred, builder_cred,
            skeptic_cred, host_cred, total_cred, community_cred,
            rig_badges_json, created_at, claimed_at
     FROM users
     WHERE handle = ? COLLATE NOCASE
       AND account_state != 'suspended'`,
  )
    .bind(handle)
    .first<UserProfileRow>();

  if (!user) {
    return jsonWithHeaders({ ok: false, error: "user_not_found" }, 404);
  }

  let rigBadges: string[] = [];
  try {
    const parsed: unknown = JSON.parse(user.rig_badges_json);
    if (Array.isArray(parsed)) {
      rigBadges = parsed.filter((v): v is string => typeof v === "string");
    }
  } catch {
    rigBadges = [];
  }

  const subRes = await env.DB.prepare(
    `SELECT s.id, s.swarm_id, w.slug AS swarm_slug, w.title AS swarm_title,
            w.mode AS swarm_mode, w.trust_tier AS swarm_trust_tier,
            s.repo_full_name, s.pr_number, s.commit_sha, s.weight_class,
            s.verification_oracle, s.verdict, s.primary_metric_value,
            s.verified_cost_usd_micros, s.wall_clock_s, s.cross_model_distinct,
            s.telemetry_trust, s.proof_sha256, s.replay_r2_key, s.rig_json,
            s.verified_at, s.attested_at
     FROM submissions s
     INNER JOIN swarms w ON w.id = s.swarm_id
     WHERE s.user_id = ?
       AND s.status = 'verified'
       AND s.passed = 1
       AND w.status NOT IN ('moderating', 'quarantined', 'removed')
     ORDER BY COALESCE(s.verified_at, s.attested_at) DESC
     LIMIT 20`,
  )
    .bind(user.id)
    .all<VerifiedSubmissionRow>();

  const recentSubmissions = subRes.results.map((sub) => ({
    id: sub.id,
    swarm_id: sub.swarm_id,
    swarm_slug: sub.swarm_slug,
    swarm_title: sub.swarm_title,
    swarm_mode: sub.swarm_mode,
    swarm_trust_tier: sub.swarm_trust_tier,
    repo_full_name: sub.repo_full_name,
    pr_number: sub.pr_number,
    commit_sha: sub.commit_sha,
    weight_class: sub.weight_class,
    verification_oracle: sub.verification_oracle,
    verdict: sub.verdict,
    primary_metric_value: sub.primary_metric_value,
    verified_cost_usd_micros: sub.verified_cost_usd_micros,
    wall_clock_s: sub.wall_clock_s,
    cross_model_distinct: sub.cross_model_distinct === 1,
    telemetry_trust: sub.telemetry_trust,
    proof_sha256: sub.proof_sha256,
    replay_r2_key: sub.replay_r2_key,
    rig_badges: extractRigBadgesFromJson(sub.rig_json),
    verified_at: sub.verified_at,
    attested_at: sub.attested_at,
  }));

  return jsonWithHeaders(
    {
      ok: true,
      user: {
        id: user.id,
        github_id: user.github_id,
        handle: user.handle,
        display_name: user.display_name,
        avatar_url: user.avatar_url,
        account_state: user.account_state,
        eligibility_tier: user.eligibility_tier,
        is_par_bot: user.is_par_bot === 1,
        duelist_cred: user.duelist_cred,
        builder_cred: user.builder_cred,
        skeptic_cred: user.skeptic_cred,
        host_cred: user.host_cred,
        total_cred: user.total_cred,
        community_cred: user.community_cred,
        rig_badges: rigBadges,
        created_at: user.created_at,
        claimed_at: user.claimed_at,
      },
      badge_svg_url: `/u/${encodeURIComponent(user.handle)}/badge.svg`,
      recent_submissions: recentSubmissions,
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}
