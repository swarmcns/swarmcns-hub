// SPDX-License-Identifier: Apache-2.0

import type { HubQueueMessage } from "../types";
import { enqueueBroadcastForNotableResult } from "./broadcasts";
import { checkOgRenderVolumeCap } from "./spendGuard";
import { CRED_GUARDRAILS, lookupParCostUsdMicros } from "./cred";

export type NotableKind =
  | "record_broken"
  | "efficiency_upset"
  | "proof_cracked"
  | "mega_swarm_shipped"
  | "skeptic_catch"
  | "bot_match_of_the_day"
  | "weekly_duel_kickoff";

export interface NotableEnv {
  DB: D1Database;
  HUB_SYNC_QUEUE: Queue<HubQueueMessage>;
  HUB_OG_QUEUE?: Queue<HubQueueMessage> | undefined;
  HUB_ORIGIN?: string | undefined;
}

export interface DetectNotableOptions {
  nowMs?: number;
  parCostUsdMicros?: number | null;
  /** When provided (even as null), compares #1 takeover against this pre-batch best instead of querying siblings. */
  previousBestOverride?: number | null;
  skepticCatch?: boolean;
  botMatchOfTheDay?: boolean;
  megaSwarmShipped?: boolean;
}

export interface RecordedNotableEvent {
  id: string;
  swarm_id: string;
  submission_id: string;
  kind: NotableKind;
  title: string;
  summary: string;
  hero_delta: string;
  is_featured: boolean;
  enqueued_og: boolean;
}

export interface DetectNotableResult {
  ok: boolean;
  submission_id: string;
  skipped_reason?: string;
  recorded: RecordedNotableEvent[];
}

interface SubmissionContextRow {
  id: string;
  swarm_id: string;
  user_id: string;
  handle: string;
  verification_oracle: string;
  passed: number;
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  cross_model_distinct: number;
  weight_class: string;
  replay_r2_key: string | null;
  status: string;

  swarm_slug: string;
  swarm_title: string;
  swarm_mode: string;
  swarm_status: string;
  swarm_evaluator_kind: string;
  swarm_metric_name: string | null;
  swarm_metric_direction: "maximize" | "minimize" | "pass_fail";
  swarm_external_refs_json: string;
  swarm_verified_submission_count: number;
}

function formatUsdFromMicros(micros: number): string {
  const dollars = micros / 1_000_000;
  if (dollars < 0.01) {
    return `$${dollars.toFixed(4)}`;
  }
  return `$${dollars.toFixed(2)}`;
}

async function isNumberOneRecord(
  db: D1Database,
  sub: SubmissionContextRow,
  previousBestOverride?: number | null,
): Promise<{ isRecord: boolean; previousBest: number | null }> {
  if (sub.primary_metric_value === null || sub.swarm_metric_direction === "pass_fail") {
    return { isRecord: false, previousBest: null };
  }

  if (previousBestOverride !== undefined) {
    const isRecord =
      previousBestOverride === null ||
      (sub.swarm_metric_direction === "maximize"
        ? sub.primary_metric_value > previousBestOverride
        : sub.primary_metric_value < previousBestOverride);
    return { isRecord, previousBest: previousBestOverride };
  }

  if (sub.swarm_metric_direction === "maximize") {
    const prev = await db
      .prepare(
        `SELECT MAX(primary_metric_value) AS best_value
         FROM submissions
         WHERE swarm_id = ?
           AND weight_class = ?
           AND status = 'verified'
           AND passed = 1
           AND id != ?
           AND primary_metric_value IS NOT NULL`,
      )
      .bind(sub.swarm_id, sub.weight_class, sub.id)
      .first<{ best_value: number | null }>();
    const prevBest = prev?.best_value ?? null;
    const isRecord = prevBest === null || sub.primary_metric_value > prevBest;
    return { isRecord, previousBest: prevBest };
  }

  // minimize
  const prev = await db
    .prepare(
      `SELECT MIN(primary_metric_value) AS best_value
       FROM submissions
       WHERE swarm_id = ?
         AND weight_class = ?
         AND status = 'verified'
         AND passed = 1
         AND id != ?
         AND primary_metric_value IS NOT NULL`,
    )
    .bind(sub.swarm_id, sub.weight_class, sub.id)
    .first<{ best_value: number | null }>();
  const prevBest = prev?.best_value ?? null;
  const isRecord = prevBest === null || sub.primary_metric_value < prevBest;
  return { isRecord, previousBest: prevBest };
}

/**
 * Automatically detect and idempotently record Notable Results for verified submissions ONLY.
 * Never fires for `provisional`, `unranked_self_hosted`, `disputed`, `refuted`, or `disqualified`.
 * Enqueues a `render_og_png` message onto `HUB_OG_QUEUE` (falling back to `HUB_SYNC_QUEUE`) for each newly created highlight.
 */
export async function detectAndRecordNotableResults(
  env: NotableEnv,
  submissionId: string,
  options: DetectNotableOptions = {},
): Promise<DetectNotableResult> {
  const nowMs = options.nowMs ?? Date.now();

  const sub = await env.DB.prepare(
    `SELECT s.id, s.swarm_id, s.user_id, u.handle, s.verification_oracle, s.passed,
            s.primary_metric_value, s.verified_cost_usd_micros, s.cross_model_distinct,
            s.weight_class, s.replay_r2_key, s.status,
            w.slug AS swarm_slug, w.title AS swarm_title, w.mode AS swarm_mode,
            w.status AS swarm_status, w.evaluator_kind AS swarm_evaluator_kind,
            w.metric_name AS swarm_metric_name, w.metric_direction AS swarm_metric_direction,
            w.external_refs_json AS swarm_external_refs_json,
            w.verified_submission_count AS swarm_verified_submission_count
     FROM submissions s
     INNER JOIN swarms w ON w.id = s.swarm_id
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.id = ?`,
  )
    .bind(submissionId)
    .first<SubmissionContextRow>();

  if (!sub) {
    return {
      ok: false,
      submission_id: submissionId,
      skipped_reason: "submission_not_found",
      recorded: [],
    };
  }

  // Strict gate: NEVER emit Notable Results for provisional or unverified submissions.
  if (sub.status !== "verified") {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: `status_${sub.status}`,
      recorded: [],
    };
  }
  if (sub.passed !== 1) {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: "submission_did_not_pass",
      recorded: [],
    };
  }

  const pending: Array<{
    kind: NotableKind;
    title: string;
    summary: string;
    heroDelta: string;
    isFeatured: boolean;
  }> = [];

  // 1. #1 Record Broken takeover
  const recordCheck = await isNumberOneRecord(env.DB, sub, options.previousBestOverride);
  if (recordCheck.isRecord && sub.primary_metric_value !== null) {
    const metricLabel = sub.swarm_metric_name ?? "score";
    const heroDelta =
      recordCheck.previousBest === null
        ? `#1 ${metricLabel}: ${sub.primary_metric_value}`
        : `${sub.primary_metric_value} vs ${recordCheck.previousBest} prev #1`;
    pending.push({
      kind: "record_broken",
      title: `New #1 Record on ${sub.swarm_title}`,
      summary: `Verified ${sub.weight_class} submission by gh/${sub.handle} set a new #1 ${metricLabel}.`,
      heroDelta,
      isFeatured: true,
    });
  }

  // 2. <= 25% Par efficiency upset
  if (sub.verified_cost_usd_micros !== null && sub.verified_cost_usd_micros > 0) {
    const parCost =
      options.parCostUsdMicros !== undefined
        ? options.parCostUsdMicros
        : await lookupParCostUsdMicros(
            env.DB,
            sub.swarm_id,
            sub.weight_class,
            sub.swarm_external_refs_json,
          );
    if (
      parCost !== null &&
      parCost > 0 &&
      sub.verified_cost_usd_micros <= parCost * CRED_GUARDRAILS.EFFICIENCY_UPSET_PAR_RATIO
    ) {
      const ratio = parCost / sub.verified_cost_usd_micros;
      pending.push({
        kind: "efficiency_upset",
        title: `Efficiency Upset on ${sub.swarm_title}`,
        summary: `Verified run by gh/${sub.handle} solved at <= 25% of published Par cost.`,
        heroDelta: `${formatUsdFromMicros(sub.verified_cost_usd_micros)} vs ${formatUsdFromMicros(parCost)} Par (${ratio.toFixed(1)}x cheaper)`,
        isFeatured: true,
      });
    }
  }

  // 3. Proof cracked (lean4_kernel verified solve)
  if (sub.verification_oracle === "lean4_kernel") {
    pending.push({
      kind: "proof_cracked",
      title: `Lean 4 Proof Verified on ${sub.swarm_title}`,
      summary: `Kernel-verified theorem submission by gh/${sub.handle} passed the Lean 4 oracle.`,
      heroDelta: "lean4_kernel PASS",
      isFeatured: true,
    });
  }

  // 4. Mega-swarm shipped milestone
  if (options.megaSwarmShipped === true || sub.swarm_status === "completed") {
    const contribRow = await env.DB.prepare(
      `SELECT COUNT(DISTINCT user_id) AS unique_solvers
       FROM submissions
       WHERE swarm_id = ? AND status = 'verified'`,
    )
      .bind(sub.swarm_id)
      .first<{ unique_solvers: number }>();
    const uniqueSolvers = contribRow?.unique_solvers ?? 0;
    if (options.megaSwarmShipped === true || uniqueSolvers >= 3) {
      pending.push({
        kind: "mega_swarm_shipped",
        title: `Swarm Milestone Shipped: ${sub.swarm_title}`,
        summary: `Completed with ${uniqueSolvers} verified contributors.`,
        heroDelta: `${uniqueSolvers} verified solvers`,
        isFeatured: true,
      });
    }
  }

  // 5. Skeptic catch
  if (options.skepticCatch === true && sub.cross_model_distinct === 1) {
    pending.push({
      kind: "skeptic_catch",
      title: `Skeptic Catch on ${sub.swarm_title}`,
      summary: `Cross-model Skeptic caught a confirmed defect before merge.`,
      heroDelta: "9x Skeptic Catch",
      isFeatured: false,
    });
  }

  // 6. Bot match of the day
  if (
    sub.swarm_evaluator_kind === "bot_tournament" &&
    (options.botMatchOfTheDay === true || (sub.replay_r2_key !== null && recordCheck.isRecord))
  ) {
    pending.push({
      kind: "bot_match_of_the_day",
      title: `Bot Match Highlight on ${sub.swarm_title}`,
      summary: `Verified replay by gh/${sub.handle} in ${sub.weight_class} bracket.`,
      heroDelta: `bot_tournament #1`,
      isFeatured: false,
    });
  }

  const recorded: RecordedNotableEvent[] = [];

  for (const item of pending) {
    const id = crypto.randomUUID();
    const insertRes = await env.DB.prepare(
      `INSERT INTO notable_results (
         id, swarm_id, submission_id, kind, title, summary,
         hero_delta, og_r2_key, is_featured, created_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?
       WHERE NOT EXISTS (
         SELECT 1 FROM notable_results
         WHERE swarm_id = ? AND submission_id = ? AND kind = ?
       )`,
    )
      .bind(
        id,
        sub.swarm_id,
        sub.id,
        item.kind,
        item.title,
        item.summary,
        item.heroDelta,
        item.isFeatured ? 1 : 0,
        nowMs,
        sub.swarm_id,
        sub.id,
        item.kind,
      )
      .run();

    if ((insertRes.meta?.changes ?? 0) === 1) {
      let enqueuedOg = false;
      const ogQueue = env.HUB_OG_QUEUE ?? env.HUB_SYNC_QUEUE;
      if (ogQueue && typeof ogQueue.send === "function") {
        const ogBudget = await checkOgRenderVolumeCap(
          { DB: env.DB },
          nowMs,
          { excludeNotableResultId: id },
        );
        if (ogBudget.allowed) {
          await ogQueue.send({
            kind: "render_og_png",
            swarm_id: sub.swarm_id,
            submission_id: sub.id,
            notable_result_id: id,
            enqueued_at: nowMs,
          });
          enqueuedOg = true;
        } else {
          console.warn(
            JSON.stringify({
              ts: new Date(nowMs).toISOString(),
              level: "warn",
              event: "og_render_daily_cap_reached",
              notable_result_id: id,
              used_24h: ogBudget.used_24h,
              cap: ogBudget.cap,
            }),
          );
        }
      }

      // Auto-enqueue eligible verified highlights into broadcast_queue (enforces tier, rate cap & pause flags).
      try {
        await enqueueBroadcastForNotableResult(
          { DB: env.DB, HUB_ORIGIN: env.HUB_ORIGIN ?? "https://hub.swarmcns.ai" },
          id,
          { nowMs },
        );
      } catch (err) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "notable_broadcast_enqueue_failed",
            notable_result_id: id,
            error: err instanceof Error ? err.message : "unknown_error",
          }),
        );
      }

      recorded.push({
        id,
        swarm_id: sub.swarm_id,
        submission_id: sub.id,
        kind: item.kind,
        title: item.title,
        summary: item.summary,
        hero_delta: item.heroDelta,
        is_featured: item.isFeatured,
        enqueued_og: enqueuedOg,
      });
    }
  }

  return {
    ok: true,
    submission_id: sub.id,
    recorded,
  };
}
