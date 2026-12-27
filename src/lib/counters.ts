// SPDX-License-Identifier: Apache-2.0
/**
 * N=16 sharded write-coalescing counters for hot swarm metrics.
 *
 * Implements the TLA+-verified conservation invariant:
 *   effective(entity, metric) == base_column + SUM(counter_shards.delta)
 *
 * Coalescing subtracts the exact observed shard delta (`delta = delta - ?`) in
 * the same atomic `DB.batch` that updates `swarms.<metric>`, guaranteeing zero
 * lost increments even under concurrent writes.
 */

import type { Env } from "../types";

export const COUNTER_SHARD_COUNT = 16;
export const COALESCE_DEBOUNCE_MS = 15_000;
const COALESCE_CACHE_MAX_KEYS = 2_000;

export type CounterEntityType = "swarm";
export type CounterMetric =
  | "vote_count"
  | "submission_count"
  | "verified_submission_count";

export interface CounterDeltaSummary {
  vote_count: number;
  submission_count: number;
  verified_submission_count: number;
}

export interface CoalesceCountersResult {
  entities_processed: number;
  shards_coalesced: number;
  applied_deltas: Array<{
    entity_id: string;
    metric: CounterMetric;
    delta: number;
    shards: number;
  }>;
}

interface ShardRow {
  entity_type: CounterEntityType;
  entity_id: string;
  metric: CounterMetric;
  shard_id: number;
  delta: number;
}

const VALID_METRICS = new Set<CounterMetric>([
  "vote_count",
  "submission_count",
  "verified_submission_count",
]);

const BASE_COUNTER_UPDATE_SQL: Readonly<Record<CounterMetric, string>> = Object.freeze({
  vote_count:
    "UPDATE swarms SET vote_count = MAX(0, vote_count + ?), updated_at = ? WHERE id = ?",
  submission_count:
    "UPDATE swarms SET submission_count = MAX(0, submission_count + ?), updated_at = ? WHERE id = ?",
  verified_submission_count:
    "UPDATE swarms SET verified_submission_count = MAX(0, verified_submission_count + ?), updated_at = ? WHERE id = ?",
});

const coalesceDebounceMap = new Map<string, number>();

export function clearCoalesceDebounceCache(): void {
  coalesceDebounceMap.clear();
}

/**
 * Deterministic FNV-1a 32-bit hash mapped to `[0, COUNTER_SHARD_COUNT)`.
 */
export function pickCounterShard(key: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i += 1) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0) % COUNTER_SHARD_COUNT;
}

/**
 * Build a parameterized D1 upsert statement adding `delta` to one shard.
 */
export function buildIncrementCounterShardStatement(
  db: D1Database,
  params: {
    entityType: CounterEntityType;
    entityId: string;
    metric: CounterMetric;
    delta: number;
    shardKey: string;
    nowMs: number;
  },
): D1PreparedStatement {
  const shardId = pickCounterShard(params.shardKey);
  const intDelta = Math.trunc(params.delta);
  const ts = Math.trunc(params.nowMs);
  return db
    .prepare(
      `INSERT INTO counter_shards (
         entity_type, entity_id, metric, shard_id, delta, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(entity_type, entity_id, metric, shard_id) DO UPDATE SET
         delta = counter_shards.delta + excluded.delta,
         updated_at = excluded.updated_at`,
    )
    .bind(params.entityType, params.entityId, params.metric, shardId, intDelta, ts);
}

/**
 * Read uncoalesced counter shard deltas for the given swarm IDs in a single query.
 */
export async function readEffectiveSwarmCounters(
  db: D1Database,
  swarmIds: readonly string[],
): Promise<Map<string, CounterDeltaSummary>> {
  const out = new Map<string, CounterDeltaSummary>();
  if (swarmIds.length === 0) {
    return out;
  }
  const uniqueIds = [...new Set(swarmIds.filter((id) => id.length > 0))];
  if (uniqueIds.length === 0) {
    return out;
  }

  const res = await db
    .prepare(
      `SELECT entity_id, metric, SUM(delta) AS total_delta
       FROM counter_shards
       WHERE entity_type = 'swarm'
         AND delta != 0
         AND entity_id IN (SELECT value FROM json_each(?))
       GROUP BY entity_id, metric`,
    )
    .bind(JSON.stringify(uniqueIds))
    .all<{ entity_id: string; metric: CounterMetric; total_delta: number }>();

  for (const row of res.results) {
    if (!VALID_METRICS.has(row.metric)) continue;
    let entry = out.get(row.entity_id);
    if (!entry) {
      entry = {
        vote_count: 0,
        submission_count: 0,
        verified_submission_count: 0,
      };
      out.set(row.entity_id, entry);
    }
    entry[row.metric] += Number(row.total_delta) || 0;
  }
  return out;
}

/**
 * Overlay uncoalesced shard deltas onto a single swarm's base counter values.
 */
export function applySwarmCounterOverlay(
  base: {
    vote_count: number;
    submission_count: number;
    verified_submission_count: number;
  },
  delta: CounterDeltaSummary | undefined,
): CounterDeltaSummary {
  if (!delta) {
    return {
      vote_count: Math.max(0, base.vote_count),
      submission_count: Math.max(0, base.submission_count),
      verified_submission_count: Math.max(0, base.verified_submission_count),
    };
  }
  return {
    vote_count: Math.max(0, base.vote_count + delta.vote_count),
    submission_count: Math.max(0, base.submission_count + delta.submission_count),
    verified_submission_count: Math.max(
      0,
      base.verified_submission_count + delta.verified_submission_count,
    ),
  };
}

/**
 * Fold nonzero `counter_shards` rows into `swarms.*` atomically per `(entity_id, metric)`.
 * Subtracts only the observed delta (`delta = delta - observed`) so concurrent increments
 * arriving mid-coalesce are strictly preserved.
 */
export async function coalesceCounterShards(
  db: D1Database,
  options?: {
    entityId?: string;
    maxEntities?: number;
    nowMs?: number;
  },
): Promise<CoalesceCountersResult> {
  const nowMs = Math.trunc(options?.nowMs ?? Date.now());
  const maxEntities = Math.max(1, Math.min(200, Math.trunc(options?.maxEntities ?? 50)));

  let entityIds: string[];
  if (options?.entityId && options.entityId.length > 0) {
    entityIds = [options.entityId];
  } else {
    const idRows = await db
      .prepare(
        `SELECT entity_id
         FROM counter_shards
         WHERE entity_type = 'swarm'
           AND delta != 0
         GROUP BY entity_id
         ORDER BY MIN(updated_at) ASC, entity_id ASC
         LIMIT ?`,
      )
      .bind(maxEntities)
      .all<{ entity_id: string }>();
    entityIds = idRows.results.map((r) => r.entity_id);
  }

  if (entityIds.length === 0) {
    return { entities_processed: 0, shards_coalesced: 0, applied_deltas: [] };
  }

  const shardRowsRes = await db
    .prepare(
      `SELECT entity_type, entity_id, metric, shard_id, delta
       FROM counter_shards
       WHERE entity_type = 'swarm'
         AND delta != 0
         AND entity_id IN (SELECT value FROM json_each(?))
       ORDER BY entity_id ASC, metric ASC, shard_id ASC`,
    )
    .bind(JSON.stringify(entityIds))
    .all<ShardRow>();

  const grouped = new Map<string, ShardRow[]>();
  for (const row of shardRowsRes.results) {
    if (row.delta === 0 || !VALID_METRICS.has(row.metric)) continue;
    const key = `${row.entity_id}\0${row.metric}`;
    const list = grouped.get(key);
    if (list) {
      list.push(row);
    } else {
      grouped.set(key, [row]);
    }
  }

  const appliedDeltas: CoalesceCountersResult["applied_deltas"] = [];
  const touchedEntities = new Set<string>();
  let shardsCoalesced = 0;

  for (const rows of grouped.values()) {
    const first = rows[0];
    if (!first) continue;
    const entityId = first.entity_id;
    const metric = first.metric;
    let sumDelta = 0;
    const stmts: D1PreparedStatement[] = [];

    for (const row of rows) {
      sumDelta += row.delta;
      stmts.push(
        db
          .prepare(
            `UPDATE counter_shards
             SET delta = delta - ?, updated_at = ?
             WHERE entity_type = 'swarm'
               AND entity_id = ?
               AND metric = ?
               AND shard_id = ?`,
          )
          .bind(row.delta, nowMs, entityId, metric, row.shard_id),
      );
    }

    if (sumDelta !== 0) {
      stmts.push(db.prepare(BASE_COUNTER_UPDATE_SQL[metric]).bind(sumDelta, nowMs, entityId));
    }

    await db.batch(stmts);
    touchedEntities.add(entityId);
    shardsCoalesced += rows.length;
    appliedDeltas.push({
      entity_id: entityId,
      metric,
      delta: sumDelta,
      shards: rows.length,
    });
  }

  return {
    entities_processed: touchedEntities.size,
    shards_coalesced: shardsCoalesced,
    applied_deltas: appliedDeltas,
  };
}

/**
 * In-isolate 15s per-swarm debounce before sending `coalesce_counters` to `HUB_SYNC_QUEUE`.
 * Silently no-ops when `HUB_SYNC_QUEUE` is absent (e.g., unit tests without queue mocks).
 */
export async function enqueueCoalesceDebounced(
  env: Pick<Env, "HUB_SYNC_QUEUE">,
  swarmId: string,
  nowMs: number = Date.now(),
): Promise<boolean> {
  if (!swarmId) return false;
  if (!env.HUB_SYNC_QUEUE || typeof env.HUB_SYNC_QUEUE.send !== "function") {
    return false;
  }

  const lastSent = coalesceDebounceMap.get(swarmId);
  if (lastSent !== undefined && nowMs - lastSent < COALESCE_DEBOUNCE_MS) {
    return false;
  }

  if (coalesceDebounceMap.size >= COALESCE_CACHE_MAX_KEYS) {
    const oldestKey = coalesceDebounceMap.keys().next().value;
    if (oldestKey !== undefined) {
      coalesceDebounceMap.delete(oldestKey);
    }
  }
  coalesceDebounceMap.set(swarmId, nowMs);

  try {
    await env.HUB_SYNC_QUEUE.send({
      kind: "coalesce_counters",
      swarm_id: swarmId,
      enqueued_at: nowMs,
    } as Parameters<typeof env.HUB_SYNC_QUEUE.send>[0]);
    return true;
  } catch {
    coalesceDebounceMap.delete(swarmId);
    return false;
  }
}
