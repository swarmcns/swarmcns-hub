// SPDX-License-Identifier: Apache-2.0

import type {
  BroadcastMode,
  HubEnvName,
  RuntimeStatusResponse,
  SystemFlagKey,
  SystemFlagRow,
  SystemFlags,
} from "../types";

export const RUNTIME_STATUS_CACHE_TTL_MS = 15_000;
export const DEFAULT_PURGE_BATCH_LIMIT = 500;
export const DAILY_PURGE_BATCH_LIMIT = 5_000;
export const MAX_PURGE_BATCH_LIMIT = 10_000;

export interface PurgeExpiredRowsResult {
  expired_sessions_deleted: number;
  expired_webhook_deliveries_deleted: number;
}

const BOOLEAN_FLAG_KEYS: readonly Exclude<SystemFlagKey, "broadcast_mode">[] = [
  "broadcast_paused",
  "registrations_paused",
  "voting_paused",
  "auto_merge_paused",
  "ai_moderation_paused",
  "auto_rotation_paused",
  "read_only_mode",
];

const DEFAULT_SYSTEM_FLAGS: SystemFlags = {
  broadcast_mode: "approval_required",
  broadcast_paused: false,
  registrations_paused: false,
  voting_paused: false,
  auto_merge_paused: false,
  ai_moderation_paused: false,
  auto_rotation_paused: false,
  read_only_mode: false,
};

interface CachedStatus {
  expiresAtMs: number;
  value: RuntimeStatusResponse;
}

const runtimeStatusCache = new Map<string, CachedStatus>();
const runtimeStatusCacheClearListeners = new Set<() => void>();

export function registerRuntimeStatusCacheClearListener(listener: () => void): void {
  runtimeStatusCacheClearListeners.add(listener);
}

export function clearRuntimeStatusCache(): void {
  runtimeStatusCache.clear();
  for (const listener of runtimeStatusCacheClearListeners) {
    listener();
  }
}

export async function checkDatabaseHealth(db: D1Database): Promise<void> {
  const row = await db.prepare("SELECT 1 AS ok").first<{ ok: number }>();
  if (!row || row.ok !== 1) {
    throw new Error("D1 health check returned unexpected result");
  }
}

export async function runAtomicBatch(
  db: D1Database,
  statements: readonly D1PreparedStatement[],
): Promise<D1Result<unknown>[]> {
  if (statements.length === 0) {
    return [];
  }
  return db.batch([...statements]);
}

function parseBroadcastMode(raw: string): BroadcastMode {
  const parsed: unknown = JSON.parse(raw);
  if (parsed === "approval_required" || parsed === "auto_publish") {
    return parsed;
  }
  throw new Error(`Invalid broadcast_mode flag value: ${raw}`);
}

function parseBooleanFlag(key: string, raw: string): boolean {
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== "boolean") {
    throw new Error(`Invalid boolean flag value for ${key}: ${raw}`);
  }
  return parsed;
}

export async function loadSystemFlags(db: D1Database): Promise<SystemFlags> {
  const result = await db
    .prepare("SELECT key, value_json, updated_at FROM system_flags ORDER BY key ASC")
    .all<SystemFlagRow>();

  const rows = result.results;
  const byKey = new Map<string, string>();
  for (const row of rows) {
    byKey.set(row.key, row.value_json);
  }

  const modeRaw = byKey.get("broadcast_mode");
  const broadcast_mode =
    modeRaw !== undefined
      ? parseBroadcastMode(modeRaw)
      : DEFAULT_SYSTEM_FLAGS.broadcast_mode;

  const flags: SystemFlags = {
    ...DEFAULT_SYSTEM_FLAGS,
    broadcast_mode,
  };

  for (const key of BOOLEAN_FLAG_KEYS) {
    const raw = byKey.get(key);
    if (raw !== undefined) {
      flags[key] = parseBooleanFlag(key, raw);
    }
  }

  return flags;
}

export async function getRuntimeStatus(
  db: D1Database,
  envName: HubEnvName,
  origin: string,
  nowMs: number = Date.now(),
): Promise<RuntimeStatusResponse> {
  const cacheKey = `${envName}:${origin}`;
  const cached = runtimeStatusCache.get(cacheKey);
  if (cached && nowMs < cached.expiresAtMs) {
    return {
      ...cached.value,
      flags: { ...cached.value.flags },
    };
  }

  const flags = await loadSystemFlags(db);
  const value: RuntimeStatusResponse = {
    ok: true,
    env: envName,
    origin,
    flags,
    cached_at_ms: nowMs,
    cache_ttl_ms: RUNTIME_STATUS_CACHE_TTL_MS,
  };

  runtimeStatusCache.set(cacheKey, {
    expiresAtMs: nowMs + RUNTIME_STATUS_CACHE_TTL_MS,
    value,
  });

  return {
    ...value,
    flags: { ...value.flags },
  };
}

export async function recordCronRun(
  db: D1Database,
  params: {
    jobName: string;
    startedAtMs: number;
    status: "ok" | "error" | "skipped";
    durationMs: number;
    errorMessage?: string;
  },
): Promise<void> {
  const finishedAtMs = params.startedAtMs + params.durationMs;
  const lastOkAt = params.status === "ok" ? finishedAtMs : null;
  const errorText = params.errorMessage ?? null;

  await db
    .prepare(
      `INSERT INTO cron_runs (
         job_name, last_started_at, last_ok_at, last_status,
         last_duration_ms, last_error, run_count, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
       ON CONFLICT(job_name) DO UPDATE SET
         last_started_at = excluded.last_started_at,
         last_ok_at = COALESCE(excluded.last_ok_at, cron_runs.last_ok_at),
         last_status = excluded.last_status,
         last_duration_ms = excluded.last_duration_ms,
         last_error = excluded.last_error,
         run_count = cron_runs.run_count + 1,
         updated_at = excluded.updated_at`,
    )
    .bind(
      params.jobName,
      params.startedAtMs,
      lastOkAt,
      params.status,
      params.durationMs,
      errorText,
      finishedAtMs,
    )
    .run();
}

export async function purgeExpiredOperationalRows(
  db: D1Database,
  nowMs: number = Date.now(),
  options?: { batchLimit?: number },
): Promise<PurgeExpiredRowsResult> {
  if (!Number.isFinite(nowMs)) {
    throw new Error(`Invalid nowMs for purgeExpiredOperationalRows: ${String(nowMs)}`);
  }
  const rawLimit = options?.batchLimit ?? DEFAULT_PURGE_BATCH_LIMIT;
  if (!Number.isFinite(rawLimit) || !Number.isInteger(rawLimit) || rawLimit < 1) {
    throw new Error(`Invalid batchLimit for purgeExpiredOperationalRows: ${String(rawLimit)}`);
  }
  const batchLimit = Math.min(rawLimit, MAX_PURGE_BATCH_LIMIT);
  const cutoffMs = Math.trunc(nowMs);

  const [sessionsRes, webhooksRes] = await runAtomicBatch(db, [
    db
      .prepare(
        "DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE expires_at <= ? LIMIT ?)",
      )
      .bind(cutoffMs, batchLimit),
    db
      .prepare(
        "DELETE FROM webhook_deliveries WHERE rowid IN (SELECT rowid FROM webhook_deliveries WHERE expires_at <= ? LIMIT ?)",
      )
      .bind(cutoffMs, batchLimit),
  ]);

  return {
    expired_sessions_deleted: Number(sessionsRes?.meta?.changes ?? 0),
    expired_webhook_deliveries_deleted: Number(webhooksRes?.meta?.changes ?? 0),
  };
}
