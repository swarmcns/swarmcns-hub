// SPDX-License-Identifier: Apache-2.0

export type HubEnvName = "production" | "staging" | "preview" | "test";

export type BroadcastMode = "approval_required" | "auto_publish";

export type SystemFlagKey =
  | "broadcast_mode"
  | "broadcast_paused"
  | "registrations_paused"
  | "voting_paused"
  | "auto_merge_paused"
  | "ai_moderation_paused"
  | "auto_rotation_paused"
  | "read_only_mode";

export interface SystemFlags {
  broadcast_mode: BroadcastMode;
  broadcast_paused: boolean;
  registrations_paused: boolean;
  voting_paused: boolean;
  auto_merge_paused: boolean;
  ai_moderation_paused: boolean;
  auto_rotation_paused: boolean;
  read_only_mode: boolean;
}

export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface HubQueueMessage {
  kind:
    | "github_sync"
    | "moderate_listing"
    | "render_og_png"
    | "duel_finalize"
    | "horizon_check";
  swarm_id?: string;
  submission_id?: string;
  notable_result_id?: string;
  enqueued_at: number;
}

/**
 * Worker environment bindings synchronized with wrangler.jsonc.
 * Run `npm run types` after updating bindings in wrangler.jsonc.
 */
export interface Env {
  ASSETS: Fetcher;
  DB: D1Database;
  ARTIFACTS: R2Bucket;
  HUB_SYNC_QUEUE: Queue<HubQueueMessage>;
  AI: Ai;
  RATE_LIMITER: RateLimitBinding;

  // Non-secret runtime vars
  HUB_ENV: HubEnvName;
  HUB_ORIGIN: string;
  HUB_ALLOW_PRIVATE_REPOS: string;
  HUB_TURNSTILE_TEST_MODE: string;
  HUB_STAGING_GATE_REQUIRED: string;
  HUB_ALLOWED_ORGS?: string;

  // Optional Worker secrets (provisioned via `wrangler secret put`)
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  GITHUB_APP_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  TURNSTILE_SECRET_KEY?: string;
  SESSION_SIGNING_KEY?: string;
  OWNER_ADMIN_GITHUB_IDS?: string;
  GROKBOT_BROADCAST_TOKEN?: string;
  HUB_OPS_ADMIN_HMAC_KEY?: string;
}

export interface HealthResponse {
  ok: boolean;
  service: "swarmcns-hub";
  env: HubEnvName;
  db: "ok" | "error";
  timestamp_ms: number;
  error?: string;
}

export interface RuntimeStatusResponse {
  ok: true;
  env: HubEnvName;
  origin: string;
  flags: SystemFlags;
  cached_at_ms: number;
  cache_ttl_ms: number;
}

export interface SystemFlagRow {
  key: string;
  value_json: string;
  updated_at: number;
}
