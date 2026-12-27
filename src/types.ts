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

export type AbuseTuningFlagKey =
  | "abuse_quarantine_k"
  | "abuse_hard_pause_multiplier"
  | "abuse_steward_hold_min_watchers";

export type SpendGuardFlagKey =
  | "max_daily_attestations_global"
  | "max_daily_attestations_per_swarm"
  | "max_daily_og_renders_global"
  | "auto_trip_read_only_on_volume_spike"
  | "monthly_budget_ceiling_usd"
  | "budget_alert_tier1_usd"
  | "budget_alert_tier2_usd"
  | "budget_alert_tier3_usd"
  | "budget_alert_tier4_usd"
  | "budget_soft_throttle_outlier_share_pct"
  | "budget_soft_throttle_daily_cap"
  | "budget_soft_throttle_retry_after_s"
  | "budget_ceiling_retry_after_s"
  | "budget_alert_email_enabled"
  | "budget_auto_read_only_at_ceiling";

export type AdminFlagKey = SystemFlagKey | AbuseTuningFlagKey | SpendGuardFlagKey;

export interface UserAuthz {
  is_owner_admin: boolean;
  admin_scopes: string[];
  steward_scopes: string[];
}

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
    | "sync_repo_batch"
    | "moderate_listing"
    | "retry_layer_b"
    | "coalesce_counters"
    | "refresh_rollups"
    | "graduate_submission"
    | "render_og_png"
    | "duel_finalize"
    | "horizon_check";
  swarm_id?: string;
  swarm_ids?: string[];
  submission_id?: string;
  notable_result_id?: string;
  attempt?: number;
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
  HUB_OG_QUEUE?: Queue<HubQueueMessage>;
  AI: Ai;
  RATE_LIMITER: RateLimitBinding;
  SEARCH_RATE_LIMITER?: RateLimitBinding;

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
  GITHUB_SYNC_TOKEN?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  SESSION_SIGNING_KEY?: string;
  OWNER_ADMIN_GITHUB_IDS?: string;
  GROKBOT_BROADCAST_TOKEN?: string;
  HUB_OPS_ADMIN_HMAC_KEY?: string;
  STAGING_GATE_KEY?: string;
  BUDGET_ALERT_WEBHOOK_URL?: string;
  BUDGET_ALERT_WEBHOOK_TOKEN?: string;
  BUDGET_ALERT_EMAIL_TO?: string;
  BUDGET_ALERT_EMAIL_FROM?: string;
}

export interface HealthResponse {
  ok: boolean;
  service: "swarmcns-hub";
  version: string;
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
  turnstile?: {
    site_key: string | null;
    test_mode: boolean;
  };
}

export interface SystemFlagRow {
  key: string;
  value_json: string;
  updated_at: number;
}

export type AccountState = "shadow_unclaimed" | "active" | "suspended";
export type EligibilityTier =
  | "probationary"
  | "voter_eligible"
  | "ranked_eligible"
  | "suspended";

export interface AuthenticatedUser {
  id: string;
  github_id: number;
  handle: string;
  display_name: string | null;
  avatar_url: string | null;
  account_state: AccountState;
  eligibility_tier: EligibilityTier;
  is_admin: boolean;
  total_cred: number;
  community_cred: number;
  claimed_at: number | null;
}

export interface AuthenticatedSession {
  tokenHash: string;
  csrfSecretHash: string;
  expiresAt: number;
  user: AuthenticatedUser;
}

export interface VerifiedOidcClaims {
  iss: string;
  aud: string;
  jti: string;
  exp: number;
  nbf: number | null;
  iat: number;
  repository: string;
  repository_id: number;
  repository_owner: string;
  repository_visibility: "public" | "private" | "internal";
  run_id: number;
  run_attempt: number;
  sha: string;
  ref: string;
  job_workflow_ref: string;
  job_workflow_sha: string;
  runner_environment: string;
}
