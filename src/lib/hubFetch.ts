// SPDX-License-Identifier: Apache-2.0
/**
 * Frozen outbound SSRF-allowlisted HTTP client for SwarmCNS Hub.
 *
 * This is the ONLY module in `src/` permitted to invoke global `fetch()`.
 * Enforced statically by `scripts/lint-invariants.mjs`.
 */

import type { Env } from "../types";

export const ALLOWED_HUB_HOSTS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "api.github.com",
    "token.actions.githubusercontent.com",
    "challenges.cloudflare.com",
    "export.arxiv.org",
    "api.crossref.org",
  ]),
);

/**
 * Dedicated SSRF allowlist strictly for optional budget alert email/webhook dispatch.
 * Kept separate so `ALLOWED_HUB_HOSTS` remains frozen at 5 hosts.
 */
export const ALLOWED_BUDGET_ALERT_HOSTS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "api.resend.com",
    "api.postmarkapp.com",
    "hooks.slack.com",
  ]),
);

const GITHUB_OAUTH_TOKEN_URL = "https://github.com/login/oauth/access_token";

export const HUB_FETCH_TIMEOUT_MS = 10_000;
export const HUB_FETCH_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
export const OAUTH_TOKEN_MAX_RESPONSE_BYTES = 64 * 1024;

export type HubFetchErrorCode =
  | "invalid_url"
  | "insecure_protocol"
  | "embedded_credentials"
  | "forbidden_port"
  | "ip_literal_blocked"
  | "host_not_allowlisted"
  | "redirect_blocked"
  | "response_too_large"
  | "timeout";

export class HubFetchError extends Error {
  public readonly code: HubFetchErrorCode;

  constructor(code: HubFetchErrorCode, message: string) {
    super(message);
    this.name = "HubFetchError";
    this.code = code;
  }
}

export type TestHubFetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

let testHubFetchOverride: TestHubFetchFn | null = null;

/**
 * Install or clear a transport override used ONLY when `env.HUB_ENV === "test"`.
 * URL allowlist, HTTPS, redirect blocking, timeout, and response size caps
 * remain strictly enforced even when a test override is active.
 */
export function setTestHubFetch(fetcher: TestHubFetchFn | null): void {
  testHubFetchOverride = fetcher;
}

function isIpLiteralHostname(hostname: string): boolean {
  // IPv6 literals are wrapped in brackets by WHATWG URL parsing.
  if (hostname.includes("[") || hostname.includes("]") || hostname.includes(":")) {
    return true;
  }
  // Standard dotted IPv4 literal.
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    return true;
  }
  // Alternative numeric/hex/octal IPv4 forms (e.g. 2130706433, 0x7f000001).
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$/i.test(hostname)) {
    return true;
  }
  return false;
}

function validatePinnedHttpsUrl(
  rawUrl: string | URL,
  allowlist: ReadonlySet<string>,
): URL {
  let parsed: URL;
  try {
    parsed = rawUrl instanceof URL ? new URL(rawUrl.toString()) : new URL(rawUrl);
  } catch {
    throw new HubFetchError("invalid_url", "Outbound URL is invalid");
  }

  if (parsed.protocol !== "https:") {
    throw new HubFetchError("insecure_protocol", "Outbound requests must use HTTPS");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new HubFetchError("embedded_credentials", "Outbound URL must not embed credentials");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new HubFetchError("forbidden_port", "Outbound URL must use default HTTPS port 443");
  }

  const host = parsed.hostname.toLowerCase();
  if (host.length === 0 || host.endsWith(".")) {
    throw new HubFetchError("host_not_allowlisted", `Host is not allowlisted: ${host}`);
  }
  if (isIpLiteralHostname(host)) {
    throw new HubFetchError("ip_literal_blocked", "Outbound IP literal hosts are forbidden");
  }
  if (!allowlist.has(host)) {
    throw new HubFetchError("host_not_allowlisted", `Outbound host is not allowlisted: ${host}`);
  }
  return parsed;
}

export function validateHubFetchUrl(rawUrl: string | URL): URL {
  return validatePinnedHttpsUrl(rawUrl, ALLOWED_HUB_HOSTS);
}

export function validateBudgetAlertWebhookUrl(rawUrl: string | URL): URL {
  return validatePinnedHttpsUrl(rawUrl, ALLOWED_BUDGET_ALERT_HOSTS);
}

function resolveTransport(env?: { HUB_ENV?: Env["HUB_ENV"] | undefined }): TestHubFetchFn {
  if (env?.HUB_ENV === "test" && testHubFetchOverride !== null) {
    return testHubFetchOverride;
  }
  return (input: RequestInfo | URL, init?: RequestInit) => fetch(input, init);
}

function assertNotRedirect(response: Response): void {
  // HTTP 304 Not Modified is conditional cache validation (If-None-Match), not a redirect.
  if (response.status === 304 && !response.redirected && !response.headers.has("Location")) {
    return;
  }
  if (
    (response.type as string) === "opaqueredirect" ||
    (response.status >= 300 && response.status < 400) ||
    response.redirected
  ) {
    throw new HubFetchError(
      "redirect_blocked",
      `Outbound redirect blocked fail-closed (status ${response.status})`,
    );
  }
}

function wrapBoundedResponse(response: Response, maxBytes: number): Response {
  const clHeader = response.headers.get("Content-Length");
  if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
    const declared = Number.parseInt(clHeader.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      void response.body?.cancel();
      throw new HubFetchError(
        "response_too_large",
        `Outbound response Content-Length exceeds ${maxBytes} bytes`,
      );
    }
  }

  if (response.body === null) {
    return response;
  }

  const sourceReader = response.body.getReader();
  let totalBytes = 0;

  const boundedStream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try {
        chunk = await sourceReader.read();
      } catch (err) {
        controller.error(err);
        return;
      }
      if (chunk.done) {
        controller.close();
        return;
      }
      totalBytes += chunk.value.byteLength;
      if (totalBytes > maxBytes) {
        await sourceReader.cancel("response_too_large");
        controller.error(
          new HubFetchError(
            "response_too_large",
            `Outbound response body exceeded ${maxBytes} bytes`,
          ),
        );
        return;
      }
      controller.enqueue(chunk.value);
    },
    cancel(reason) {
      return sourceReader.cancel(reason);
    },
  });

  return new Response(boundedStream, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

async function executeBoundedFetch(
  url: URL,
  init: RequestInit | undefined,
  env: { HUB_ENV?: Env["HUB_ENV"] | undefined } | undefined,
  maxBytes: number,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const effectiveTimeout = Math.max(1, Math.min(HUB_FETCH_TIMEOUT_MS, timeoutMs));
  let timedOut = false;

  const onCallerAbort = (): void => {
    controller.abort(init?.signal?.reason);
  };

  if (init?.signal) {
    if (init.signal.aborted) {
      controller.abort(init.signal.reason);
    } else {
      init.signal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new HubFetchError("timeout", `Outbound request timed out after ${effectiveTimeout}ms`));
  }, effectiveTimeout);

  const transport = resolveTransport(env);
  try {
    const headers = new Headers(init?.headers);
    if (!headers.has("User-Agent")) {
      headers.set("User-Agent", "swarmcns-hub/1");
    }

    const requestInit: RequestInit = {
      ...init,
      headers,
      redirect: "manual",
      signal: controller.signal,
    };

    const response = await transport(url.toString(), requestInit);
    assertNotRedirect(response);
    return wrapBoundedResponse(response, maxBytes);
  } catch (err) {
    if (err instanceof HubFetchError) {
      throw err;
    }
    if (timedOut) {
      throw new HubFetchError("timeout", `Outbound request timed out after ${effectiveTimeout}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (init?.signal) {
      init.signal.removeEventListener("abort", onCallerAbort);
    }
  }
}

export async function hubFetch(
  rawUrl: string | URL,
  init?: RequestInit,
  env?: Pick<Env, "HUB_ENV">,
  options?: { maxBytes?: number; timeoutMs?: number },
): Promise<Response> {
  const url = validateHubFetchUrl(rawUrl);
  const maxBytes = Math.min(
    HUB_FETCH_MAX_RESPONSE_BYTES,
    Math.max(1, options?.maxBytes ?? HUB_FETCH_MAX_RESPONSE_BYTES),
  );
  const timeoutMs = options?.timeoutMs ?? HUB_FETCH_TIMEOUT_MS;
  return executeBoundedFetch(url, init, env, maxBytes, timeoutMs);
}

/**
 * Dedicated pinned exchange for GitHub OAuth PKCE code -> access token.
 * Keeps `ALLOWED_HUB_HOSTS` / `hubFetch()` frozen strictly at 5 hosts so arbitrary
 * `github.com` paths remain blocked everywhere in the Worker.
 */
export async function exchangeGitHubOAuthCode(
  body: URLSearchParams,
  env?: Pick<Env, "HUB_ENV">,
): Promise<Response> {
  const url = new URL(GITHUB_OAUTH_TOKEN_URL);
  return executeBoundedFetch(
    url,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: body.toString(),
    },
    env,
    OAUTH_TOKEN_MAX_RESPONSE_BYTES,
    HUB_FETCH_TIMEOUT_MS,
  );
}

/**
 * Dedicated pinned dispatch for optional budget alert email/webhook notifications.
 * Enforces `ALLOWED_BUDGET_ALERT_HOSTS`, HTTPS/443, no IP literals, no redirects,
 * timeout, and bounded response while honoring `HUB_ENV === "test"` transport override.
 */
export async function sendBudgetAlertWebhook(
  rawUrl: string | URL,
  payload: Record<string, unknown>,
  env?: Partial<Pick<Env, "HUB_ENV" | "BUDGET_ALERT_WEBHOOK_TOKEN">>,
): Promise<Response> {
  const url = validateBudgetAlertWebhookUrl(rawUrl);
  const headers = new Headers({
    Accept: "application/json",
    "Content-Type": "application/json",
  });
  const token = env?.BUDGET_ALERT_WEBHOOK_TOKEN?.trim();
  if (token) {
    if (url.hostname.toLowerCase() === "api.postmarkapp.com") {
      headers.set("X-Postmark-Server-Token", token);
    } else {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }
  return executeBoundedFetch(
    url,
    {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    },
    env,
    OAUTH_TOKEN_MAX_RESPONSE_BYTES,
    HUB_FETCH_TIMEOUT_MS,
  );
}

export async function readResponseJsonBounded<T = unknown>(
  response: Response,
  maxBytes: number = HUB_FETCH_MAX_RESPONSE_BYTES,
): Promise<T> {
  if (response.body === null) {
    throw new HubFetchError("response_too_large", "Expected JSON response body");
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const chunk = await reader.read();
    if (chunk.done) break;
    total += chunk.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel("response_too_large");
      throw new HubFetchError(
        "response_too_large",
        `Response JSON exceeded ${maxBytes} bytes`,
      );
    }
    chunks.push(chunk.value);
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(combined);
  return JSON.parse(text) as T;
}
