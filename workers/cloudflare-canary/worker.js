/**
 * KYUU v0.1 — Passive Canary Callback Cloudflare Worker
 * SPDX-License-Identifier: LicenseRef-MINTNC-1.0
 *
 * Security & Privacy Boundaries:
 *   1. Passive trap receiver only: records incoming decoy requests and forwards
 *      signed telemetry to `kyuu serve`. Performs ZERO active probing, scanning,
 *      or hack-back against the caller.
 *   2. Zero Cloudflare management credentials: no Cloudflare API token or account
 *      credential is ever stored in Worker code, bindings, or environment secrets.
 *      Only `KYUU_WEBHOOK_URL` and `KYUU_WEBHOOK_HMAC_SECRET` are configured.
 *   3. Untrusted attacker input handling: User-Agent, headers, paths, and body
 *      previews are strictly truncated and stripped of control characters before
 *      forwarding so downstream logs and optional LLM briefs stay bounded.
 */

const MAX_UA_LENGTH = 256;
const MAX_PATH_LENGTH = 256;
const MAX_BODY_PREVIEW = 256;
const MAX_ID_LENGTH = 96;
const FORWARD_TIMEOUT_MS = 4000;

const encoder = new TextEncoder();

/**
 * Truncates untrusted strings and strips ASCII control characters (0x00-0x1F, 0x7F).
 */
function sanitizeUntrusted(value, maxLen) {
  if (typeof value !== "string" || value.length === 0) {
    return "";
  }
  const cleaned = value.replace(/[\x00-\x1F\x7F]+/g, " ").trim();
  if (cleaned.length <= maxLen) {
    return cleaned;
  }
  return cleaned.slice(0, maxLen) + "...[truncated]";
}

/**
 * Computes lowercase hex SHA-256 digest of a UTF-8 string.
 */
async function sha256Hex(input) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return bufferToHex(digest);
}

/**
 * Computes lowercase hex HMAC-SHA256 over `message` using `secret`.
 */
async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bufferToHex(sig);
}

function bufferToHex(buf) {
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Extracts decoy tier ("internal" | "external"), decoy/route ID, and safe
 * credential metadata without echoing raw high-entropy secrets in clear text.
 */
async function classifyCanaryHit(request, url) {
  const segments = url.pathname.split("/").filter(Boolean);
  let tier = "external";
  let decoyId = "route:" + sanitizeUntrusted(url.pathname, MAX_ID_LENGTH);
  let decoyKind = "proxy_decoy_route";

  // Explicit path routing (decoys of v0.7.1 and before use /canary/ in place of /relay/):
  //   /relay/internal/<decoy_id> -> internal fake .env API endpoint
  //   /relay/doc/<decoy_id>      -> internal fake ops runbook callback
  //   /relay/external/<route_id> -> external reverse-proxy decoy route
  if ((segments[0] === "relay" || segments[0] === "canary") && segments.length >= 2) {
    const sub = segments[1];
    const idPart = sanitizeUntrusted(segments.slice(2).join("/") || "default", MAX_ID_LENGTH);
    if (sub === "internal") {
      tier = "internal";
      decoyKind = "fake_env_api";
      decoyId = idPart;
    } else if (sub === "doc") {
      tier = "internal";
      decoyKind = "fake_ops_doc";
      decoyId = idPart;
    } else if (sub === "external") {
      tier = "external";
      decoyKind = "proxy_decoy_route";
      decoyId = idPart;
    }
  }

  // Extract presented decoy token/key (if any) and hash it so we identify exact
  // fake credentials used by an intruder without logging raw arbitrary tokens.
  const authHeader = request.headers.get("authorization") || "";
  const apiKeyHeader = request.headers.get("x-api-key") || "";
  const queryToken = url.searchParams.get("token") || url.searchParams.get("api_key") || "";
  const rawCred = (authHeader.replace(/^Bearer\s+/i, "") || apiKeyHeader || queryToken).trim();

  let credentialUsed = null;
  if (rawCred.length > 0) {
    // Any use of a KYUU issued internal token upgrades classification to internal.
    if (rawCred.startsWith("kyuu_decoy_")) {
      tier = "internal";
      if (decoyKind === "proxy_decoy_route") {
        decoyKind = "fake_env_credential";
      }
    }
    const digest = await sha256Hex(rawCred);
    const prefix = sanitizeUntrusted(rawCred.slice(0, 16), 16);
    credentialUsed = {
      prefix,
      sha256: digest,
      source: authHeader ? "authorization_header" : apiKeyHeader ? "x_api_key_header" : "query_param"
    };
  }

  const explicitRoute = request.headers.get("x-kyuu-decoy-route");
  if (explicitRoute && tier === "external") {
    decoyId = "route:" + sanitizeUntrusted(explicitRoute, MAX_ID_LENGTH);
  }

  const isSelfTest = request.headers.get("x-kyuu-self-test") === "1" || url.searchParams.get("kyuu_selftest") === "1";

  return { tier, decoyKind, decoyId, credentialUsed, isSelfTest };
}

/**
 * Builds a bounded, sanitized summary of the HTTP request.
 */
async function buildRequestSummary(request, url) {
  const contentType = sanitizeUntrusted(request.headers.get("content-type") || "", 96);
  const queryKeys = Array.from(new Set(Array.from(url.searchParams.keys())))
    .slice(0, 16)
    .map((k) => sanitizeUntrusted(k, 48));

  let bodyLength = 0;
  let bodyPreview = "";
  if (request.method !== "GET" && request.method !== "HEAD") {
    try {
      const buf = await request.clone().arrayBuffer();
      bodyLength = buf.byteLength;
      const slice = buf.slice(0, MAX_BODY_PREVIEW);
      const decoded = new TextDecoder("utf-8", { fatal: false }).decode(slice);
      bodyPreview = sanitizeUntrusted(decoded, MAX_BODY_PREVIEW);
    } catch (_) {
      bodyPreview = "[unreadable_body]";
    }
  }

  return {
    method: sanitizeUntrusted(request.method, 16),
    path: sanitizeUntrusted(url.pathname, MAX_PATH_LENGTH),
    host: sanitizeUntrusted(url.hostname, 128),
    query_keys: queryKeys,
    content_type: contentType,
    body_bytes: bodyLength,
    body_preview: bodyPreview
  };
}

/**
 * Forwards HMAC-SHA256 authenticated JSON telemetry to `kyuu serve`.
 */
async function forwardToKyuuServe(env, eventPayload) {
  if (!env || !env.KYUU_WEBHOOK_URL || !env.KYUU_WEBHOOK_HMAC_SECRET) {
    return;
  }

  const timestampSec = Math.floor(Date.now() / 1000).toString();
  const bodyJson = JSON.stringify(eventPayload);
  const canonical = `${timestampSec}.${bodyJson}`;
  const signature = await hmacSha256Hex(env.KYUU_WEBHOOK_HMAC_SECRET, canonical);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FORWARD_TIMEOUT_MS);
  try {
    await fetch(env.KYUU_WEBHOOK_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "kyuu-cloudflare-canary/0.1",
        "X-Kyuu-Timestamp": timestampSec,
        "X-Kyuu-Signature": `sha256=${signature}`,
        "X-Kyuu-Trap-Tier": eventPayload.tier
      },
      body: bodyJson,
      signal: controller.signal
    });
  } catch (_) {
    // Fail closed and silently: never leak backend webhook details to caller.
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/_kyuu/healthz") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
      });
    }

    const receivedAt = new Date().toISOString();
    const cf = request.cf || {};
    const { tier, decoyKind, decoyId, credentialUsed, isSelfTest } = await classifyCanaryHit(request, url);
    const requestSummary = await buildRequestSummary(request, url);

    const payload = {
      schema_version: "1.0",
      event_id: crypto.randomUUID(),
      timestamp: receivedAt,
      tier,
      decoy_kind: decoyKind,
      decoy_id: decoyId,
      self_test: isSelfTest,
      source: {
        ip: sanitizeUntrusted(request.headers.get("cf-connecting-ip") || "", 64) || "unknown",
        asn: typeof cf.asn === "number" ? cf.asn : null,
        as_organization: sanitizeUntrusted(cf.asOrganization || "", 128) || "Unknown",
        country: sanitizeUntrusted(cf.country || "", 8) || "Unknown",
        region: sanitizeUntrusted(cf.region || "", 64) || "",
        colo: sanitizeUntrusted(cf.colo || "", 16) || ""
      },
      user_agent: sanitizeUntrusted(request.headers.get("user-agent") || "", MAX_UA_LENGTH),
      credential_used: credentialUsed,
      request_summary: requestSummary
    };

    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(forwardToKyuuServe(env, payload));
    } else {
      await forwardToKyuuServe(env, payload);
    }

    // Return realistic, inert responses without revealing canary status.
    if (tier === "internal") {
      return new Response(
        JSON.stringify({ error: "invalid_token", message: "Authentication token expired or revoked." }),
        {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
          }
        }
      );
    }

    return new Response("Not Found\n", {
      status: 404,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }
};
