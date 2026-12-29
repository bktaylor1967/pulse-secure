// PulseSecure Centralized Authentication, RBAC & Client Scope Enforcement
// All logins, roles, app access, and per-client permissions are controlled by Pulse Home (home.bk-designs.com).

import { nowIso, timingSafeEqualStr } from "./crypto.js";

export const SESSION_COOKIE = "pulse_secure_session";

function parseCookies(request) {
  const h = request.headers.get("Cookie") || "";
  const out = {};
  for (const part of h.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function parseJsonSafe(val, fallback) {
  if (val === null || val === undefined || val === "") return fallback;
  if (typeof val !== "string") return val;
  try { return JSON.parse(val); } catch { return fallback; }
}

export async function getSessionUser(request, env) {
  const tok = parseCookies(request)[SESSION_COOKIE];
  if (!tok) return null;
  const row = await env.DB.prepare("SELECT * FROM sessions WHERE token=?").bind(tok).first();
  if (!row || row.expires_at < nowIso()) return null;
  return {
    email: row.email,
    full_name: row.full_name,
    role: row.role,
    is_admin: Boolean(row.is_admin),
    allowed_clients: parseJsonSafe(row.allowed_clients, ["all"]),
    auth_via: "sso_session",
  };
}

export async function authenticateRequest(request, env, settings) {
  // 1. Pulse Home SSO browser session cookie
  const sessUser = await getSessionUser(request, env);
  if (sessUser) return sessUser;

  // 2. Trusted server-to-server PulseRMM proxy / integration token
  const authHdr = request.headers.get("Authorization") || "";
  const providedTok = (
    request.headers.get("X-PulseSecure-Token") ||
    (authHdr.startsWith("Bearer ") ? authHdr.slice(7) : "")
  ).trim();
  const expectedTok = String(settings?.pulsermm_api_token || "").trim();
  if (providedTok && expectedTok && timingSafeEqualStr(providedTok, expectedTok)) {
    const email = (request.headers.get("X-Pulse-User-Email") || "pulsermm@integration").trim().toLowerCase();
    const isAdminHdr = request.headers.get("X-Pulse-User-Admin");
    const allowedHdr = request.headers.get("X-Pulse-Allowed-Clients");
    return {
      email,
      full_name: request.headers.get("X-Pulse-User-Name") || email,
      role: isAdminHdr === "0" || isAdminHdr === "false" ? "technician" : "master_admin",
      is_admin: isAdminHdr === null ? true : !(isAdminHdr === "0" || isAdminHdr === "false"),
      allowed_clients: allowedHdr ? parseJsonSafe(allowedHdr, ["all"]) : ["all"],
      auth_via: "integration_token",
    };
  }
  return null;
}

export async function resolveAllowedOrgIds(env, user) {
  const raw = Array.isArray(user?.allowed_clients) ? user.allowed_clients : [];
  if (raw.includes("all")) return null; // unrestricted
  if (raw.length === 0) return [];
  const norm = new Set(raw.map((v) => String(v || "").trim().toLowerCase()).filter(Boolean));
  const orgs = (await env.DB.prepare("SELECT id, name, code, pulsermm_site_id FROM organizations").all()).results || [];
  const matched = [];
  for (const o of orgs) {
    const keys = [
      o.id,
      o.pulsermm_site_id,
      o.code,
      o.name,
      o.code ? `org-${String(o.code).toLowerCase()}` : "",
    ]
      .map((x) => String(x || "").trim().toLowerCase())
      .filter(Boolean);
    if (keys.some((k) => norm.has(k))) matched.push(o.id);
  }
  return matched;
}

export function canAccessOrg(allowedOrgIds, orgId) {
  if (allowedOrgIds === null) return true;
  return allowedOrgIds.includes(orgId);
}

export function buildOrgFilter(allowedOrgIds, requestedOrgId = "", col = "org_id") {
  const reqId = String(requestedOrgId || "").trim();
  if (reqId) {
    if (allowedOrgIds !== null && !allowedOrgIds.includes(reqId)) {
      return { forbidden: true, sql: "1=0", params: [] };
    }
    return { forbidden: false, sql: `${col}=?`, params: [reqId] };
  }
  if (allowedOrgIds === null) {
    return { forbidden: false, sql: "", params: [] };
  }
  if (allowedOrgIds.length === 0) {
    return { forbidden: false, sql: "1=0", params: [] };
  }
  return {
    forbidden: false,
    sql: `${col} IN (${allowedOrgIds.map(() => "?").join(",")})`,
    params: [...allowedOrgIds],
  };
}

export async function handleSyncUserWebhook(request, env, settings, logAudit) {
  const provided = (request.headers.get("X-PulseHome-Secret") || "").trim();
  const expected = String(settings?.sso_signing_secret || "").trim();
  if (!provided || !expected || !timingSafeEqualStr(provided, expected)) {
    return { status: 401, data: { error: "Unauthorized Pulse Home sync secret." } };
  }
  let body = {};
  try { body = await request.json(); } catch {}
  const email = String(body.email || "").trim().toLowerCase();
  if (!email) return { status: 400, data: { error: "email is required" } };

  const isActive = body.is_active !== false;
  const allowedApps = Array.isArray(body.allowed_apps) ? body.allowed_apps : ["all"];
  const hasApp = allowedApps.includes("all") || allowedApps.includes("pulsesecure");

  if (!isActive || !hasApp) {
    const res = await env.DB.prepare("DELETE FROM sessions WHERE lower(email)=?").bind(email).run();
    if (typeof logAudit === "function") {
      await logAudit(env, "pulse-home", "sso.session_revoked", email, `Revoked PulseSecure session(s) (active=${isActive}, apps=${allowedApps.join(",")})`);
    }
    return { status: 200, data: { ok: true, revoked: true, deleted: res.meta?.changes || 0 } };
  }

  const mergedClients = Array.from(
    new Set([
      ...(Array.isArray(body.allowed_clients) ? body.allowed_clients : ["all"]),
      ...(Array.isArray(body.allowed_client_sites) ? body.allowed_client_sites : []),
    ]),
  );
  const res = await env.DB.prepare(
    "UPDATE sessions SET allowed_clients=?, is_admin=COALESCE(?, is_admin), role=COALESCE(?, role) WHERE lower(email)=?",
  )
    .bind(
      JSON.stringify(mergedClients.length ? mergedClients : ["all"]),
      body.is_admin !== undefined ? (body.is_admin ? 1 : 0) : null,
      body.role ? String(body.role) : null,
      email,
    )
    .run();
  if (typeof logAudit === "function") {
    await logAudit(env, "pulse-home", "sso.permissions_synced", email, `Updated live session clients=${mergedClients.join(",")}`);
  }
  return { status: 200, data: { ok: true, updated: res.meta?.changes || 0 } };
}
