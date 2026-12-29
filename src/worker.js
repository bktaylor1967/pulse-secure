// PulseSecure — Multi-Tenant MSP Security Posture, Domain & Email Security,
// External Attack Surface & Dark Web Monitoring Platform (Cloudflare Worker + D1 + Assets)

import { nowIso, randomHex, randomId, scoreToGrade, verifyPulseHomeSsoToken } from "./crypto.js";
import { normalizeDomain, runFullDomainScan, scanLookalikeDomains } from "./dns_scanner.js";
import { checkPwnedPassword, runDarkWebScan } from "./darkweb_scanner.js";
import { buildExecutiveReportHtml, evaluateOrgCompliance, recomputeOrgScore } from "./compliance.js";
import {
  authenticateRequest,
  buildOrgFilter,
  canAccessOrg,
  getSessionUser,
  handleSyncUserWebhook,
  resolveAllowedOrgIds,
  SESSION_COOKIE,
} from "./auth_guard.js";

const APP_VERSION = "1.1.0";
const SESSION_TTL_SEC = 7 * 24 * 3600;
const SECRET_SETTING_KEYS = new Set([
  "sso_signing_secret",
  "pulsermm_api_token",
  "hibp_api_key",
  "shodan_api_key",
  "dehashed_api_key",
  "virustotal_api_key",
]);

function logEvent(level, event, data = {}) {
  const line = JSON.stringify({ ts: nowIso(), service: "pulse-secure", level, event, ...data });
  if (level === "error") console.error(line);
  else console.log(line);
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-PulseSecure-Token",
    "Access-Control-Allow-Credentials": origin !== "*" ? "true" : "false",
    "Vary": "Origin",
  };
}

function jsonResp(request, data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...corsHeaders(request),
      ...extra,
    },
  });
}

function errResp(request, msg, status = 400) {
  return jsonResp(request, { error: String(msg || "Error") }, status);
}

async function readJson(request) {
  try {
    const txt = await request.text();
    if (!txt) return {};
    const parsed = JSON.parse(txt);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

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

async function getSettingsMap(env) {
  const rows = (await env.DB.prepare("SELECT key, value FROM settings").all()).results || [];
  const map = {
    pulsermm_url: "https://pulsermm.bk-designs.com",
    pulsepatch_url: "https://pulsepatch.bk-designs.com",
    pulsehome_url: "https://home.bk-designs.com",
    auto_ticket_critical: "true",
    pulsermm_api_token: "",
    sso_signing_secret: "",
    hibp_api_key: "",
    shodan_api_key: "",
    dehashed_email: "",
    dehashed_api_key: "",
    virustotal_api_key: "",
    last_cron_at: "",
  };
  for (const r of rows) map[r.key] = String(r.value ?? "");
  return map;
}

async function setSetting(env, key, value) {
  await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").bind(key, String(value ?? "")).run();
}

async function logAudit(env, actor, action, target = "", detail = "") {
  try {
    await env.DB.prepare("INSERT INTO audit_log (id, actor, action, target, detail, created_at) VALUES (?,?,?,?,?,?)")
      .bind(randomId("aud"), String(actor || "system"), action, String(target || ""), String(detail || ""), nowIso())
      .run();
  } catch {}
}

async function escalateToPulseRmm(env, settings, payload) {
  const rmmBase = (settings.pulsermm_url || "https://pulsermm.bk-designs.com").replace(/\/+$/, "");
  const token = settings.pulsermm_api_token || "";
  if (!token) {
    return { ok: false, error: "PulseRMM integration token not configured in Settings." };
  }
  try {
    const res = await fetch(`${rmmBase}/api/integrations/pulsesecure/ticket`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PulseSecure-Token": token,
        "User-Agent": "PulseSecure/1.0",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(7000),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return { ok: false, error: data.error || `PulseRMM HTTP ${res.status}` };
    return { ok: true, ticket_id: data.ticket_id || data.ticket_number || "created", data };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
}

async function persistDomainScanResult(env, domainRow, scan, settings, actor = "system") {
  const now = scan.scanned_at || nowIso();

  // Save full historical scan
  await env.DB.prepare(
    `INSERT INTO domain_scans (
      id, domain_id, org_id, score, grade, summary_json, dns_json, email_auth_json,
      http_headers_json, tls_json, rdap_json, reputation_json, findings_json, scanned_at
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  )
    .bind(
      scan.scan_id,
      domainRow.id,
      domainRow.org_id,
      scan.score,
      scan.grade,
      JSON.stringify({ breakdown: scan.breakdown, extra_intel: scan.extra_intel || {} }),
      JSON.stringify(scan.dns),
      JSON.stringify(scan.email_auth),
      JSON.stringify(scan.http_headers),
      JSON.stringify(scan.tls),
      JSON.stringify(scan.rdap),
      JSON.stringify(scan.reputation),
      JSON.stringify(scan.findings),
      now,
    )
    .run();

  // Upsert subdomains
  for (const sub of scan.subdomains || []) {
    await env.DB.prepare(
      `INSERT INTO subdomains (
        id, domain_id, org_id, hostname, source, resolved_ips, cname_target,
        tls_issuer, tls_not_after, takeover_risk, first_seen_at, last_seen_at
      ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(domain_id, hostname) DO UPDATE SET
        resolved_ips=excluded.resolved_ips,
        cname_target=excluded.cname_target,
        tls_issuer=CASE WHEN excluded.tls_issuer != '' THEN excluded.tls_issuer ELSE subdomains.tls_issuer END,
        tls_not_after=COALESCE(excluded.tls_not_after, subdomains.tls_not_after),
        takeover_risk=excluded.takeover_risk,
        last_seen_at=excluded.last_seen_at`,
    )
      .bind(
        randomId("sub"),
        domainRow.id,
        domainRow.org_id,
        sub.hostname,
        sub.source || "crt.sh",
        JSON.stringify(sub.resolved_ips || []),
        sub.cname_target || "",
        sub.tls_issuer || "",
        sub.tls_not_after || null,
        sub.takeover_risk || "none",
        now,
        now,
      )
      .run();
  }

  // Upsert open findings and auto-resolve ones no longer present for this domain
  const activeFps = new Set();
  for (const f of scan.findings || []) {
    activeFps.add(f.fingerprint);
    await env.DB.prepare(
      `INSERT INTO security_findings (
        id, org_id, domain_id, category, severity, title, description, remediation,
        status, fingerprint, first_seen_at, last_seen_at
      ) VALUES (?,?,?,?,?,?,?,?, 'open', ?,?,?)
      ON CONFLICT(fingerprint) DO UPDATE SET
        severity=excluded.severity,
        title=excluded.title,
        description=excluded.description,
        remediation=excluded.remediation,
        status=CASE WHEN security_findings.status='accepted_risk' THEN 'accepted_risk' ELSE 'open' END,
        last_seen_at=excluded.last_seen_at`,
    )
      .bind(
        randomId("fnd"),
        domainRow.org_id,
        domainRow.id,
        f.category,
        f.severity,
        f.title,
        f.description,
        f.remediation,
        f.fingerprint,
        now,
        now,
      )
      .run();
  }

  const prevOpen = (await env.DB.prepare("SELECT id, fingerprint FROM security_findings WHERE domain_id=? AND status='open'").bind(domainRow.id).all()).results || [];
  for (const prev of prevOpen) {
    if (!activeFps.has(prev.fingerprint)) {
      await env.DB.prepare("UPDATE security_findings SET status='resolved', last_seen_at=? WHERE id=?").bind(now, prev.id).run();
    }
  }

  // Update domain summary row
  const openCountRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM security_findings WHERE domain_id=? AND status='open'").bind(domainRow.id).first();
  await env.DB.prepare(
    `UPDATE domains SET
      score=?, grade=?, spf_status=?, dkim_status=?, dmarc_status=?, dmarc_policy=?,
      dnssec_enabled=?, ssl_valid=?, ssl_expires_at=?, headers_score=?, blacklisted=?,
      open_findings=?, last_scan_at=?
     WHERE id=?`,
  )
    .bind(
      scan.score,
      scan.grade,
      scan.email_auth.spf.status,
      scan.email_auth.dkim.status,
      scan.email_auth.dmarc.status,
      scan.email_auth.dmarc.policy || "none",
      scan.dns.dnssec_enabled ? 1 : 0,
      scan.http_headers.https_reachable ? 1 : 0,
      scan.tls?.not_after || null,
      scan.http_headers.headers_score || 0,
      scan.reputation.blacklisted ? 1 : 0,
      Number(openCountRow?.c || 0),
      now,
      domainRow.id,
    )
    .run();

  await evaluateOrgCompliance(env, domainRow.org_id);
  const orgStats = await recomputeOrgScore(env, domainRow.org_id);

  // Auto-escalate critical findings to PulseRMM SecOps board if enabled
  if (settings.auto_ticket_critical === "true" && settings.pulsermm_api_token) {
    const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(domainRow.org_id).first();
    const critRows = (
      await env.DB.prepare(
        "SELECT * FROM security_findings WHERE domain_id=? AND status='open' AND severity='critical' AND (ticket_id IS NULL OR ticket_id='') LIMIT 3",
      )
        .bind(domainRow.id)
        .all()
    ).results || [];
    for (const cf of critRows) {
      const esc = await escalateToPulseRmm(env, settings, {
        site_id: org?.pulsermm_site_id || "",
        org_name: org?.name || "",
        severity: "critical",
        subject: `[PulseSecure] ${cf.title}`,
        description: `${cf.description}\n\nRecommended Remediation:\n${cf.remediation}\n\nSource: PulseSecure Domain Scanner (${domainRow.domain})`,
        fingerprint: cf.fingerprint,
      });
      if (esc.ok && esc.ticket_id) {
        await env.DB.prepare("UPDATE security_findings SET ticket_id=? WHERE id=?").bind(String(esc.ticket_id), cf.id).run();
      }
    }
  }

  await logAudit(env, actor, "domain.scan", domainRow.domain, `Score ${scan.score}/100 (${scan.grade}), ${scan.findings.length} finding(s), ${scan.subdomains.length} subdomain(s)`);
  return { scan, org_stats: orgStats };
}

async function persistDarkWebResult(env, targetRow, result, settings, actor = "system") {
  const now = result.checked_at || nowIso();
  let newCount = 0;

  for (const ex of result.exposures || []) {
    const exists = await env.DB.prepare("SELECT id FROM darkweb_exposures WHERE fingerprint=?").bind(ex.fingerprint).first();
    if (!exists) newCount++;
    await env.DB.prepare(
      `INSERT INTO darkweb_exposures (
        id, target_id, org_id, source, breach_name, breach_date, exposed_email, exposed_domain,
        data_classes, severity, status, summary, raw_json, fingerprint, detected_at, updated_at
      ) VALUES (?,?,?,?,?,?,?,?,?,?, 'new', ?,?,?,?,?)
      ON CONFLICT(fingerprint) DO UPDATE SET
        summary=excluded.summary,
        data_classes=excluded.data_classes,
        raw_json=excluded.raw_json,
        updated_at=excluded.updated_at`,
    )
      .bind(
        randomId("exp"),
        targetRow.id,
        targetRow.org_id,
        ex.source,
        ex.breach_name,
        ex.breach_date || null,
        ex.exposed_email || "",
        ex.exposed_domain || "",
        JSON.stringify(ex.data_classes || []),
        ex.severity || "medium",
        ex.summary || "",
        JSON.stringify(ex.raw || {}),
        ex.fingerprint,
        now,
        now,
      )
      .run();
  }

  const cntRow = await env.DB.prepare(
    "SELECT COUNT(*) AS c FROM darkweb_exposures WHERE target_id=? AND status NOT IN ('mitigated','false_positive')",
  )
    .bind(targetRow.id)
    .first();

  await env.DB.prepare("UPDATE darkweb_targets SET last_checked_at=?, exposure_count=? WHERE id=?")
    .bind(now, Number(cntRow?.c || 0), targetRow.id)
    .run();

  await evaluateOrgCompliance(env, targetRow.org_id);
  const orgStats = await recomputeOrgScore(env, targetRow.org_id);

  // Auto-escalate critical exposures if enabled
  if (targetRow.auto_ticket && settings.auto_ticket_critical === "true" && settings.pulsermm_api_token) {
    const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(targetRow.org_id).first();
    const critEx = (
      await env.DB.prepare(
        "SELECT * FROM darkweb_exposures WHERE target_id=? AND status='new' AND severity='critical' AND (ticket_id IS NULL OR ticket_id='') LIMIT 3",
      )
        .bind(targetRow.id)
        .all()
    ).results || [];
    for (const ce of critEx) {
      const esc = await escalateToPulseRmm(env, settings, {
        site_id: org?.pulsermm_site_id || "",
        org_name: org?.name || "",
        severity: "critical",
        subject: `[PulseSecure Dark Web] ${ce.breach_name} (${ce.exposed_email || ce.exposed_domain})`,
        description: `${ce.summary}\n\nSource: ${ce.source}\nExposed Data: ${ce.data_classes}\n\nAction Required: Force password reset, revoke active sessions, verify MFA.`,
        fingerprint: ce.fingerprint,
      });
      if (esc.ok && esc.ticket_id) {
        await env.DB.prepare("UPDATE darkweb_exposures SET ticket_id=? WHERE id=?").bind(String(esc.ticket_id), ce.id).run();
      }
    }
  }

  await logAudit(env, actor, "darkweb.scan", targetRow.target_value, `Checked ${result.feeds.length} feed(s), ${result.exposures.length} exposure(s) (${newCount} new)`);
  return { result, new_exposures: newCount, org_stats: orgStats };
}

async function syncClientsFromPulseRmm(env, settings, actor = "system") {
  const rmmBase = (settings.pulsermm_url || "https://pulsermm.bk-designs.com").replace(/\/+$/, "");
  const patchBase = (settings.pulsepatch_url || "https://pulsepatch.bk-designs.com").replace(/\/+$/, "");
  const token = settings.pulsermm_api_token || "";
  const now = nowIso();
  let sites = [];

  // Try PulseRMM dedicated pulsesecure export first
  if (token) {
    try {
      const r = await fetch(`${rmmBase}/api/integrations/pulsesecure/export`, {
        headers: { "X-PulseSecure-Token": token, "User-Agent": "PulseSecure/1.0" },
        signal: AbortSignal.timeout(7000),
      });
      if (r.ok) {
        const d = await r.json();
        if (Array.isArray(d.sites)) sites = d.sites;
      }
    } catch {}
  }

  // Fallback: fetch organizations from PulsePatch if PulseRMM token isn't linked yet
  if (sites.length === 0) {
    try {
      const r = await fetch(`${patchBase}/api/organizations`, {
        headers: { "User-Agent": "PulseSecure/1.0" },
        signal: AbortSignal.timeout(6000),
      });
      if (r.ok) {
        const d = await r.json();
        if (Array.isArray(d.organizations)) {
          sites = d.organizations.map((o) => ({
            id: o.pulsermm_site_id || o.id,
            name: o.name,
            code: o.code || "",
            domain: "",
          }));
        }
      }
    } catch {}
  }

  let syncedOrgs = 0;
  let domainsAdded = 0;
  let targetsAdded = 0;

  for (const s of sites) {
    const siteId = String(s.id || "").trim();
    const name = String(s.name || "").trim();
    if (!name) continue;
    const code = String(s.code || "").trim().toUpperCase();
    const rawDom = String(s.domain || "").split(",")[0].trim();
    const cleanDom = normalizeDomain(rawDom);

    let existing = siteId
      ? await env.DB.prepare("SELECT * FROM organizations WHERE pulsermm_site_id=?").bind(siteId).first()
      : null;
    if (!existing && code) {
      existing = await env.DB.prepare("SELECT * FROM organizations WHERE lower(code)=lower(?)").bind(code).first();
    }
    if (!existing) {
      existing = await env.DB.prepare("SELECT * FROM organizations WHERE lower(name)=lower(?)").bind(name).first();
    }

    let orgId = existing?.id;
    if (existing) {
      await env.DB.prepare(
        "UPDATE organizations SET name=?, code=?, pulsermm_site_id=?, primary_domain=CASE WHEN ?!='' THEN ? ELSE primary_domain END, updated_at=? WHERE id=?",
      )
        .bind(name, code || existing.code, siteId || existing.pulsermm_site_id, cleanDom, cleanDom, now, existing.id)
        .run();
    } else {
      orgId = randomId("org");
      await env.DB.prepare(
        "INSERT INTO organizations (id, name, code, primary_domain, pulsermm_site_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
      )
        .bind(orgId, name, code, cleanDom, siteId, now, now)
        .run();
    }
    syncedOrgs++;

    // Auto-seed domain & dark web watch target for real (non-.example) domains
    if (cleanDom && !cleanDom.endsWith(".example")) {
      const domRes = await env.DB.prepare(
        "INSERT OR IGNORE INTO domains (id, org_id, domain, is_primary, created_at) VALUES (?,?,?,1,?)",
      )
        .bind(randomId("dom"), orgId, cleanDom, now)
        .run();
      if (domRes.meta?.changes > 0) domainsAdded++;

      const dwRes = await env.DB.prepare(
        "INSERT OR IGNORE INTO darkweb_targets (id, org_id, target_type, target_value, notes, auto_ticket, created_at) VALUES (?,?, 'domain', ?, 'Auto-synced from PulseRMM client domain', 1, ?)",
      )
        .bind(randomId("dwt"), orgId, cleanDom, now)
        .run();
      if (dwRes.meta?.changes > 0) targetsAdded++;
    }

    // Seed brand watch target if company name is distinctive
    if (name.length >= 5) {
      await env.DB.prepare(
        "INSERT OR IGNORE INTO darkweb_targets (id, org_id, target_type, target_value, notes, auto_ticket, created_at) VALUES (?,?, 'brand', ?, 'Auto-synced brand for ransomware leak-site watch', 1, ?)",
      )
        .bind(randomId("dwt"), orgId, name.toLowerCase(), now)
        .run();
    }

    // Evaluate compliance using any telemetry attached from PulseRMM
    await evaluateOrgCompliance(env, orgId, s.telemetry || {});
  }

  await logAudit(env, actor, "pulsermm.sync", `${syncedOrgs} clients`, `Synced ${syncedOrgs} org(s), added ${domainsAdded} domain(s), ${targetsAdded} dark web target(s)`);
  return { ok: true, synced_orgs: syncedOrgs, domains_added: domainsAdded, targets_added: targetsAdded, synced_at: now };
}

async function handleApi(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(request) });
  }

  // Health
  if (method === "GET" && path === "/api/health") {
    return jsonResp(request, { status: "ok", service: "PulseSecure", version: APP_VERSION, time: nowIso() });
  }

  // Pulse Home SSO Callback (validates HMAC-SHA256 signature & allowed_apps)
  if (method === "GET" && path === "/api/auth/sso-callback") {
    const tok = String(url.searchParams.get("token") || "").trim();
    const settings = await getSettingsMap(env);
    const payload = await verifyPulseHomeSsoToken(tok, settings.sso_signing_secret);
    if (!payload) {
      return Response.redirect(new URL("/login.html?sso=invalid", url.origin).toString(), 302);
    }
    const allowedApps = Array.isArray(payload.allowed_apps) ? payload.allowed_apps : ["all"];
    if (!allowedApps.includes("all") && !allowedApps.includes("pulsesecure")) {
      await logAudit(env, payload.email, "sso.denied", "pulsesecure", "Blocked login: pulsesecure not in allowed_apps");
      return Response.redirect(new URL("/login.html?sso=forbidden", url.origin).toString(), 302);
    }
    const mergedClients = Array.from(
      new Set([
        ...(Array.isArray(payload.allowed_clients) ? payload.allowed_clients : ["all"]),
        ...(Array.isArray(payload.allowed_client_sites) ? payload.allowed_client_sites : []),
      ]),
    );
    const sessTok = randomHex(24);
    const now = nowIso();
    const exp = new Date(Date.now() + SESSION_TTL_SEC * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    await env.DB.prepare(
      "INSERT INTO sessions (token, email, full_name, role, is_admin, allowed_clients, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)",
    )
      .bind(
        sessTok,
        String(payload.email).toLowerCase(),
        String(payload.full_name || payload.email),
        String(payload.role || "technician"),
        payload.is_admin ? 1 : 0,
        JSON.stringify(mergedClients.length ? mergedClients : ["all"]),
        exp,
        now,
      )
      .run();
    await logAudit(env, payload.email, "sso.login", "pulse-home", `Signed in via Pulse Home SSO (admin=${Boolean(payload.is_admin)}, clients=${mergedClients.join(",")})`);
    const nextView = String(url.searchParams.get("next") || "").replace(/[^a-z0-9_-]/gi, "");
    const cookie = `${SESSION_COOKIE}=${encodeURIComponent(sessTok)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_SEC}`;
    return new Response(null, {
      status: 302,
      headers: { Location: new URL(nextView ? `/#${nextView}` : "/", url.origin).toString(), "Set-Cookie": cookie },
    });
  }

  // Real-time permission sync / session revocation webhook from Pulse Home
  if (method === "POST" && path === "/api/auth/sync-user") {
    const settings = await getSettingsMap(env);
    const res = await handleSyncUserWebhook(request, env, settings, logAudit);
    return jsonResp(request, res.data, res.status);
  }

  if (method === "GET" && path === "/api/auth/me") {
    const user = await getSessionUser(request, env);
    const settings = await getSettingsMap(env);
    return jsonResp(request, {
      authenticated: Boolean(user),
      user: user || null,
      pulsehome_url: settings.pulsehome_url,
      pulsermm_url: settings.pulsermm_url,
      pulsepatch_url: settings.pulsepatch_url,
    });
  }

  if (method === "POST" && path === "/api/auth/logout") {
    const tok = parseCookies(request)[SESSION_COOKIE];
    if (tok) await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(tok).run();
    return jsonResp(request, { ok: true }, 200, {
      "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
    });
  }

  // Lightweight numeric-only summary for Pulse Home tile badge (no PII/client details)
  if (method === "GET" && path === "/api/integrations/pulsermm/summary") {
    const orgs = (await env.DB.prepare("SELECT security_score, grade FROM organizations").all()).results || [];
    const domCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM domains").first();
    const openCrit = await env.DB.prepare("SELECT COUNT(*) AS c FROM security_findings WHERE status='open' AND severity='critical'").first();
    const openHigh = await env.DB.prepare("SELECT COUNT(*) AS c FROM security_findings WHERE status='open' AND severity='high'").first();
    const openDw = await env.DB.prepare("SELECT COUNT(*) AS c FROM darkweb_exposures WHERE status NOT IN ('mitigated','false_positive')").first();
    const scoredOrgs = orgs.filter((o) => o.grade && o.grade !== "N/A");
    const avgScore = scoredOrgs.length ? Math.round(scoredOrgs.reduce((a, o) => a + Number(o.security_score || 0), 0) / scoredOrgs.length) : 100;
    return jsonResp(request, {
      ok: true,
      service: "PulseSecure",
      version: APP_VERSION,
      organizations_count: orgs.length,
      domains_count: Number(domCount?.c || 0),
      avg_security_score: avgScore,
      avg_grade: scoreToGrade(avgScore),
      open_critical: Number(openCrit?.c || 0),
      open_high: Number(openHigh?.c || 0),
      active_darkweb_exposures: Number(openDw?.c || 0),
    });
  }

  // ---- STRICT AUTH GATE: Every API route below requires Pulse Home SSO session or trusted PulseRMM token ----
  const settings = await getSettingsMap(env);
  const authUser = await authenticateRequest(request, env, settings);
  if (!authUser) {
    return errResp(request, "Authentication required. Sign in via Pulse Home SSO (https://home.bk-designs.com).", 401);
  }
  const actor = authUser.email;
  const allowedOrgIds = await resolveAllowedOrgIds(env, authUser);

  // Dashboard Overview
  if (method === "GET" && path === "/api/dashboard") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const orgScope = buildOrgFilter(allowedOrgIds, reqOrgId, "org_id");
    if (orgScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const dScope = buildOrgFilter(allowedOrgIds, reqOrgId, "d.org_id");
    const fScope = buildOrgFilter(allowedOrgIds, reqOrgId, "f.org_id");
    const eScope = buildOrgFilter(allowedOrgIds, reqOrgId, "e.org_id");
    const oScope = buildOrgFilter(allowedOrgIds, "", "id");

    const orgs = (await env.DB.prepare(`SELECT * FROM organizations ${oScope.sql ? `WHERE ${oScope.sql}` : ""} ORDER BY name`).bind(...oScope.params).all()).results || [];
    const domains = (await env.DB.prepare(`SELECT d.*, o.name AS org_name, o.code AS org_code FROM domains d JOIN organizations o ON o.id=d.org_id ${dScope.sql ? `WHERE ${dScope.sql}` : ""} ORDER BY d.score ASC, d.domain ASC`).bind(...dScope.params).all()).results || [];
    const findings = (await env.DB.prepare(`SELECT f.*, o.name AS org_name FROM security_findings f JOIN organizations o ON o.id=f.org_id WHERE f.status='open' ${fScope.sql ? `AND ${fScope.sql}` : ""} ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, f.last_seen_at DESC LIMIT 40`).bind(...fScope.params).all()).results || [];
    const exposures = (await env.DB.prepare(`SELECT e.*, o.name AS org_name FROM darkweb_exposures e JOIN organizations o ON o.id=e.org_id WHERE e.status NOT IN ('mitigated','false_positive') ${eScope.sql ? `AND ${eScope.sql}` : ""} ORDER BY CASE e.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END, e.detected_at DESC LIMIT 40`).bind(...eScope.params).all()).results || [];
    const targetsCount = await env.DB.prepare(`SELECT COUNT(*) AS c FROM darkweb_targets ${orgScope.sql ? `WHERE ${orgScope.sql}` : ""}`).bind(...orgScope.params).first();
    const subCount = await env.DB.prepare(`SELECT COUNT(*) AS c FROM subdomains ${orgScope.sql ? `WHERE ${orgScope.sql}` : ""}`).bind(...orgScope.params).first();
    const lookalikeHits = await env.DB.prepare(`SELECT COUNT(*) AS c FROM lookalike_domains WHERE registered=1 ${orgScope.sql ? `AND ${orgScope.sql}` : ""}`).bind(...orgScope.params).first();
    const compRows = (await env.DB.prepare(`SELECT status FROM compliance_checks ${orgScope.sql ? `WHERE ${orgScope.sql}` : ""}`).bind(...orgScope.params).all()).results || [];

    const scoredDomains = domains.filter((d) => d.last_scan_at);
    const avgScore = scoredDomains.length
      ? Math.round(scoredDomains.reduce((a, d) => a + Number(d.score || 0), 0) / scoredDomains.length)
      : 0;
    const critCount = findings.filter((f) => f.severity === "critical").length + exposures.filter((e) => e.severity === "critical").length;
    const highCount = findings.filter((f) => f.severity === "high").length + exposures.filter((e) => e.severity === "high").length;
    const passComp = compRows.filter((c) => c.status === "pass").length;
    const compPct = compRows.length ? Math.round((passComp / compRows.length) * 100) : 0;

    return jsonResp(request, {
      kpis: {
        security_score: avgScore,
        grade: scoredDomains.length ? scoreToGrade(avgScore) : "N/A",
        organizations_count: orgs.length,
        domains_count: domains.length,
        scanned_domains: scoredDomains.length,
        critical_count: critCount,
        high_count: highCount,
        open_findings: findings.length,
        darkweb_targets: Number(targetsCount?.c || 0),
        active_exposures: exposures.length,
        subdomains_discovered: Number(subCount?.c || 0),
        lookalike_hits: Number(lookalikeHits?.c || 0),
        compliance_pct: compPct,
      },
      organizations: orgs,
      domains,
      findings,
      exposures: exposures.map((e) => ({ ...e, data_classes: parseJsonSafe(e.data_classes, []) })),
    });
  }

  // Organizations (filtered to allowed_clients)
  if (method === "GET" && path === "/api/organizations") {
    const oScope = buildOrgFilter(allowedOrgIds, "", "id");
    const orgs = (await env.DB.prepare(`SELECT * FROM organizations ${oScope.sql ? `WHERE ${oScope.sql}` : ""} ORDER BY name`).bind(...oScope.params).all()).results || [];
    return jsonResp(request, { organizations: orgs });
  }
  if (method === "POST" && path === "/api/organizations") {
    if (!authUser.is_admin) return errResp(request, "Administrator privileges required (managed in Pulse Home).", 403);
    const b = await readJson(request);
    const name = String(b.name || "").trim();
    if (!name) return errResp(request, "Organization name is required.");
    const code = String(b.code || name.slice(0, 3)).trim().toUpperCase().slice(0, 8);
    const dom = normalizeDomain(b.primary_domain || "");
    const id = randomId("org");
    const now = nowIso();
    await env.DB.prepare(
      "INSERT INTO organizations (id, name, code, primary_domain, pulsermm_site_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
    )
      .bind(id, name, code, dom, String(b.pulsermm_site_id || ""), now, now)
      .run();
    if (dom) {
      await env.DB.prepare("INSERT OR IGNORE INTO domains (id, org_id, domain, is_primary, created_at) VALUES (?,?,?,1,?)")
        .bind(randomId("dom"), id, dom, now)
        .run();
      await env.DB.prepare("INSERT OR IGNORE INTO darkweb_targets (id, org_id, target_type, target_value, notes, auto_ticket, created_at) VALUES (?,?, 'domain', ?, 'Primary organization domain', 1, ?)")
        .bind(randomId("dwt"), id, dom, now)
        .run();
    }
    await evaluateOrgCompliance(env, id);
    await logAudit(env, actor, "org.create", name, `Added organization ${name} (${dom || "no domain"})`);
    const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(id).first();
    return jsonResp(request, { ok: true, organization: org }, 201);
  }

  const orgDelMatch = path.match(/^\/api\/organizations\/([^/]+)$/);
  if (orgDelMatch && method === "DELETE") {
    if (!authUser.is_admin) return errResp(request, "Administrator privileges required (managed in Pulse Home).", 403);
    await env.DB.prepare("DELETE FROM organizations WHERE id=?").bind(orgDelMatch[1]).run();
    await logAudit(env, actor, "org.delete", orgDelMatch[1], "Deleted organization");
    return jsonResp(request, { ok: true });
  }

  // Sync from PulseRMM (Admin only)
  if (method === "POST" && path === "/api/integrations/pulsermm/sync") {
    if (!authUser.is_admin) return errResp(request, "Administrator privileges required to sync clients.", 403);
    const res = await syncClientsFromPulseRmm(env, settings, actor);
    return jsonResp(request, res);
  }

  // Domains CRUD
  if (method === "GET" && path === "/api/domains") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const dScope = buildOrgFilter(allowedOrgIds, reqOrgId, "d.org_id");
    if (dScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const rows = (
      await env.DB.prepare(
        `SELECT d.*, o.name AS org_name, o.code AS org_code
         FROM domains d JOIN organizations o ON o.id=d.org_id
         ${dScope.sql ? `WHERE ${dScope.sql}` : ""}
         ORDER BY o.name ASC, d.is_primary DESC, d.domain ASC`,
      )
        .bind(...dScope.params)
        .all()
    ).results || [];
    return jsonResp(request, { domains: rows });
  }

  if (method === "POST" && path === "/api/domains") {
    const b = await readJson(request);
    const domain = normalizeDomain(b.domain);
    const orgId = String(b.org_id || "").trim();
    if (!domain) return errResp(request, "Please enter a valid domain name (e.g., example.com).");
    if (!orgId) return errResp(request, "Organization (org_id) is required.");
    if (!canAccessOrg(allowedOrgIds, orgId)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const now = nowIso();
    const id = randomId("dom");
    try {
      await env.DB.prepare("INSERT INTO domains (id, org_id, domain, is_primary, created_at) VALUES (?,?,?,?,?)")
        .bind(id, orgId, domain, b.is_primary ? 1 : 0, now)
        .run();
    } catch {
      const existing = await env.DB.prepare("SELECT * FROM domains WHERE org_id=? AND domain=?").bind(orgId, domain).first();
      return jsonResp(request, { ok: true, domain: existing, already_exists: true });
    }
    if (b.add_darkweb_target !== false) {
      await env.DB.prepare(
        "INSERT OR IGNORE INTO darkweb_targets (id, org_id, target_type, target_value, notes, auto_ticket, created_at) VALUES (?,?, 'domain', ?, 'Auto-added with monitored domain', 1, ?)",
      )
        .bind(randomId("dwt"), orgId, domain, now)
        .run();
    }
    const domRow = await env.DB.prepare("SELECT * FROM domains WHERE id=?").bind(id).first();
    let scanResult = null;
    if (b.scan_now !== false) {
      const scan = await runFullDomainScan(domain, {
        shodanApiKey: settings.shodan_api_key,
        virustotalApiKey: settings.virustotal_api_key,
      });
      scanResult = await persistDomainScanResult(env, domRow, scan, settings, actor);
    }
    const updated = await env.DB.prepare("SELECT * FROM domains WHERE id=?").bind(id).first();
    return jsonResp(request, { ok: true, domain: updated, scan: scanResult?.scan || null }, 201);
  }

  // Ad-hoc Quick Domain Scan (no DB write required — authenticated users only)
  if (method === "POST" && path === "/api/domains/quick-scan") {
    const b = await readJson(request);
    const domain = normalizeDomain(b.domain);
    if (!domain) return errResp(request, "Please enter a valid domain name.");
    const scan = await runFullDomainScan(domain, {
      shodanApiKey: settings.shodan_api_key,
      virustotalApiKey: settings.virustotal_api_key,
    });
    await logAudit(env, actor, "domain.quick_scan", domain, `Quick scan score ${scan.score}/100 (${scan.grade})`);
    return jsonResp(request, { ok: true, scan });
  }

  const domActionMatch = path.match(/^\/api\/domains\/([^/]+)(?:\/(scan|detail|lookalikes))?$/);
  if (domActionMatch) {
    const domId = domActionMatch[1];
    const subAction = domActionMatch[2] || "";
    const domRow = await env.DB.prepare("SELECT * FROM domains WHERE id=?").bind(domId).first();
    if (!domRow) return errResp(request, "Domain not found.", 404);
    if (!canAccessOrg(allowedOrgIds, domRow.org_id)) return errResp(request, "Forbidden: you do not have access to this client.", 403);

    if (method === "DELETE" && !subAction) {
      await env.DB.prepare("DELETE FROM domains WHERE id=?").bind(domId).run();
      await recomputeOrgScore(env, domRow.org_id);
      await logAudit(env, actor, "domain.delete", domRow.domain, "Removed monitored domain");
      return jsonResp(request, { ok: true });
    }

    if (method === "POST" && subAction === "scan") {
      const scan = await runFullDomainScan(domRow.domain, {
        shodanApiKey: settings.shodan_api_key,
        virustotalApiKey: settings.virustotal_api_key,
      });
      const persisted = await persistDomainScanResult(env, domRow, scan, settings, actor);
      const updated = await env.DB.prepare("SELECT * FROM domains WHERE id=?").bind(domId).first();
      return jsonResp(request, { ok: true, domain: updated, ...persisted });
    }

    if (method === "POST" && subAction === "lookalikes") {
      const results = await scanLookalikeDomains(domRow.domain);
      const now = nowIso();
      for (const r of results) {
        await env.DB.prepare(
          `INSERT INTO lookalike_domains (
            id, domain_id, org_id, candidate_domain, technique, registered, a_records, mx_records, risk_level, checked_at
          ) VALUES (?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(domain_id, candidate_domain) DO UPDATE SET
            registered=excluded.registered, a_records=excluded.a_records, mx_records=excluded.mx_records,
            risk_level=excluded.risk_level, checked_at=excluded.checked_at`,
        )
          .bind(
            randomId("lka"),
            domRow.id,
            domRow.org_id,
            r.candidate_domain,
            r.technique,
            r.registered ? 1 : 0,
            JSON.stringify(r.a_records),
            JSON.stringify(r.mx_records),
            r.risk_level,
            now,
          )
          .run();
      }
      const highRisk = results.filter((r) => r.risk_level === "high");
      if (highRisk.length > 0) {
        await env.DB.prepare(
          `INSERT INTO security_findings (
            id, org_id, domain_id, category, severity, title, description, remediation, status, fingerprint, first_seen_at, last_seen_at
          ) VALUES (?,?,?, 'brand_protection', 'high', ?,?,?, 'open', ?,?,?)
          ON CONFLICT(fingerprint) DO UPDATE SET title=excluded.title, description=excluded.description, status='open', last_seen_at=excluded.last_seen_at`,
        )
          .bind(
            randomId("fnd"),
            domRow.org_id,
            domRow.id,
            `${highRisk.length} lookalike domain(s) with active MX records targeting ${domRow.domain}`,
            `Registered typosquat domains capable of sending/receiving phishing email: ${highRisk.map((x) => x.candidate_domain).join(", ")}`,
            "Ensure DMARC is set to p=reject, warn staff about lookalike phishing, and consider defensive registration or takedown.",
            `dom:${domRow.domain}:lookalike-mx`,
            now,
            now,
          )
          .run();
      }
      await logAudit(env, actor, "domain.lookalikes", domRow.domain, `Checked ${results.length} lookalikes (${results.filter((r) => r.registered).length} registered)`);
      return jsonResp(request, { ok: true, domain: domRow.domain, lookalikes: results });
    }

    if (method === "GET" && subAction === "detail") {
      const latestScan = await env.DB.prepare("SELECT * FROM domain_scans WHERE domain_id=? ORDER BY scanned_at DESC LIMIT 1").bind(domId).first();
      const history = (await env.DB.prepare("SELECT id, score, grade, scanned_at FROM domain_scans WHERE domain_id=? ORDER BY scanned_at DESC LIMIT 12").bind(domId).all()).results || [];
      const subdomains = (await env.DB.prepare("SELECT * FROM subdomains WHERE domain_id=? ORDER BY takeover_risk DESC, hostname ASC").bind(domId).all()).results || [];
      const lookalikes = (await env.DB.prepare("SELECT * FROM lookalike_domains WHERE domain_id=? ORDER BY registered DESC, risk_level ASC, candidate_domain ASC").bind(domId).all()).results || [];
      const findings = (await env.DB.prepare("SELECT * FROM security_findings WHERE domain_id=? ORDER BY CASE status WHEN 'open' THEN 1 ELSE 2 END, CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END").bind(domId).all()).results || [];
      return jsonResp(request, {
        domain: domRow,
        latest_scan: latestScan
          ? {
              id: latestScan.id,
              score: latestScan.score,
              grade: latestScan.grade,
              scanned_at: latestScan.scanned_at,
              summary: parseJsonSafe(latestScan.summary_json, {}),
              dns: parseJsonSafe(latestScan.dns_json, {}),
              email_auth: parseJsonSafe(latestScan.email_auth_json, {}),
              http_headers: parseJsonSafe(latestScan.http_headers_json, {}),
              tls: parseJsonSafe(latestScan.tls_json, {}),
              rdap: parseJsonSafe(latestScan.rdap_json, {}),
              reputation: parseJsonSafe(latestScan.reputation_json, {}),
            }
          : null,
        history,
        subdomains: subdomains.map((s) => ({ ...s, resolved_ips: parseJsonSafe(s.resolved_ips, []) })),
        lookalikes: lookalikes.map((l) => ({ ...l, a_records: parseJsonSafe(l.a_records, []), mx_records: parseJsonSafe(l.mx_records, []) })),
        findings,
      });
    }
  }

  // Attack Surface consolidated view
  if (method === "GET" && path === "/api/attack-surface") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const sScope = buildOrgFilter(allowedOrgIds, reqOrgId, "s.org_id");
    const lScope = buildOrgFilter(allowedOrgIds, reqOrgId, "l.org_id");
    if (sScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const subdomains = (
      await env.DB.prepare(
        `SELECT s.*, d.domain AS parent_domain, o.name AS org_name
         FROM subdomains s JOIN domains d ON d.id=s.domain_id JOIN organizations o ON o.id=s.org_id
         ${sScope.sql ? `WHERE ${sScope.sql}` : ""}
         ORDER BY CASE WHEN s.takeover_risk != 'none' THEN 0 ELSE 1 END, s.hostname ASC LIMIT 200`,
      ).bind(...sScope.params).all()
    ).results || [];
    const lookalikes = (
      await env.DB.prepare(
        `SELECT l.*, d.domain AS parent_domain, o.name AS org_name
         FROM lookalike_domains l JOIN domains d ON d.id=l.domain_id JOIN organizations o ON o.id=l.org_id
         ${lScope.sql ? `WHERE ${lScope.sql}` : ""}
         ORDER BY l.registered DESC, CASE l.risk_level WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, l.candidate_domain ASC LIMIT 200`,
      ).bind(...lScope.params).all()
    ).results || [];
    return jsonResp(request, {
      subdomains: subdomains.map((s) => ({ ...s, resolved_ips: parseJsonSafe(s.resolved_ips, []) })),
      lookalikes: lookalikes.map((l) => ({ ...l, a_records: parseJsonSafe(l.a_records, []), mx_records: parseJsonSafe(l.mx_records, []) })),
    });
  }

  // Dark Web Targets & Exposures
  if (method === "GET" && path === "/api/darkweb/targets") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const tScope = buildOrgFilter(allowedOrgIds, reqOrgId, "t.org_id");
    if (tScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const rows = (
      await env.DB.prepare(
        `SELECT t.*, o.name AS org_name, o.code AS org_code
         FROM darkweb_targets t JOIN organizations o ON o.id=t.org_id
         ${tScope.sql ? `WHERE ${tScope.sql}` : ""}
         ORDER BY t.exposure_count DESC, t.created_at DESC`,
      )
        .bind(...tScope.params)
        .all()
    ).results || [];
    return jsonResp(request, { targets: rows });
  }

  if (method === "POST" && path === "/api/darkweb/targets") {
    const b = await readJson(request);
    const orgId = String(b.org_id || "").trim();
    const targetType = ["domain", "email", "brand"].includes(b.target_type) ? b.target_type : "domain";
    let targetValue = String(b.target_value || "").trim().toLowerCase();
    if (!orgId) return errResp(request, "Organization (org_id) is required.");
    if (!canAccessOrg(allowedOrgIds, orgId)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    if (!targetValue) return errResp(request, "Target value is required.");
    if (targetType === "domain") {
      targetValue = normalizeDomain(targetValue);
      if (!targetValue) return errResp(request, "Invalid domain name.");
    } else if (targetType === "email" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetValue)) {
      return errResp(request, "Invalid email address.");
    }
    const id = randomId("dwt");
    const now = nowIso();
    try {
      await env.DB.prepare(
        "INSERT INTO darkweb_targets (id, org_id, target_type, target_value, notes, auto_ticket, created_at) VALUES (?,?,?,?,?,?,?)",
      )
        .bind(id, orgId, targetType, targetValue, String(b.notes || ""), b.auto_ticket === false ? 0 : 1, now)
        .run();
    } catch {
      const ex = await env.DB.prepare("SELECT * FROM darkweb_targets WHERE org_id=? AND target_type=? AND target_value=?").bind(orgId, targetType, targetValue).first();
      return jsonResp(request, { ok: true, target: ex, already_exists: true });
    }
    const row = await env.DB.prepare("SELECT * FROM darkweb_targets WHERE id=?").bind(id).first();
    let scanOut = null;
    if (b.scan_now !== false) {
      const res = await runDarkWebScan(targetType, targetValue, settings);
      scanOut = await persistDarkWebResult(env, row, res, settings, actor);
    }
    const updated = await env.DB.prepare("SELECT * FROM darkweb_targets WHERE id=?").bind(id).first();
    return jsonResp(request, { ok: true, target: updated, scan: scanOut }, 201);
  }

  const dwtMatch = path.match(/^\/api\/darkweb\/targets\/([^/]+)(?:\/(scan))?$/);
  if (dwtMatch) {
    const tid = dwtMatch[1];
    const act = dwtMatch[2] || "";
    const row = await env.DB.prepare("SELECT * FROM darkweb_targets WHERE id=?").bind(tid).first();
    if (!row) return errResp(request, "Watch target not found.", 404);
    if (!canAccessOrg(allowedOrgIds, row.org_id)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    if (method === "DELETE" && !act) {
      await env.DB.prepare("DELETE FROM darkweb_targets WHERE id=?").bind(tid).run();
      await recomputeOrgScore(env, row.org_id);
      return jsonResp(request, { ok: true });
    }
    if (method === "POST" && act === "scan") {
      const res = await runDarkWebScan(row.target_type, row.target_value, settings);
      const out = await persistDarkWebResult(env, row, res, settings, actor);
      const updated = await env.DB.prepare("SELECT * FROM darkweb_targets WHERE id=?").bind(tid).first();
      return jsonResp(request, { ok: true, target: updated, ...out });
    }
  }

  if (method === "POST" && path === "/api/darkweb/scan-all") {
    const b = await readJson(request);
    const reqOrgId = String(b.org_id || "").trim();
    const tScope = buildOrgFilter(allowedOrgIds, reqOrgId, "org_id");
    if (tScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const targets = (
      await env.DB.prepare(`SELECT * FROM darkweb_targets ${tScope.sql ? `WHERE ${tScope.sql}` : ""} ORDER BY COALESCE(last_checked_at,'') ASC LIMIT 8`)
        .bind(...tScope.params)
        .all()
    ).results || [];
    let totalFound = 0;
    let totalNew = 0;
    for (const t of targets) {
      const res = await runDarkWebScan(t.target_type, t.target_value, settings);
      const out = await persistDarkWebResult(env, t, res, settings, actor);
      totalFound += res.exposures.length;
      totalNew += out.new_exposures;
    }
    return jsonResp(request, { ok: true, scanned: targets.length, total_exposures: totalFound, new_exposures: totalNew });
  }

  if (method === "GET" && path === "/api/darkweb/exposures") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const status = url.searchParams.get("status") || "";
    const eScope = buildOrgFilter(allowedOrgIds, reqOrgId, "e.org_id");
    if (eScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const clauses = [];
    const params = [];
    if (eScope.sql) { clauses.push(eScope.sql); params.push(...eScope.params); }
    if (status) { clauses.push("e.status=?"); params.push(status); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = (
      await env.DB.prepare(
        `SELECT e.*, o.name AS org_name, o.code AS org_code
         FROM darkweb_exposures e JOIN organizations o ON o.id=e.org_id
         ${where}
         ORDER BY CASE e.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, e.detected_at DESC LIMIT 200`,
      )
        .bind(...params)
        .all()
    ).results || [];
    return jsonResp(request, {
      exposures: rows.map((r) => ({ ...r, data_classes: parseJsonSafe(r.data_classes, []), raw: parseJsonSafe(r.raw_json, {}) })),
    });
  }

  const expMatch = path.match(/^\/api\/darkweb\/exposures\/([^/]+)(?:\/(escalate))?$/);
  if (expMatch) {
    const eid = expMatch[1];
    const act = expMatch[2] || "";
    const row = await env.DB.prepare("SELECT * FROM darkweb_exposures WHERE id=?").bind(eid).first();
    if (!row) return errResp(request, "Exposure not found.", 404);
    if (!canAccessOrg(allowedOrgIds, row.org_id)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    if (method === "PUT" && !act) {
      const b = await readJson(request);
      const st = String(b.status || "").toLowerCase();
      if (!["new", "investigating", "reset_sent", "mitigated", "false_positive"].includes(st)) {
        return errResp(request, "Invalid exposure status.");
      }
      await env.DB.prepare("UPDATE darkweb_exposures SET status=?, updated_at=? WHERE id=?").bind(st, nowIso(), eid).run();
      await evaluateOrgCompliance(env, row.org_id);
      await recomputeOrgScore(env, row.org_id);
      await logAudit(env, actor, "darkweb.triage", row.breach_name, `Updated status to ${st}`);
      return jsonResp(request, { ok: true, id: eid, status: st });
    }
    if (method === "POST" && act === "escalate") {
      const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(row.org_id).first();
      const esc = await escalateToPulseRmm(env, settings, {
        site_id: org?.pulsermm_site_id || "",
        org_name: org?.name || "",
        severity: row.severity,
        subject: `[PulseSecure Dark Web] ${row.breach_name} (${row.exposed_email || row.exposed_domain})`,
        description: `${row.summary}\n\nSource: ${row.source}\nExposed Data: ${row.data_classes}\n\nRecommended Actions:\n1. Force immediate password reset\n2. Revoke active M365/Google/VPN sessions\n3. Verify MFA enrollment and check sign-in logs`,
        fingerprint: row.fingerprint,
      });
      if (!esc.ok) return errResp(request, esc.error, 502);
      await env.DB.prepare("UPDATE darkweb_exposures SET ticket_id=?, status=CASE WHEN status='new' THEN 'investigating' ELSE status END, updated_at=? WHERE id=?")
        .bind(String(esc.ticket_id), nowIso(), eid)
        .run();
      await logAudit(env, actor, "darkweb.escalate", row.breach_name, `Escalated to PulseRMM SecOps ticket ${esc.ticket_id}`);
      return jsonResp(request, { ok: true, ticket_id: esc.ticket_id });
    }
  }

  // Live k-Anonymity Pwned Password Checker
  if (method === "POST" && path === "/api/darkweb/pwned-password") {
    const b = await readJson(request);
    if (!b.password) return errResp(request, "Password is required.");
    const res = await checkPwnedPassword(String(b.password));
    return jsonResp(request, { ok: true, ...res });
  }

  // Security Findings
  if (method === "GET" && path === "/api/findings") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const status = url.searchParams.get("status") || "open";
    const fScope = buildOrgFilter(allowedOrgIds, reqOrgId, "f.org_id");
    if (fScope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const clauses = [];
    const params = [];
    if (fScope.sql) { clauses.push(fScope.sql); params.push(...fScope.params); }
    if (status && status !== "all") { clauses.push("f.status=?"); params.push(status); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = (
      await env.DB.prepare(
        `SELECT f.*, o.name AS org_name, d.domain AS domain_name
         FROM security_findings f
         JOIN organizations o ON o.id=f.org_id
         LEFT JOIN domains d ON d.id=f.domain_id
         ${where}
         ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, f.last_seen_at DESC LIMIT 200`,
      )
        .bind(...params)
        .all()
    ).results || [];
    return jsonResp(request, { findings: rows });
  }

  const fndMatch = path.match(/^\/api\/findings\/([^/]+)(?:\/(escalate))?$/);
  if (fndMatch) {
    const fid = fndMatch[1];
    const act = fndMatch[2] || "";
    const row = await env.DB.prepare("SELECT * FROM security_findings WHERE id=?").bind(fid).first();
    if (!row) return errResp(request, "Finding not found.", 404);
    if (!canAccessOrg(allowedOrgIds, row.org_id)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    if (method === "PUT" && !act) {
      const b = await readJson(request);
      const st = String(b.status || "").toLowerCase();
      if (!["open", "acknowledged", "resolved", "accepted_risk"].includes(st)) return errResp(request, "Invalid status.");
      await env.DB.prepare("UPDATE security_findings SET status=?, last_seen_at=? WHERE id=?").bind(st, nowIso(), fid).run();
      await recomputeOrgScore(env, row.org_id);
      return jsonResp(request, { ok: true, id: fid, status: st });
    }
    if (method === "POST" && act === "escalate") {
      const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(row.org_id).first();
      const esc = await escalateToPulseRmm(env, settings, {
        site_id: org?.pulsermm_site_id || "",
        org_name: org?.name || "",
        severity: row.severity,
        subject: `[PulseSecure] ${row.title}`,
        description: `${row.description}\n\nRecommended Remediation:\n${row.remediation}\n\nCategory: ${row.category}`,
        fingerprint: row.fingerprint,
      });
      if (!esc.ok) return errResp(request, esc.error, 502);
      await env.DB.prepare("UPDATE security_findings SET ticket_id=?, last_seen_at=? WHERE id=?").bind(String(esc.ticket_id), nowIso(), fid).run();
      await logAudit(env, actor, "finding.escalate", row.title, `Escalated to PulseRMM SecOps ticket ${esc.ticket_id}`);
      return jsonResp(request, { ok: true, ticket_id: esc.ticket_id });
    }
  }

  // Compliance & Executive Report
  if (method === "GET" && path === "/api/compliance") {
    let orgId = url.searchParams.get("org_id") || "";
    if (!orgId) {
      const oScope = buildOrgFilter(allowedOrgIds, "", "id");
      const firstOrg = await env.DB.prepare(`SELECT id FROM organizations ${oScope.sql ? `WHERE ${oScope.sql}` : ""} ORDER BY name LIMIT 1`).bind(...oScope.params).first();
      orgId = firstOrg?.id || "";
    }
    if (!orgId) return jsonResp(request, { checks: [], org_id: "" });
    if (!canAccessOrg(allowedOrgIds, orgId)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    let checks = (await env.DB.prepare("SELECT * FROM compliance_checks WHERE org_id=? ORDER BY control_id").bind(orgId).all()).results || [];
    if (checks.length === 0) checks = await evaluateOrgCompliance(env, orgId);
    return jsonResp(request, { org_id: orgId, checks });
  }

  if (method === "POST" && path === "/api/compliance/evaluate") {
    const b = await readJson(request);
    const orgId = String(b.org_id || "").trim();
    if (!orgId) return errResp(request, "org_id is required.");
    if (!canAccessOrg(allowedOrgIds, orgId)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const checks = await evaluateOrgCompliance(env, orgId, b.telemetry || {});
    return jsonResp(request, { ok: true, org_id: orgId, checks });
  }

  const cmpMatch = path.match(/^\/api\/compliance\/([^/]+)$/);
  if (cmpMatch && method === "PUT") {
    const existing = await env.DB.prepare("SELECT org_id FROM compliance_checks WHERE id=?").bind(cmpMatch[1]).first();
    if (!existing) return errResp(request, "Control not found.", 404);
    if (!canAccessOrg(allowedOrgIds, existing.org_id)) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const b = await readJson(request);
    const st = String(b.status || "unknown").toLowerCase();
    if (!["pass", "warning", "fail", "unknown"].includes(st)) return errResp(request, "Invalid compliance status.");
    await env.DB.prepare("UPDATE compliance_checks SET status=?, evidence=?, auto_source='manual', updated_at=? WHERE id=?")
      .bind(st, String(b.evidence || "Manually attested"), nowIso(), cmpMatch[1])
      .run();
    return jsonResp(request, { ok: true });
  }

  if (method === "GET" && path === "/api/reports/client") {
    let orgId = url.searchParams.get("org_id") || "";
    if (!orgId) {
      const oScope = buildOrgFilter(allowedOrgIds, "", "id");
      const firstOrg = await env.DB.prepare(`SELECT id FROM organizations ${oScope.sql ? `WHERE ${oScope.sql}` : ""} ORDER BY name LIMIT 1`).bind(...oScope.params).first();
      orgId = firstOrg?.id || "";
    }
    if (!orgId || !canAccessOrg(allowedOrgIds, orgId)) return new Response("Forbidden or organization not found.", { status: 403 });
    const org = await env.DB.prepare("SELECT * FROM organizations WHERE id=?").bind(orgId).first();
    if (!org) return new Response("No organization found.", { status: 404 });
    const domains = (await env.DB.prepare("SELECT * FROM domains WHERE org_id=? ORDER BY is_primary DESC, domain ASC").bind(org.id).all()).results || [];
    const findings = (await env.DB.prepare("SELECT * FROM security_findings WHERE org_id=? AND status='open' ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END").bind(org.id).all()).results || [];
    const exposures = (await env.DB.prepare("SELECT * FROM darkweb_exposures WHERE org_id=? AND status NOT IN ('mitigated','false_positive') ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END").bind(org.id).all()).results || [];
    const compliance = await evaluateOrgCompliance(env, org.id);
    const html = buildExecutiveReportHtml(org, domains, findings, exposures, compliance);
    return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  }

  // Settings & Threat Intel API Keys (Admin only — managed in Pulse Home)
  if (method === "GET" && path === "/api/settings") {
    if (!authUser.is_admin) return errResp(request, "Administrator privileges required (managed in Pulse Home).", 403);
    const safe = {};
    for (const [k, v] of Object.entries(settings)) {
      if (SECRET_SETTING_KEYS.has(k)) {
        safe[k] = v ? "••••••••" + v.slice(-4) : "";
        safe[`${k}_configured`] = Boolean(v);
      } else {
        safe[k] = v;
      }
    }
    return jsonResp(request, { settings: safe });
  }

  if (method === "PUT" && path === "/api/settings") {
    if (!authUser.is_admin) return errResp(request, "Administrator privileges required (managed in Pulse Home).", 403);
    const b = await readJson(request);
    const allowed = [
      "pulsermm_url", "pulsepatch_url", "pulsehome_url", "auto_ticket_critical",
      "pulsermm_api_token", "hibp_api_key", "shodan_api_key", "dehashed_email",
      "dehashed_api_key", "virustotal_api_key",
    ];
    for (const k of allowed) {
      if (k in b && b[k] !== undefined) {
        const val = String(b[k]).trim();
        if (SECRET_SETTING_KEYS.has(k) && val.startsWith("••••")) continue;
        await setSetting(env, k, val);
      }
    }
    await logAudit(env, actor, "settings.update", "configuration", "Updated PulseSecure integration & threat intel settings");
    return jsonResp(request, { ok: true });
  }

  // Sidebar Badges (strictly scoped to selected org_id & allowed_clients)
  if (method === "GET" && path === "/api/badges") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    const scope = buildOrgFilter(allowedOrgIds, reqOrgId, "org_id");
    if (scope.forbidden) return errResp(request, "Forbidden: you do not have access to this client.", 403);
    const domRow = await env.DB.prepare(`SELECT COUNT(*) AS c FROM domains ${scope.sql ? `WHERE ${scope.sql}` : ""}`).bind(...scope.params).first();
    const dwRow = await env.DB.prepare(`SELECT COUNT(*) AS c FROM darkweb_exposures WHERE status NOT IN ('mitigated','false_positive') ${scope.sql ? `AND ${scope.sql}` : ""}`).bind(...scope.params).first();
    const fndRow = await env.DB.prepare(`SELECT COUNT(*) AS c FROM security_findings WHERE status='open' ${scope.sql ? `AND ${scope.sql}` : ""}`).bind(...scope.params).first();
    return jsonResp(request, {
      org_id: reqOrgId,
      domains_count: Number(domRow?.c || 0),
      active_exposures: Number(dwRow?.c || 0),
      open_findings: Number(fndRow?.c || 0),
    });
  }

  // Audit Log (scoped to selected org_id and user's allowed_clients)
  if (method === "GET" && path === "/api/audit") {
    const reqOrgId = url.searchParams.get("org_id") || "";
    if (reqOrgId && !canAccessOrg(allowedOrgIds, reqOrgId)) {
      return errResp(request, "Forbidden: you do not have access to this client.", 403);
    }
    const rows = (await env.DB.prepare("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 120").all()).results || [];
    if (!reqOrgId && allowedOrgIds === null) return jsonResp(request, { audit: rows.slice(0, 80) });
    const filterIds = reqOrgId ? [reqOrgId] : (allowedOrgIds || []);
    if (filterIds.length === 0) return jsonResp(request, { audit: [] });
    const ph = filterIds.map(() => "?").join(",");
    const orgs = (await env.DB.prepare(`SELECT name, primary_domain FROM organizations WHERE id IN (${ph})`).bind(...filterIds).all()).results || [];
    const doms = (await env.DB.prepare(`SELECT domain FROM domains WHERE org_id IN (${ph})`).bind(...filterIds).all()).results || [];
    const targets = (await env.DB.prepare(`SELECT target_value FROM darkweb_targets WHERE org_id IN (${ph})`).bind(...filterIds).all()).results || [];
    const matchSet = new Set(
      [...orgs.flatMap((o) => [o.name, o.primary_domain]), ...doms.map((d) => d.domain), ...targets.map((t) => t.target_value)]
        .map((v) => String(v || "").trim().toLowerCase())
        .filter(Boolean),
    );
    const filtered = rows.filter((r) => {
      const t = String(r.target || "").trim().toLowerCase();
      if (matchSet.has(t)) return true;
      for (const m of matchSet) {
        if (m.length >= 4 && (t.includes(m) || String(r.detail || "").toLowerCase().includes(m))) return true;
      }
      return false;
    });
    return jsonResp(request, { audit: filtered.slice(0, 80) });
  }

  return errResp(request, `Unknown API route: ${method} ${path}`, 404);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) {
        return await handleApi(request, env, ctx);
      }
      // Enforce Pulse Home SSO login gate on main console HTML
      if (url.pathname === "/" || url.pathname === "/index.html") {
        const user = await getSessionUser(request, env);
        if (!user) {
          return Response.redirect(new URL("/login.html", url.origin).toString(), 302);
        }
      }
      return await env.ASSETS.fetch(request);
    } catch (err) {
      logEvent("error", "unhandled_exception", { path: url.pathname, error: String(err?.message || err) });
      return errResp(request, err?.message || "Internal Server Error", 500);
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil((async () => {
      try {
        const settings = await getSettingsMap(env);
        // Scan up to 3 stalest domains
        const staleDomains = (
          await env.DB.prepare("SELECT * FROM domains ORDER BY COALESCE(last_scan_at,'') ASC LIMIT 3").all()
        ).results || [];
        for (const d of staleDomains) {
          try {
            const scan = await runFullDomainScan(d.domain, {
              shodanApiKey: settings.shodan_api_key,
              virustotalApiKey: settings.virustotal_api_key,
            });
            await persistDomainScanResult(env, d, scan, settings, "cron");
          } catch (e) {
            logEvent("error", "cron_domain_scan_failed", { domain: d.domain, error: String(e?.message || e) });
          }
        }
        // Scan up to 4 stalest Dark Web targets
        const staleTargets = (
          await env.DB.prepare("SELECT * FROM darkweb_targets ORDER BY COALESCE(last_checked_at,'') ASC LIMIT 4").all()
        ).results || [];
        for (const t of staleTargets) {
          try {
            const res = await runDarkWebScan(t.target_type, t.target_value, settings);
            await persistDarkWebResult(env, t, res, settings, "cron");
          } catch (e) {
            logEvent("error", "cron_darkweb_scan_failed", { target: t.target_value, error: String(e?.message || e) });
          }
        }
        await setSetting(env, "last_cron_at", nowIso());
        logEvent("info", "cron_complete", { domains_scanned: staleDomains.length, darkweb_scanned: staleTargets.length });
      } catch (err) {
        logEvent("error", "cron_fatal", { error: String(err?.message || err) });
      }
    })());
  },
};
