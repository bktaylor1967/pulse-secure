// PulseSecure CIS Controls v8 & Cyber Insurance Readiness Evaluator + Executive Report Builder

import { nowIso, randomId, scoreToGrade } from "./crypto.js";

export const COMPLIANCE_CONTROLS = [
  { id: "CIS-09.7", framework: "CIS-v8 / Cyber Insurance", category: "Email Security", title: "DMARC Enforced (Quarantine or Reject)" },
  { id: "CIS-09.5", framework: "CIS-v8 / Cyber Insurance", category: "Email Security", title: "SPF & DKIM Anti-Spoofing Configured" },
  { id: "CIS-03.10", framework: "CIS-v8 / Cyber Insurance", category: "Web & Transport", title: "HTTPS Enforcement, Valid TLS & HSTS" },
  { id: "CIS-04.8", framework: "CIS-v8 / Cyber Insurance", category: "DNS & Perimeter", title: "DNSSEC & Domain Transfer Lock Enabled" },
  { id: "CIS-13.1", framework: "CIS-v8 / Cyber Insurance", category: "Threat Intel", title: "Zero Unresolved Critical Dark Web / Infostealer Exposures" },
  { id: "CIS-01.1", framework: "CIS-v8 / Cyber Insurance", category: "Attack Surface", title: "No Exposed Secrets (.git/.env) or Dangling CNAME Takeovers" },
  { id: "CIS-07.4", framework: "CIS-v8 / Cyber Insurance", category: "Patching (PulsePatch)", title: "Critical & CISA KEV Patch Compliance (>= 90%)" },
  { id: "CIS-10.1", framework: "CIS-v8 / Cyber Insurance", category: "Endpoint (PulseRMM)", title: "Active Antivirus / EDR Protection Across Endpoints" },
  { id: "CIS-11.2", framework: "CIS-v8 / Cyber Insurance", category: "Backup & DR (PulseRMM)", title: "3-2-1 Immutable / Verified Backup Readiness" },
  { id: "CIS-06.3", framework: "CIS-v8 / Cyber Insurance", category: "Identity & Access", title: "MFA Enforced for Admin, Email & Remote Access" },
  { id: "CIS-14.1", framework: "CIS-v8 / Cyber Insurance", category: "Human Risk", title: "Annual Security Awareness & Phishing Training" },
  { id: "CIS-17.1", framework: "CIS-v8 / Cyber Insurance", category: "Incident Response", title: "Documented Incident Response & Breach Playbook" },
];

export async function evaluateOrgCompliance(env, orgId, externalTelemetry = {}) {
  const now = nowIso();
  const domains = (await env.DB.prepare("SELECT * FROM domains WHERE org_id=? ORDER BY is_primary DESC, score ASC").bind(orgId).all()).results || [];
  const openFindings = (await env.DB.prepare("SELECT * FROM security_findings WHERE org_id=? AND status='open'").bind(orgId).all()).results || [];
  const openDw = (await env.DB.prepare("SELECT * FROM darkweb_exposures WHERE org_id=? AND status NOT IN ('mitigated','false_positive')").bind(orgId).all()).results || [];
  const existingRows = (await env.DB.prepare("SELECT * FROM compliance_checks WHERE org_id=?").bind(orgId).all()).results || [];
  const existingMap = new Map(existingRows.map((r) => [r.control_id, r]));

  const primary = domains[0] || null;
  const critDw = openDw.filter((e) => e.severity === "critical").length;
  const exposedSecrets = openFindings.filter((f) => f.category === "attack_surface" && ["critical", "high"].includes(f.severity)).length;

  const autoEval = {
    "CIS-09.7": !primary
      ? { status: "unknown", evidence: "No domain scanned yet" }
      : ["reject", "quarantine"].includes(primary.dmarc_policy)
        ? { status: "pass", evidence: `${primary.domain}: DMARC policy is p=${primary.dmarc_policy}` }
        : { status: "fail", evidence: `${primary.domain}: DMARC is ${primary.dmarc_status} (p=${primary.dmarc_policy})` },

    "CIS-09.5": !primary
      ? { status: "unknown", evidence: "No domain scanned yet" }
      : primary.spf_status === "pass" && primary.dkim_status === "pass"
        ? { status: "pass", evidence: `${primary.domain}: SPF & DKIM both passing` }
        : { status: "warning", evidence: `${primary.domain}: SPF=${primary.spf_status}, DKIM=${primary.dkim_status}` },

    "CIS-03.10": !primary
      ? { status: "unknown", evidence: "No domain scanned yet" }
      : primary.ssl_valid && primary.headers_score >= 50
        ? { status: "pass", evidence: `${primary.domain}: HTTPS valid, headers score ${primary.headers_score}%` }
        : { status: "fail", evidence: `${primary.domain}: SSL valid=${Boolean(primary.ssl_valid)}, headers score=${primary.headers_score}%` },

    "CIS-04.8": !primary
      ? { status: "unknown", evidence: "No domain scanned yet" }
      : primary.dnssec_enabled
        ? { status: "pass", evidence: `${primary.domain}: DNSSEC active` }
        : { status: "warning", evidence: `${primary.domain}: DNSSEC not enabled` },

    "CIS-13.1": critDw === 0
      ? { status: "pass", evidence: openDw.length === 0 ? "No active dark web exposures" : `${openDw.length} non-critical exposure(s) tracked` }
      : { status: "fail", evidence: `${critDw} unresolved critical dark web / infostealer exposure(s)` },

    "CIS-01.1": exposedSecrets === 0
      ? { status: "pass", evidence: "No exposed .git/.env or dangling CNAME takeover risks detected" }
      : { status: "fail", evidence: `${exposedSecrets} critical/high attack surface exposure(s) open` },

    "CIS-07.4": externalTelemetry.patch_compliance !== undefined
      ? {
          status: externalTelemetry.patch_compliance >= 90 ? "pass" : externalTelemetry.patch_compliance >= 70 ? "warning" : "fail",
          evidence: `PulsePatch compliance: ${externalTelemetry.patch_compliance}%`,
        }
      : { status: "unknown", evidence: "Sync PulsePatch telemetry to auto-verify" },

    "CIS-10.1": externalTelemetry.av_coverage !== undefined
      ? {
          status: externalTelemetry.av_coverage >= 95 ? "pass" : externalTelemetry.av_coverage >= 75 ? "warning" : "fail",
          evidence: `PulseRMM Endpoint AV/EDR active: ${externalTelemetry.av_coverage}%`,
        }
      : { status: "unknown", evidence: "Sync PulseRMM endpoint telemetry to auto-verify" },

    "CIS-11.2": externalTelemetry.backup_ok !== undefined
      ? {
          status: externalTelemetry.backup_ok ? "pass" : "warning",
          evidence: externalTelemetry.backup_evidence || "Synced from PulseRMM Backup & DR",
        }
      : { status: "unknown", evidence: "Verify in PulseRMM Backup & DR or attest manually" },
  };

  for (const ctrl of COMPLIANCE_CONTROLS) {
    const prev = existingMap.get(ctrl.id);
    // Preserve manual attestations for non-automated controls or overridden ones
    if (prev && prev.auto_source === "manual") continue;
    const ev = autoEval[ctrl.id];
    const status = ev ? ev.status : (prev?.status || "unknown");
    const evidence = ev ? ev.evidence : (prev?.evidence || "Manual attestation required");
    const source = ev ? "auto" : (prev?.auto_source || "manual_pending");

    await env.DB.prepare(
      `INSERT INTO compliance_checks (id, org_id, framework, control_id, title, category, status, evidence, auto_source, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)
       ON CONFLICT(org_id, control_id) DO UPDATE SET
         title=excluded.title, category=excluded.category, status=excluded.status,
         evidence=excluded.evidence, auto_source=excluded.auto_source, updated_at=excluded.updated_at`,
    )
      .bind(prev?.id || randomId("cmp"), orgId, ctrl.framework, ctrl.id, ctrl.title, ctrl.category, status, evidence, source, now)
      .run();
  }

  return (await env.DB.prepare("SELECT * FROM compliance_checks WHERE org_id=? ORDER BY control_id").bind(orgId).all()).results || [];
}

export async function recomputeOrgScore(env, orgId) {
  const domains = (await env.DB.prepare("SELECT score, blacklisted, last_scan_at FROM domains WHERE org_id=?").bind(orgId).all()).results || [];
  const findings = (await env.DB.prepare("SELECT severity FROM security_findings WHERE org_id=? AND status='open'").bind(orgId).all()).results || [];
  const exposures = (await env.DB.prepare("SELECT severity FROM darkweb_exposures WHERE org_id=? AND status NOT IN ('mitigated','false_positive')").bind(orgId).all()).results || [];

  const openCritical =
    findings.filter((f) => f.severity === "critical").length +
    exposures.filter((e) => e.severity === "critical").length;
  const openHigh =
    findings.filter((f) => f.severity === "high").length +
    exposures.filter((e) => e.severity === "high").length;

  let baseScore = domains.length > 0
    ? Math.round(domains.reduce((acc, d) => acc + Number(d.score || 0), 0) / domains.length)
    : 85;
  // Penalize unresolved dark web exposures
  const dwPenalty = Math.min(40, exposures.filter((e) => e.severity === "critical").length * 12 + exposures.filter((e) => e.severity === "high").length * 5);
  const finalScore = Math.max(0, Math.min(100, baseScore - dwPenalty));
  const grade = domains.length === 0 && exposures.length === 0 ? "N/A" : scoreToGrade(finalScore);
  const now = nowIso();

  await env.DB.prepare(
    `UPDATE organizations
     SET security_score=?, grade=?, open_critical=?, open_high=?, darkweb_exposures=?, last_scan_at=?, updated_at=?
     WHERE id=?`,
  )
    .bind(finalScore, grade, openCritical, openHigh, exposures.length, now, now, orgId)
    .run();

  return { security_score: finalScore, grade, open_critical: openCritical, open_high: openHigh, darkweb_exposures: exposures.length };
}

function escHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function buildExecutiveReportHtml(org, domains, findings, exposures, compliance) {
  const passCount = compliance.filter((c) => c.status === "pass").length;
  const pct = compliance.length ? Math.round((passCount / compliance.length) * 100) : 0;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>PulseSecure Executive Security Assessment — ${escHtml(org.name)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #f8fafc; }
  .sheet { max-width: 960px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 36px; box-shadow: 0 10px 30px rgba(15,23,42,.06); }
  .hdr { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 24px; }
  .brand { font-size: 13px; font-weight: 700; color: #4f46e5; letter-spacing: .06em; text-transform: uppercase; }
  h1 { margin: 6px 0 4px; font-size: 26px; }
  .grade-box { text-align: center; background: #0f172a; color: #fff; padding: 14px 24px; border-radius: 12px; min-width: 110px; }
  .grade-box .g { font-size: 36px; font-weight: 800; line-height: 1; }
  .grade-box .s { font-size: 12px; opacity: .8; margin-top: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 26px; }
  .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; }
  .kpi .l { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
  .kpi .v { font-size: 22px; font-weight: 800; margin-top: 4px; }
  h2 { font-size: 16px; border-left: 4px solid #4f46e5; padding-left: 10px; margin: 26px 0 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 16px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .critical, .fail { background: #fee2e2; color: #b91c1c; }
  .high, .warning { background: #fef3c7; color: #b45309; }
  .medium { background: #e0e7ff; color: #3730a3; }
  .low, .pass { background: #d1fae5; color: #065f46; }
  .unknown { background: #e2e8f0; color: #475569; }
  .no-print { margin-bottom: 16px; display: flex; justify-content: flex-end; gap: 8px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: none; box-shadow: none; padding: 0; } .no-print { display: none; } }
</style>
</head>
<body>
  <div class="no-print">
    <button onclick="window.print()" style="padding:8px 16px;background:#4f46e5;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer">Print / Save as PDF</button>
  </div>
  <div class="sheet">
    <div class="hdr">
      <div>
        <div class="brand">PulseSecure — External &amp; Dark Web Security Assessment</div>
        <h1>${escHtml(org.name)}</h1>
        <div style="color:#64748b;font-size:13px">Primary Domain: <strong>${escHtml(org.primary_domain || "N/A")}</strong> &bull; Generated: ${escHtml(new Date().toUTCString())}</div>
      </div>
      <div class="grade-box">
        <div class="g">${escHtml(org.grade || "N/A")}</div>
        <div class="s">Score ${escHtml(org.security_score)}/100</div>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="l">Monitored Domains</div><div class="v">${domains.length}</div></div>
      <div class="kpi"><div class="l">Critical / High Risks</div><div class="v" style="color:${org.open_critical > 0 ? "#b91c1c" : "#0f172a"}">${org.open_critical} / ${org.open_high}</div></div>
      <div class="kpi"><div class="l">Dark Web Exposures</div><div class="v" style="color:${exposures.length > 0 ? "#b91c1c" : "#065f46"}">${exposures.length}</div></div>
      <div class="kpi"><div class="l">CIS / Insurance Readiness</div><div class="v">${pct}%</div></div>
    </div>

    <h2>Domain &amp; Email Security Posture</h2>
    <table>
      <thead><tr><th>Domain</th><th>Grade</th><th>SPF</th><th>DKIM</th><th>DMARC</th><th>DNSSEC</th><th>Headers</th></tr></thead>
      <tbody>
        ${domains.length ? domains.map((d) => `
          <tr>
            <td><strong>${escHtml(d.domain)}</strong></td>
            <td><strong>${escHtml(d.grade)}</strong> (${d.score})</td>
            <td><span class="pill ${escHtml(d.spf_status)}">${escHtml(d.spf_status)}</span></td>
            <td><span class="pill ${escHtml(d.dkim_status)}">${escHtml(d.dkim_status)}</span></td>
            <td><span class="pill ${escHtml(d.dmarc_status)}">${escHtml(d.dmarc_policy || d.dmarc_status)}</span></td>
            <td>${d.dnssec_enabled ? "Enabled" : "Off"}</td>
            <td>${d.headers_score}%</td>
          </tr>`).join("") : `<tr><td colspan="7">No domains scanned yet.</td></tr>`}
      </tbody>
    </table>

    <h2>Open Priority Security Findings (${findings.length})</h2>
    <table>
      <thead><tr><th>Severity</th><th>Category</th><th>Finding &amp; Recommended Remediation</th></tr></thead>
      <tbody>
        ${findings.length ? findings.slice(0, 20).map((f) => `
          <tr>
            <td><span class="pill ${escHtml(f.severity)}">${escHtml(f.severity)}</span></td>
            <td>${escHtml(f.category)}</td>
            <td><strong>${escHtml(f.title)}</strong><div style="color:#475569;margin-top:3px">${escHtml(f.description)}</div><div style="color:#065f46;margin-top:3px"><em>Fix: ${escHtml(f.remediation)}</em></div></td>
          </tr>`).join("") : `<tr><td colspan="3">No open security findings.</td></tr>`}
      </tbody>
    </table>

    <h2>Dark Web &amp; Credential Exposure Summary (${exposures.length})</h2>
    <table>
      <thead><tr><th>Severity</th><th>Source</th><th>Breach / Exposure</th><th>Target</th><th>Status</th></tr></thead>
      <tbody>
        ${exposures.length ? exposures.slice(0, 20).map((e) => `
          <tr>
            <td><span class="pill ${escHtml(e.severity)}">${escHtml(e.severity)}</span></td>
            <td>${escHtml(e.source)}</td>
            <td><strong>${escHtml(e.breach_name)}</strong><div style="color:#475569;font-size:12px">${escHtml(e.summary)}</div></td>
            <td>${escHtml(e.exposed_email || e.exposed_domain)}</td>
            <td><span class="pill ${escHtml(e.status)}">${escHtml(e.status)}</span></td>
          </tr>`).join("") : `<tr><td colspan="5">No active Dark Web exposures detected.</td></tr>`}
      </tbody>
    </table>

    <h2>CIS Controls v8 &amp; Cyber Insurance Readiness</h2>
    <table>
      <thead><tr><th>Control</th><th>Title</th><th>Status</th><th>Evidence</th></tr></thead>
      <tbody>
        ${compliance.map((c) => `
          <tr>
            <td><strong>${escHtml(c.control_id)}</strong></td>
            <td>${escHtml(c.title)}</td>
            <td><span class="pill ${escHtml(c.status)}">${escHtml(c.status)}</span></td>
            <td>${escHtml(c.evidence)}</td>
          </tr>`).join("")}
      </tbody>
    </table>
  </div>
</body>
</html>`;
}
