// PulseSecure Dark Web, Infostealer, Breach & Ransomware Leak-Site Scanner
// Out-of-the-box live OSINT feeds (XposedOrNot, Hudson Rock Cavalier, Ransomware.live, URLhaus, HIBP Pwned Passwords)
// plus pluggable BYO API keys (HIBP v3, DeHashed).

import { nowIso, sha1Hex, sha256Hex } from "./crypto.js";

async function fetchJson(url, opts = {}, timeoutMs = 7000) {
  try {
    const res = await fetch(url, {
      ...opts,
      headers: {
        Accept: "application/json",
        "User-Agent": "PulseSecure-DarkWeb/1.0 (+https://pulsesecure.bk-designs.com)",
        ...(opts.headers || {}),
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, error: String(err?.message || err), data: null };
  }
}

function classifyBreachSeverity(dataClasses = [], isStealer = false) {
  if (isStealer) return "critical";
  const joined = (Array.isArray(dataClasses) ? dataClasses : []).join(" ").toLowerCase();
  if (/plaintext|password|credential|credit card|ssn|social security|bank|api key|private key|session cookie/.test(joined)) {
    return "critical";
  }
  if (/hash|phone|address|ip address|dob|birth|token/.test(joined)) return "high";
  return "medium";
}

// 1. Hudson Rock Cavalier OSINT API (Free live infostealer database)
async function checkHudsonRock(targetType, targetValue) {
  const exposures = [];
  const endpoint =
    targetType === "email"
      ? `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=${encodeURIComponent(targetValue)}`
      : `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=${encodeURIComponent(targetValue)}`;

  const res = await fetchJson(endpoint, {}, 7500);
  if (!res.ok || !res.data) return { source: "hudsonrock", ok: false, status: res.status, exposures };

  const d = res.data;
  if (targetType === "email") {
    const stealers = Array.isArray(d.stealers) ? d.stealers : [];
    for (const st of stealers.slice(0, 15)) {
      const compDate = st.date_compromised || null;
      const computer = st.computer_name || "Unknown Host";
      const os = st.operating_system || "Unknown OS";
      const malware = st.malware_path || "Infostealer";
      exposures.push({
        source: "Hudson Rock Infostealer",
        breach_name: `Infostealer Compromise (${computer})`,
        breach_date: compDate,
        exposed_email: targetValue,
        exposed_domain: targetValue.split("@")[1] || "",
        data_classes: ["Infostealer Log", "Browser Credentials", "Session Cookies", "Autofill"],
        severity: "critical",
        summary: `Email ${targetValue} found in infostealer log on host "${computer}" (${os}). Malware path: ${malware}.`,
        raw: st,
      });
    }
  } else {
    const totalEmp = Number(d.employees || 0);
    const totalUsers = Number(d.users || 0);
    const thirdParties = Number(d.third_parties || 0);
    const totalCorp = Number(d.total_corporate_services || 0);
    if (totalEmp > 0 || totalUsers > 0) {
      const sev = totalEmp > 0 ? "critical" : "high";
      exposures.push({
        source: "Hudson Rock Infostealer",
        breach_name: `Infostealer Exposure Summary (${targetValue})`,
        breach_date: d.last_employee_compromised || d.last_user_compromised || nowIso(),
        exposed_email: "",
        exposed_domain: targetValue,
        data_classes: [
          ...(totalEmp > 0 ? [`${totalEmp} Compromised Employee(s)`] : []),
          ...(totalUsers > 0 ? [`${totalUsers} Compromised User(s)`] : []),
          ...(thirdParties > 0 ? [`${thirdParties} Third-Party Compromise(s)`] : []),
          "Infostealer Credentials",
        ],
        severity: sev,
        summary: `Hudson Rock Cavalier detected ${totalEmp} compromised employee device(s), ${totalUsers} compromised user(s), and ${totalCorp} exposed corporate service URL(s) linked to ${targetValue}.`,
        raw: {
          employees: totalEmp,
          users: totalUsers,
          third_parties: thirdParties,
          total_corporate_services: totalCorp,
          stealer_families: d.stealerFamilies || {},
          top_urls: Array.isArray(d.data?.employees_urls) ? d.data.employees_urls.slice(0, 10) : [],
        },
      });
    }
  }
  return { source: "hudsonrock", ok: true, status: res.status, exposures };
}

// 2. XposedOrNot (Free live email breach analytics API)
async function checkXposedOrNot(targetType, targetValue) {
  const exposures = [];
  if (targetType !== "email") return { source: "xposedornot", ok: true, status: 200, exposures };

  const res = await fetchJson(
    `https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(targetValue)}`,
    {},
    7500,
  );
  if (!res.ok || !res.data) {
    // 404 means clean (not found in breaches)
    return { source: "xposedornot", ok: res.status === 404, status: res.status, exposures };
  }
  const details = res.data?.ExposedBreaches?.breaches_details;
  if (Array.isArray(details)) {
    for (const b of details.slice(0, 25)) {
      const classes = String(b.xposed_data || "").split(";").map((s) => s.trim()).filter(Boolean);
      const sev = classifyBreachSeverity(classes, false);
      exposures.push({
        source: "XposedOrNot",
        breach_name: String(b.breach || "Unknown Breach"),
        breach_date: String(b.xposed_date || ""),
        exposed_email: targetValue,
        exposed_domain: targetValue.split("@")[1] || "",
        data_classes: classes.length ? classes : ["Email Address"],
        severity: sev,
        summary: `${targetValue} appeared in the ${b.breach} breach (${b.xposed_date || "unknown date"}). Exposed: ${classes.join(", ") || "Email"}. ${String(b.details || "").slice(0, 220)}`,
        raw: { breach: b.breach, domain: b.domain, industry: b.industry, records: b.xposed_records, password_risk: b.password_risk },
      });
    }
  }
  return { source: "xposedornot", ok: true, status: res.status, exposures };
}

// 3. Ransomware.live Public Leak-Site Victim Search (Free live ransomware tracker)
async function checkRansomwareLive(targetType, targetValue) {
  const exposures = [];
  const query = targetType === "email" ? targetValue.split("@")[1] : targetValue;
  if (!query || query.length < 4) return { source: "ransomware.live", ok: true, status: 200, exposures };

  const res = await fetchJson(`https://api.ransomware.live/v2/searchvictims/${encodeURIComponent(query)}`, {}, 7000);
  if (!res.ok || !Array.isArray(res.data)) {
    return { source: "ransomware.live", ok: res.status === 404, status: res.status, exposures };
  }
  const qLow = query.toLowerCase();
  for (const v of res.data.slice(0, 10)) {
    const victimName = String(v.victim || v.post_title || "").toLowerCase();
    const website = String(v.website || "").toLowerCase();
    // Avoid noisy broad substring false positives
    if (!victimName.includes(qLow) && !website.includes(qLow)) continue;
    exposures.push({
      source: "Ransomware.live",
      breach_name: `Ransomware Leak Claim: ${v.group || v.group_name || "Unknown Group"}`,
      breach_date: v.published || v.discovered || nowIso(),
      exposed_email: "",
      exposed_domain: query,
      data_classes: ["Ransomware Leak Site", "Exfiltrated Corporate Data"],
      severity: "critical",
      summary: `Ransomware group "${v.group || v.group_name || "unknown"}" listed victim "${v.victim || v.post_title}" (${v.website || query}). ${String(v.description || "").slice(0, 220)}`,
      raw: v,
    });
  }
  return { source: "ransomware.live", ok: true, status: res.status, exposures };
}

// 4. URLhaus Abuse.ch Malware Host Check (Free live malware URL feed)
async function checkUrlhaus(targetType, targetValue) {
  const exposures = [];
  if (targetType !== "domain") return { source: "urlhaus", ok: true, status: 200, exposures };

  const form = new URLSearchParams({ host: targetValue });
  const res = await fetchJson("https://urlhaus-api.abuse.ch/v1/host/", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  }, 6000);
  if (!res.ok || !res.data || res.data.query_status !== "ok") {
    return { source: "urlhaus", ok: res.ok, status: res.status, exposures };
  }
  const urls = Array.isArray(res.data.urls) ? res.data.urls : [];
  const activeUrls = urls.filter((u) => u.url_status === "online");
  if (urls.length > 0) {
    exposures.push({
      source: "URLhaus (abuse.ch)",
      breach_name: `Malware URL Hosting Detected (${targetValue})`,
      breach_date: urls[0]?.date_added || nowIso(),
      exposed_email: "",
      exposed_domain: targetValue,
      data_classes: ["Malware Distribution", `${activeUrls.length} Active / ${urls.length} Total URL(s)`],
      severity: activeUrls.length > 0 ? "critical" : "high",
      summary: `URLhaus recorded ${urls.length} malware URL(s) on ${targetValue} (${activeUrls.length} currently online). Tags: ${(urls[0]?.tags || []).join(", ") || "malware"}.`,
      raw: { url_count: urls.length, active_count: activeUrls.length, sample: urls.slice(0, 5) },
    });
  }
  return { source: "urlhaus", ok: true, status: res.status, exposures };
}

// 5. Optional BYO Have I Been Pwned (HIBP v3)
async function checkHibpV3(targetType, targetValue, apiKey) {
  const exposures = [];
  if (!apiKey) return { source: "hibp", ok: false, skipped: true, exposures };

  if (targetType === "email") {
    const res = await fetchJson(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(targetValue)}?truncateResponse=false`,
      { headers: { "hibp-api-key": apiKey } },
      7000,
    );
    if (res.status === 404) return { source: "hibp", ok: true, status: 404, exposures };
    if (res.ok && Array.isArray(res.data)) {
      for (const b of res.data.slice(0, 30)) {
        exposures.push({
          source: "Have I Been Pwned",
          breach_name: b.Title || b.Name,
          breach_date: b.BreachDate || "",
          exposed_email: targetValue,
          exposed_domain: targetValue.split("@")[1] || "",
          data_classes: b.DataClasses || [],
          severity: classifyBreachSeverity(b.DataClasses, b.IsStealerLog),
          summary: `${targetValue} exposed in ${b.Title} (${b.BreachDate}). Compromised data: ${(b.DataClasses || []).join(", ")}.`,
          raw: { Name: b.Name, PwnCount: b.PwnCount, IsVerified: b.IsVerified, IsStealerLog: b.IsStealerLog },
        });
      }
    }
    return { source: "hibp", ok: res.ok, status: res.status, exposures };
  }
  if (targetType === "domain") {
    const res = await fetchJson(
      `https://haveibeenpwned.com/api/v3/breacheddomain/${encodeURIComponent(targetValue)}`,
      { headers: { "hibp-api-key": apiKey } },
      7000,
    );
    if (res.status === 404) return { source: "hibp", ok: true, status: 404, exposures };
    if (res.ok && res.data && typeof res.data === "object") {
      for (const [alias, breaches] of Object.entries(res.data).slice(0, 40)) {
        const email = `${alias}@${targetValue}`;
        for (const bName of (Array.isArray(breaches) ? breaches : []).slice(0, 10)) {
          exposures.push({
            source: "Have I Been Pwned",
            breach_name: String(bName),
            breach_date: "",
            exposed_email: email,
            exposed_domain: targetValue,
            data_classes: ["Domain Account Breach"],
            severity: "high",
            summary: `Corporate account ${email} was exposed in breach "${bName}" (HIBP Domain Search).`,
            raw: { alias, breach: bName },
          });
        }
      }
    }
    return { source: "hibp", ok: res.ok, status: res.status, exposures };
  }
  return { source: "hibp", ok: true, skipped: true, exposures };
}

// 6. Optional BYO DeHashed
async function checkDeHashed(targetType, targetValue, email, apiKey) {
  const exposures = [];
  if (!email || !apiKey) return { source: "dehashed", ok: false, skipped: true, exposures };
  const q = targetType === "email" ? `email:"${targetValue}"` : `domain:"${targetValue}"`;
  const auth = "Basic " + btoa(`${email}:${apiKey}`);
  const res = await fetchJson(`https://api.dehashed.com/search?query=${encodeURIComponent(q)}&size=25`, {
    headers: { Authorization: auth, Accept: "application/json" },
  }, 7500);
  if (res.ok && Array.isArray(res.data?.entries)) {
    for (const e of res.data.entries.slice(0, 25)) {
      const hasPlain = Boolean(e.password);
      const hasHash = Boolean(e.hashed_password);
      const classes = ["Email"];
      if (hasPlain) classes.push("Plaintext Password");
      if (hasHash) classes.push("Password Hash");
      if (e.username) classes.push("Username");
      if (e.ip_address) classes.push("IP Address");
      exposures.push({
        source: "DeHashed",
        breach_name: e.database_name || "Credential Dump",
        breach_date: "",
        exposed_email: e.email || (targetType === "email" ? targetValue : ""),
        exposed_domain: targetType === "domain" ? targetValue : (e.email?.split("@")[1] || ""),
        data_classes: classes,
        severity: hasPlain ? "critical" : hasHash ? "high" : "medium",
        summary: `DeHashed found ${e.email || targetValue} in "${e.database_name || "leaked database"}" (${hasPlain ? "PLAINTEXT PASSWORD EXPOSED" : hasHash ? "password hash exposed" : "identity data exposed"}).`,
        raw: { database_name: e.database_name, has_password: hasPlain, has_hash: hasHash, username: e.username || "" },
      });
    }
  }
  return { source: "dehashed", ok: res.ok, status: res.status, exposures };
}

// 7. HIBP Pwned Passwords k-Anonymity check (never sends password or full SHA-1)
export async function checkPwnedPassword(password) {
  if (!password || typeof password !== "string") throw new Error("Password is required.");
  const fullHash = await sha1Hex(password);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { "Add-Padding": "true", "User-Agent": "PulseSecure/1.0" },
    signal: AbortSignal.timeout(5500),
  });
  if (!res.ok) throw new Error(`Pwned Passwords API returned HTTP ${res.status}`);
  const text = await res.text();
  let count = 0;
  for (const line of text.split(/\r?\n/)) {
    const [suf, cnt] = line.trim().split(":");
    if (suf && suf.toUpperCase() === suffix) {
      count = parseInt(cnt, 10) || 0;
      break;
    }
  }
  return {
    pwned: count > 0,
    occurrences: count,
    sha1_prefix: prefix,
    checked_at: nowIso(),
  };
}

export async function runDarkWebScan(targetType, targetValue, keys = {}) {
  const val = String(targetValue || "").trim().toLowerCase();
  const type = ["domain", "email", "brand"].includes(targetType) ? targetType : "domain";

  const tasks = [
    checkHudsonRock(type, val),
    checkXposedOrNot(type, val),
    checkRansomwareLive(type, val),
    checkUrlhaus(type, val),
  ];
  if (keys.hibp_api_key) tasks.push(checkHibpV3(type, val, keys.hibp_api_key));
  if (keys.dehashed_email && keys.dehashed_api_key) {
    tasks.push(checkDeHashed(type, val, keys.dehashed_email, keys.dehashed_api_key));
  }

  const results = await Promise.all(tasks);
  const allExposures = [];
  const feedStatuses = [];

  for (const r of results) {
    feedStatuses.push({ source: r.source, ok: Boolean(r.ok), status: r.status || 0, count: (r.exposures || []).length });
    for (const ex of r.exposures || []) {
      const fp = await sha256Hex(`${type}|${val}|${ex.source}|${ex.breach_name}|${ex.exposed_email || ex.exposed_domain}`);
      allExposures.push({ ...ex, fingerprint: `dw:${fp.slice(0, 32)}` });
    }
  }

  return {
    target_type: type,
    target_value: val,
    checked_at: nowIso(),
    feeds: feedStatuses,
    exposures: allExposures,
  };
}
