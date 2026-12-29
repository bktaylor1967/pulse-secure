// PulseSecure Live Domain, Email Auth, Web/TLS, Subdomain & Typosquatting Scanner
// Executes real edge checks using DNS-over-HTTPS (Cloudflare DoH), HTTP probes, RDAP, and CT logs.

import { nowIso, randomId, scoreToGrade } from "./crypto.js";

const DOH_URL = "https://cloudflare-dns.com/dns-query";
const COMMON_DKIM_SELECTORS = [
  "selector1", "selector2", "google", "default", "k1", "s1", "s2",
  "dkim", "mail", "zoho", "mandrill", "sendgrid", "protonmail", "mimecast",
];

const TAKEOVER_FINGERPRINTS = [
  { pattern: /\.azurewebsites\.net$/i, provider: "Azure App Service" },
  { pattern: /\.cloudapp\.net$/i, provider: "Azure CloudApp" },
  { pattern: /\.github\.io$/i, provider: "GitHub Pages" },
  { pattern: /\.herokuapp\.com$/i, provider: "Heroku" },
  { pattern: /\.s3[\.-].*amazonaws\.com$/i, provider: "AWS S3" },
  { pattern: /\.myshopify\.com$/i, provider: "Shopify" },
  { pattern: /\.pantheonsite\.io$/i, provider: "Pantheon" },
  { pattern: /\.zendesk\.com$/i, provider: "Zendesk" },
  { pattern: /\.fastly\.net$/i, provider: "Fastly" },
  { pattern: /\.ghost\.io$/i, provider: "Ghost" },
  { pattern: /\.netlify\.app$/i, provider: "Netlify" },
  { pattern: /\.vercel\.app$/i, provider: "Vercel" },
];

export function normalizeDomain(input) {
  let d = String(input || "").trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "").replace(/^\.+|\.+$/g, "");
  if (d.startsWith("www.")) d = d.slice(4);
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) {
    return "";
  }
  return d;
}

async function fetchJsonSafe(url, opts = {}, timeoutMs = 6000) {
  try {
    const res = await fetch(url, {
      ...opts,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    const text = await res.text();
    if (text.length > 1_200_000) {
      return { ok: true, status: res.status, data: JSON.parse(text.slice(0, 1_200_000)) };
    }
    return { ok: true, status: res.status, data: text ? JSON.parse(text) : null };
  } catch (err) {
    return { ok: false, status: 0, error: String(err?.message || err), data: null };
  }
}

async function fetchTextSafe(url, opts = {}, timeoutMs = 5500, maxBytes = 65536) {
  try {
    const res = await fetch(url, {
      redirect: opts.redirect || "follow",
      headers: { "User-Agent": "PulseSecure-Scanner/1.0 (+https://pulsesecure.bk-designs.com)", ...(opts.headers || {}) },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const hdrs = {};
    res.headers.forEach((v, k) => { hdrs[k.toLowerCase()] = v; });
    let body = "";
    if (res.body && maxBytes > 0) {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.byteLength;
      }
      try { reader.cancel(); } catch {}
      const merged = new Uint8Array(Math.min(total, maxBytes));
      let offset = 0;
      for (const c of chunks) {
        const take = Math.min(c.byteLength, merged.byteLength - offset);
        merged.set(c.subarray(0, take), offset);
        offset += take;
        if (offset >= merged.byteLength) break;
      }
      body = new TextDecoder("utf-8", { fatal: false }).decode(merged);
    }
    return { ok: true, status: res.status, url: res.url, headers: hdrs, body };
  } catch (err) {
    return { ok: false, status: 0, url, headers: {}, body: "", error: String(err?.message || err) };
  }
}

export async function dohQuery(name, type = "A", doFlag = false) {
  const url = `${DOH_URL}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}${doFlag ? "&do=1" : ""}`;
  const res = await fetchJsonSafe(url, { headers: { Accept: "application/dns-json" } }, 4500);
  if (!res.ok || !res.data) return { status: -1, ad: false, answers: [] };
  const answers = Array.isArray(res.data.Answer)
    ? res.data.Answer.map((a) => ({
        name: String(a.name || "").replace(/\.$/, ""),
        type: a.type,
        ttl: a.TTL,
        data: String(a.data || "").replace(/^"|"$/g, "").replace(/"\s*"/g, ""),
      }))
    : [];
  return { status: Number(res.data.Status ?? -1), ad: Boolean(res.data.AD), answers };
}

function analyzeSpf(txtRecords) {
  const spfRecords = txtRecords.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  if (spfRecords.length === 0) {
    return { status: "missing", valid: false, record: "", lookups: 0, mechanism: "none", issues: ["No SPF TXT record found"] };
  }
  const issues = [];
  if (spfRecords.length > 1) {
    issues.push(`Multiple SPF records detected (${spfRecords.length}) — causes RFC 7208 PermError`);
  }
  const rec = spfRecords[0].trim();
  const tokens = rec.split(/\s+/).slice(1);
  let lookups = 0;
  let allMech = "none";
  for (const tok of tokens) {
    const low = tok.toLowerCase();
    if (/^(include:|a$|a:|a\/|mx$|mx:|mx\/|ptr|exists:|redirect=)/.test(low)) lookups++;
    if (low === "-all" || low === "~all" || low === "?all" || low === "+all" || low === "all") {
      allMech = low === "all" ? "+all" : low;
    }
    if (low.startsWith("ptr")) issues.push("Deprecated 'ptr' mechanism in SPF");
  }
  if (lookups > 10) issues.push(`SPF exceeds 10 DNS lookup limit (${lookups} mechanisms)`);
  if (allMech === "+all") issues.push("SPF uses '+all' (allows ANY server on the internet to spoof this domain)");
  else if (allMech === "?all" || allMech === "none") issues.push(`SPF uses weak qualifier (${allMech}) — recommend '-all' or '~all'`);

  let status = "pass";
  if (spfRecords.length > 1 || allMech === "+all" || lookups > 10) status = "fail";
  else if (allMech === "?all" || allMech === "none" || issues.length > 0) status = "warning";
  return { status, valid: status !== "fail", record: rec, lookups, mechanism: allMech, count: spfRecords.length, issues };
}

function analyzeDmarc(txtRecords) {
  const recs = txtRecords.filter((t) => /^v=dmarc1(\s|;|$)/i.test(t.trim()));
  if (recs.length === 0) {
    return { status: "missing", policy: "none", sp: "", pct: 100, rua: "", ruf: "", record: "", issues: ["No DMARC record at _dmarc"] };
  }
  const rec = recs[0].trim();
  const tags = {};
  for (const part of rec.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) tags[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
  }
  const policy = (tags.p || "none").toLowerCase();
  const sp = (tags.sp || policy).toLowerCase();
  const pct = tags.pct !== undefined ? Number(tags.pct) : 100;
  const rua = tags.rua || "";
  const ruf = tags.ruf || "";
  const issues = [];
  if (policy === "none") issues.push("DMARC policy is 'p=none' (monitoring only — spoofed emails are still delivered)");
  if (!rua) issues.push("No aggregate reporting URI (rua=) configured");
  if (pct < 100) issues.push(`DMARC applies to only ${pct}% of messages (pct=${pct})`);
  const status = policy === "reject" ? "pass" : policy === "quarantine" ? "pass" : "warning";
  return { status, policy, sp, pct, rua, ruf, adkim: tags.adkim || "r", aspf: tags.aspf || "r", record: rec, issues };
}

async function probeDkimSelectors(domain, customSelectors = []) {
  const selectors = Array.from(new Set([...customSelectors, ...COMMON_DKIM_SELECTORS])).slice(0, 18);
  const found = [];
  await Promise.all(
    selectors.map(async (sel) => {
      const q = await dohQuery(`${sel}._domainkey.${domain}`, "TXT");
      const recs = q.answers.map((a) => a.data).filter((d) => /v=dkim1|p=/i.test(d) || d.includes("._domainkey."));
      if (recs.length > 0) {
        found.push({ selector: sel, record: recs[0].slice(0, 220) });
      }
    }),
  );
  return {
    status: found.length > 0 ? "pass" : "warning",
    selectors_checked: selectors.length,
    found,
  };
}

async function checkDnsbl(domain, ips) {
  const checks = [];
  // Domain blacklist: Spamhaus DBL
  const dblQ = await dohQuery(`${domain}.dbl.spamhaus.org`, "A");
  const dblHits = dblQ.answers.map((a) => a.data).filter((ip) => ip.startsWith("127.0.1.") && !ip.endsWith(".255"));
  checks.push({ list: "Spamhaus DBL", target: domain, listed: dblHits.length > 0, codes: dblHits });

  const firstIp = (ips || []).find((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip));
  if (firstIp) {
    const rev = firstIp.split(".").reverse().join(".");
    const ipLists = [
      { name: "Spamhaus ZEN", zone: "zen.spamhaus.org" },
      { name: "SpamCop", zone: "bl.spamcop.net" },
      { name: "Barracuda BRBL", zone: "b.barracudacentral.org" },
    ];
    await Promise.all(
      ipLists.map(async (bl) => {
        const r = await dohQuery(`${rev}.${bl.zone}`, "A");
        const hits = r.answers
          .map((a) => a.data)
          .filter((ip) => ip.startsWith("127.0.0.") && !["127.255.255.252", "127.255.255.254", "127.255.255.255"].includes(ip));
        checks.push({ list: bl.name, target: firstIp, listed: hits.length > 0, codes: hits });
      }),
    );
  }
  return {
    blacklisted: checks.some((c) => c.listed),
    checks,
  };
}

async function checkRdap(domain) {
  const res = await fetchJsonSafe(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
    headers: { Accept: "application/rdap+json, application/json" },
  }, 5500);
  if (!res.ok || !res.data) {
    return { available: false, registrar: "", expires_at: null, created_at: null, days_until_expiry: null, statuses: [] };
  }
  const d = res.data;
  const events = Array.isArray(d.events) ? d.events : [];
  const exp = events.find((e) => e.eventAction === "expiration")?.eventDate || null;
  const reg = events.find((e) => e.eventAction === "registration")?.eventDate || null;
  let registrar = "";
  if (Array.isArray(d.entities)) {
    const rEnt = d.entities.find((e) => Array.isArray(e.roles) && e.roles.includes("registrar"));
    if (rEnt?.vcardArray?.[1]) {
      const fn = rEnt.vcardArray[1].find((x) => x[0] === "fn");
      if (fn?.[3]) registrar = String(fn[3]);
    }
  }
  const daysUntil = exp ? Math.floor((new Date(exp).getTime() - Date.now()) / 86400_000) : null;
  return {
    available: true,
    registrar,
    expires_at: exp,
    created_at: reg,
    days_until_expiry: daysUntil,
    statuses: Array.isArray(d.status) ? d.status : [],
    transfer_locked: Array.isArray(d.status) && d.status.some((s) => /transfer/i.test(s)),
  };
}

async function checkWebAndTls(domain) {
  const [httpRes, httpsRes, secTxtRes, gitRes, envRes] = await Promise.all([
    fetchTextSafe(`http://${domain}/`, { redirect: "manual" }, 4500, 0),
    fetchTextSafe(`https://${domain}/`, { redirect: "follow" }, 5500, 4096),
    fetchTextSafe(`https://${domain}/.well-known/security.txt`, { redirect: "follow" }, 4000, 2048),
    fetchTextSafe(`https://${domain}/.git/HEAD`, { redirect: "manual" }, 3500, 256),
    fetchTextSafe(`https://${domain}/.env`, { redirect: "manual" }, 3500, 512),
  ]);

  const loc = httpRes.headers?.location || "";
  const redirectsToHttps = httpRes.status >= 300 && httpRes.status < 400 && loc.toLowerCase().startsWith("https://");
  const httpsReachable = httpsRes.ok && httpsRes.status > 0;
  const h = httpsRes.headers || {};

  const headerChecks = {
    hsts: { present: Boolean(h["strict-transport-security"]), value: h["strict-transport-security"] || "" },
    csp: { present: Boolean(h["content-security-policy"]), value: (h["content-security-policy"] || "").slice(0, 200) },
    x_frame_options: { present: Boolean(h["x-frame-options"]), value: h["x-frame-options"] || "" },
    x_content_type_options: { present: (h["x-content-type-options"] || "").toLowerCase() === "nosniff", value: h["x-content-type-options"] || "" },
    referrer_policy: { present: Boolean(h["referrer-policy"]), value: h["referrer-policy"] || "" },
    permissions_policy: { present: Boolean(h["permissions-policy"]), value: (h["permissions-policy"] || "").slice(0, 140) },
  };
  const presentCount = Object.values(headerChecks).filter((c) => c.present).length;
  const headersScore = Math.round((presentCount / 6) * 100);

  const exposedGit = gitRes.ok && gitRes.status === 200 && /^ref:\s*refs\//m.test(gitRes.body || "");
  const exposedEnv = envRes.ok && envRes.status === 200 && /^[A-Z][A-Z0-9_]{2,}=.+$/m.test(envRes.body || "") && !/<html/i.test(envRes.body || "");
  const hasSecurityTxt = secTxtRes.ok && secTxtRes.status === 200 && /contact:/i.test(secTxtRes.body || "");

  return {
    http_status: httpRes.status,
    redirects_to_https: redirectsToHttps,
    https_reachable: httpsReachable,
    https_status: httpsRes.status,
    final_url: httpsRes.url || `https://${domain}/`,
    server_header: h["server"] || "",
    powered_by: h["x-powered-by"] || "",
    headers: headerChecks,
    headers_score: headersScore,
    security_txt: hasSecurityTxt,
    exposed_git: exposedGit,
    exposed_env: exposedEnv,
  };
}

export async function discoverSubdomainsAndTls(domain) {
  const res = await fetchJsonSafe(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
    headers: { Accept: "application/json", "User-Agent": "PulseSecure/1.0" },
  }, 7500);

  const hostMap = new Map();
  let latestCert = null;
  const nowMs = Date.now();

  if (res.ok && Array.isArray(res.data)) {
    for (const entry of res.data.slice(0, 400)) {
      const names = String(entry.name_value || "").split(/\r?\n/);
      const notAfter = entry.not_after ? new Date(entry.not_after + (entry.not_after.endsWith("Z") ? "" : "Z")).toISOString() : null;
      const issuer = String(entry.issuer_name || "").replace(/^.*CN=([^,]+).*$/, "$1").slice(0, 120);
      for (let raw of names) {
        raw = raw.trim().toLowerCase().replace(/^\*\./, "");
        if (!raw || (raw !== domain && !raw.endsWith("." + domain))) continue;
        if (!/^[a-z0-9.-]+$/.test(raw)) continue;
        if ((raw === domain || raw === `www.${domain}`) && notAfter) {
          if (!latestCert || new Date(notAfter).getTime() > new Date(latestCert.not_after).getTime()) {
            latestCert = {
              common_name: raw,
              issuer,
              not_before: entry.not_before || null,
              not_after: notAfter,
              days_remaining: Math.floor((new Date(notAfter).getTime() - nowMs) / 86400_000),
            };
          }
        }
        const existing = hostMap.get(raw);
        if (!existing || (notAfter && (!existing.tls_not_after || notAfter > existing.tls_not_after))) {
          hostMap.set(raw, { hostname: raw, tls_issuer: issuer, tls_not_after: notAfter });
        }
      }
    }
  }

  // Always include apex and common prefixes to probe if crt.sh was slow/empty
  const candidates = Array.from(hostMap.values()).slice(0, 28);
  if (candidates.length === 0) {
    for (const sub of ["www", "mail", "webmail", "vpn", "portal", "api", "autodiscover"]) {
      candidates.push({ hostname: `${sub}.${domain}`, tls_issuer: "", tls_not_after: null });
    }
  }

  const resolved = [];
  await Promise.all(
    candidates.map(async (item) => {
      const [aQ, cnameQ] = await Promise.all([
        dohQuery(item.hostname, "A"),
        dohQuery(item.hostname, "CNAME"),
      ]);
      const ips = aQ.answers.filter((a) => a.type === 1).map((a) => a.data);
      const cname = cnameQ.answers.find((a) => a.type === 5)?.data?.replace(/\.$/, "") || "";
      if (ips.length === 0 && !cname && !hostMap.has(item.hostname)) return;

      let takeoverRisk = "none";
      if (cname && ips.length === 0) {
        const match = TAKEOVER_FINGERPRINTS.find((fp) => fp.pattern.test(cname));
        takeoverRisk = match ? `high (${match.provider} dangling CNAME)` : "medium (unresolved CNAME)";
      }
      resolved.push({
        hostname: item.hostname,
        source: hostMap.has(item.hostname) ? "crt.sh" : "dns-probe",
        resolved_ips: ips,
        cname_target: cname,
        tls_issuer: item.tls_issuer || "",
        tls_not_after: item.tls_not_after || null,
        takeover_risk: takeoverRisk,
      });
    }),
  );

  return { latestCert, subdomains: resolved };
}

export async function scanLookalikeDomains(domain) {
  const parts = domain.split(".");
  if (parts.length < 2) return [];
  const sld = parts[0];
  const tld = parts.slice(1).join(".");
  const variants = [];
  const add = (cand, technique) => {
    const clean = normalizeDomain(cand);
    if (clean && clean !== domain && !variants.some((v) => v.candidate === clean)) {
      variants.push({ candidate: clean, technique });
    }
  };

  // TLD swaps
  for (const altTld of ["com", "net", "org", "co", "io", "us", "biz"]) {
    if (altTld !== tld) add(`${sld}.${altTld}`, "tld-swap");
  }
  // Common phishing prefixes/suffixes
  for (const suf of ["-login", "-support", "-secure", "-portal", "-mail", "hq"]) {
    add(`${sld}${suf}.${tld}`, "brand-combo");
  }
  // Character omission (first 3 positions)
  if (sld.length >= 5) {
    add(`${sld.slice(0, 1)}${sld.slice(2)}.${tld}`, "char-omission");
    add(`${sld.slice(0, -1)}.${tld}`, "char-omission");
    // Adjacent transposition
    add(`${sld[0]}${sld[2]}${sld[1]}${sld.slice(3)}.${tld}`, "transposition");
  }
  // Homoglyphs
  if (sld.includes("m")) add(`${sld.replace("m", "rn")}.${tld}`, "homoglyph");
  if (sld.includes("l")) add(`${sld.replace("l", "1")}.${tld}`, "homoglyph");
  if (sld.includes("o")) add(`${sld.replace("o", "0")}.${tld}`, "homoglyph");
  if (sld.includes("-")) add(`${sld.replace(/-/g, "")}.${tld}`, "hyphen-drop");

  const results = [];
  await Promise.all(
    variants.slice(0, 14).map(async (v) => {
      const [aQ, mxQ] = await Promise.all([
        dohQuery(v.candidate, "A"),
        dohQuery(v.candidate, "MX"),
      ]);
      const aRecs = aQ.answers.filter((a) => a.type === 1).map((a) => a.data);
      const mxRecs = mxQ.answers.filter((a) => a.type === 15).map((a) => a.data);
      const registered = aRecs.length > 0 || mxRecs.length > 0;
      const risk = registered && mxRecs.length > 0 ? "high" : registered ? "medium" : "low";
      results.push({
        candidate_domain: v.candidate,
        technique: v.technique,
        registered,
        a_records: aRecs,
        mx_records: mxRecs,
        risk_level: risk,
      });
    }),
  );
  return results.sort((a, b) => Number(b.registered) - Number(a.registered));
}

export async function runFullDomainScan(rawDomain, opts = {}) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) throw new Error("Invalid domain name.");

  const scannedAt = nowIso();

  // Parallel primary DNS & live probes
  const [
    aQ, aaaaQ, mxQ, nsQ, txtQ, caaQ, dsQ,
    dmarcQ, mtaStsTxtQ, tlsRptQ, bimiQ,
    dkim, web, rdap, surface,
  ] = await Promise.all([
    dohQuery(domain, "A", true),
    dohQuery(domain, "AAAA"),
    dohQuery(domain, "MX"),
    dohQuery(domain, "NS"),
    dohQuery(domain, "TXT"),
    dohQuery(domain, "CAA"),
    dohQuery(domain, "DS"),
    dohQuery(`_dmarc.${domain}`, "TXT"),
    dohQuery(`_mta-sts.${domain}`, "TXT"),
    dohQuery(`_smtp._tls.${domain}`, "TXT"),
    dohQuery(`default._bimi.${domain}`, "TXT"),
    probeDkimSelectors(domain, opts.dkimSelectors || []),
    checkWebAndTls(domain),
    checkRdap(domain),
    discoverSubdomainsAndTls(domain),
  ]);

  const aRecords = aQ.answers.filter((a) => a.type === 1).map((a) => a.data);
  const aaaaRecords = aaaaQ.answers.filter((a) => a.type === 28).map((a) => a.data);
  const mxRecords = mxQ.answers.filter((a) => a.type === 15).map((a) => a.data);
  const nsRecords = nsQ.answers.filter((a) => a.type === 2).map((a) => a.data);
  const txtRecords = txtQ.answers.filter((a) => a.type === 16).map((a) => a.data);
  const caaRecords = caaQ.answers.filter((a) => a.type === 257).map((a) => a.data);
  const dnssecEnabled = dsQ.answers.length > 0 || aQ.ad;

  const spf = analyzeSpf(txtRecords);
  const dmarc = analyzeDmarc(dmarcQ.answers.map((a) => a.data));
  const mtaSts = mtaStsTxtQ.answers.map((a) => a.data).find((d) => /v=STSv1/i.test(d)) || "";
  const tlsRpt = tlsRptQ.answers.map((a) => a.data).find((d) => /v=TLSRPTv1/i.test(d)) || "";
  const bimi = bimiQ.answers.map((a) => a.data).find((d) => /v=BIMI1/i.test(d)) || "";

  const reputation = await checkDnsbl(domain, aRecords);

  // Optional Shodan & VirusTotal enrichment if BYO API keys configured
  const extraIntel = {};
  if (opts.virustotalApiKey) {
    const vt = await fetchJsonSafe(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
      headers: { "x-apikey": opts.virustotalApiKey },
    }, 5500);
    if (vt.ok && vt.data?.data?.attributes?.last_analysis_stats) {
      extraIntel.virustotal = vt.data.data.attributes.last_analysis_stats;
    }
  }
  if (opts.shodanApiKey && aRecords[0]) {
    const sh = await fetchJsonSafe(`https://api.shodan.io/shodan/host/${encodeURIComponent(aRecords[0])}?key=${encodeURIComponent(opts.shodanApiKey)}`, {}, 5500);
    if (sh.ok && sh.data) {
      extraIntel.shodan = {
        ip: aRecords[0],
        ports: sh.data.ports || [],
        vulns: sh.data.vulns || [],
        org: sh.data.org || "",
        isp: sh.data.isp || "",
      };
    }
  }

  // Build actionable findings & calculate 0-100 score
  const findings = [];
  const addFinding = (category, severity, title, description, remediation, key) => {
    findings.push({
      category,
      severity,
      title,
      description,
      remediation,
      fingerprint: `dom:${domain}:${key}`,
    });
  };

  // --- Email Auth (35 pts) ---
  let emailPts = 0;
  if (spf.status === "pass") emailPts += 12;
  else if (spf.status === "warning") {
    emailPts += 7;
    addFinding("email_auth", "medium", `Weak SPF configuration on ${domain}`, spf.issues.join("; "), `Update TXT record at ${domain} to end with '-all' or '~all' and keep lookups <= 10.`, "spf-weak");
  } else {
    addFinding("email_auth", spf.mechanism === "+all" ? "critical" : "high", `SPF ${spf.status === "missing" ? "missing" : "invalid"} on ${domain}`, spf.issues.join("; "), `Publish a valid SPF TXT record: v=spf1 include:<your-mail-provider> -all`, "spf-fail");
  }

  if (dmarc.status === "pass" && dmarc.policy === "reject") emailPts += 14;
  else if (dmarc.status === "pass" && dmarc.policy === "quarantine") {
    emailPts += 11;
    addFinding("email_auth", "low", `DMARC set to quarantine (not reject) on ${domain}`, "DMARC is enforcing quarantine; upgrading to p=reject maximizes anti-spoofing protection.", `Update _dmarc.${domain} TXT record to p=reject after reviewing aggregate reports.`, "dmarc-quarantine");
  } else if (dmarc.status === "warning") {
    emailPts += 5;
    addFinding("email_auth", "high", `DMARC not enforcing (p=none) on ${domain}`, dmarc.issues.join("; "), `Transition _dmarc.${domain} from p=none to p=quarantine and then p=reject: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`, "dmarc-none");
  } else {
    addFinding("email_auth", "critical", `Missing DMARC record on ${domain}`, "Domain has no DMARC policy, allowing direct domain spoofing and Business Email Compromise (BEC).", `Add TXT record at _dmarc.${domain}: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; adkim=r; aspf=r`, "dmarc-missing");
  }

  if (dkim.found.length > 0) emailPts += 6;
  else {
    addFinding("email_auth", "medium", `No common DKIM selectors detected on ${domain}`, `Probed ${dkim.selectors_checked} common selectors (selector1/2, google, default, etc.) with no match.`, `Enable DKIM signing in Microsoft 365 / Google Workspace and publish selector CNAME/TXT records.`, "dkim-missing");
  }
  if (mtaSts) emailPts += 1.5;
  if (tlsRpt) emailPts += 1.5;

  // --- Web & TLS (25 pts) ---
  let webPts = 0;
  if (web.https_reachable) {
    webPts += 10;
    if (web.redirects_to_https) webPts += 3;
    else addFinding("web_tls", "medium", `HTTP does not redirect directly to HTTPS on ${domain}`, `HTTP probe returned status ${web.http_status} without HTTPS redirect.`, `Configure a 301 redirect from http://${domain} to https://${domain}.`, "http-redirect");
    webPts += Math.round((web.headers_score / 100) * 10);
    if (!web.headers.hsts.present) {
      addFinding("web_tls", "medium", `Missing HSTS header on ${domain}`, "Strict-Transport-Security header not detected, leaving initial connections vulnerable to SSL stripping.", `Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains`, "missing-hsts");
    }
    if (!web.headers.csp.present) {
      addFinding("web_tls", "low", `Missing Content-Security-Policy (CSP) header on ${domain}`, "No CSP header returned on homepage.", `Deploy a Content-Security-Policy header to mitigate XSS and script injection.`, "missing-csp");
    }
    if (web.security_txt) webPts += 2;
  } else {
    addFinding("web_tls", "medium", `HTTPS endpoint unreachable on ${domain}`, "Could not establish an HTTPS connection to the apex domain.", "Verify TLS certificate and web server availability on port 443.", "https-down");
  }

  if (web.exposed_git) {
    webPts = Math.max(0, webPts - 10);
    addFinding("attack_surface", "critical", `Exposed .git repository on ${domain}`, `https://${domain}/.git/HEAD returned Git reference data publicly.`, "Immediately block access to /.git/* at the web server / WAF and rotate any secrets in commit history.", "exposed-git");
  }
  if (web.exposed_env) {
    webPts = Math.max(0, webPts - 10);
    addFinding("attack_surface", "critical", `Exposed .env file on ${domain}`, `https://${domain}/.env returned environment variable assignments publicly.`, "Immediately remove /.env from web root, block dotfile access, and rotate all credentials.", "exposed-env");
  }

  const sslDays = surface.latestCert?.days_remaining;
  if (typeof sslDays === "number" && sslDays < 14) {
    addFinding("web_tls", sslDays <= 0 ? "critical" : "high", `TLS certificate ${sslDays <= 0 ? "expired" : `expiring in ${sslDays} days`} on ${domain}`, `Certificate expires ${surface.latestCert.not_after}.`, "Renew TLS certificate immediately and enable automated ACME/Cloudflare renewal.", "ssl-expiry");
  }

  // --- DNS & Domain Hygiene (20 pts) ---
  let dnsPts = 0;
  if (dnssecEnabled) dnsPts += 6;
  else addFinding("dns_hygiene", "low", `DNSSEC not enabled on ${domain}`, "No DS record or validated AD flag detected; DNS responses are not cryptographically signed.", "Enable DNSSEC at your DNS provider (e.g., Cloudflare DNS) and add the DS record at your registrar.", "dnssec-off");

  if (caaRecords.length > 0) dnsPts += 5;
  else addFinding("dns_hygiene", "low", `No CAA records published on ${domain}`, "Any Certificate Authority can issue certificates for this domain.", `Add CAA records restricting issuance (e.g., 0 issue "letsencrypt.org" or "digicert.com").`, "caa-missing");

  if (nsRecords.length >= 2) dnsPts += 5;
  else addFinding("dns_hygiene", "medium", `Insufficient nameserver redundancy on ${domain}`, `Only ${nsRecords.length} NS record(s) found.`, "Use at least two geographically redundant authoritative nameservers.", "ns-redundancy");

  if (rdap.available) {
    if (rdap.days_until_expiry !== null && rdap.days_until_expiry < 30) {
      addFinding("dns_hygiene", rdap.days_until_expiry < 7 ? "critical" : "high", `Domain registration expiring in ${rdap.days_until_expiry} days (${domain})`, `RDAP reports expiration on ${rdap.expires_at} (${rdap.registrar || "unknown registrar"}).`, "Renew domain immediately and enable registrar auto-renew.", "domain-expiry");
    } else {
      dnsPts += 4;
    }
    if (!rdap.transfer_locked) {
      addFinding("dns_hygiene", "low", `Domain transfer lock not confirmed on ${domain}`, "RDAP status does not list clientTransferProhibited.", "Enable Registrar Lock / Transfer Lock to prevent unauthorized domain hijacking.", "transfer-lock");
    }
  } else {
    dnsPts += 3; // Neutral if TLD doesn't expose RDAP
  }

  // --- Reputation & Attack Surface (20 pts) ---
  let repPts = 20;
  if (reputation.blacklisted) {
    repPts -= 14;
    const hitLists = reputation.checks.filter((c) => c.listed).map((c) => `${c.list} (${c.target})`).join(", ");
    addFinding("reputation", "critical", `Domain or IP blacklisted on ${hitLists}`, "Mail deliverability and domain trust are actively impacted by blocklist listings.", "Investigate outbound spam/compromise, fix root cause, and submit delisting request.", "dnsbl-listed");
  }
  const takeoverSubs = surface.subdomains.filter((s) => s.takeover_risk && s.takeover_risk !== "none");
  if (takeoverSubs.length > 0) {
    repPts -= 8;
    addFinding("attack_surface", "high", `${takeoverSubs.length} potential dangling CNAME / subdomain takeover risk(s)`, takeoverSubs.map((s) => `${s.hostname} -> ${s.cname_target} (${s.takeover_risk})`).join("; "), "Remove stale DNS CNAME records pointing to decommissioned cloud services.", "dangling-cname");
  }
  if (extraIntel.virustotal?.malicious > 0) {
    repPts -= 10;
    addFinding("reputation", "critical", `VirusTotal flags ${domain} as malicious (${extraIntel.virustotal.malicious} engines)`, JSON.stringify(extraIntel.virustotal), "Audit web assets for malware/phishing payloads and request vendor re-analysis.", "vt-malicious");
  }
  if (extraIntel.shodan?.vulns?.length > 0) {
    repPts -= 6;
    addFinding("attack_surface", "high", `Shodan detected ${extraIntel.shodan.vulns.length} exposed CVE(s) on ${extraIntel.shodan.ip}`, `Open ports: ${(extraIntel.shodan.ports || []).join(", ")}. CVEs: ${extraIntel.shodan.vulns.slice(0, 8).join(", ")}`, "Restrict exposed management ports via firewall/VPN and patch external services.", "shodan-vulns");
  }

  const totalScore = Math.max(0, Math.min(100, Math.round(emailPts + webPts + dnsPts + Math.max(0, repPts))));
  const grade = scoreToGrade(totalScore);

  return {
    scan_id: randomId("scan"),
    domain,
    scanned_at: scannedAt,
    score: totalScore,
    grade,
    breakdown: {
      email_auth: Math.round(emailPts),
      web_tls: Math.round(webPts),
      dns_hygiene: Math.round(dnsPts),
      reputation: Math.max(0, Math.round(repPts)),
    },
    dns: {
      a: aRecords,
      aaaa: aaaaRecords,
      mx: mxRecords,
      ns: nsRecords,
      txt_count: txtRecords.length,
      caa: caaRecords,
      dnssec_enabled: dnssecEnabled,
    },
    email_auth: {
      spf,
      dkim,
      dmarc,
      mta_sts: Boolean(mtaSts),
      tls_rpt: Boolean(tlsRpt),
      bimi: Boolean(bimi),
    },
    http_headers: web,
    tls: surface.latestCert || { common_name: domain, issuer: "", not_after: null, days_remaining: null },
    rdap,
    reputation,
    extra_intel: extraIntel,
    subdomains: surface.subdomains,
    findings,
  };
}
