/* PulseSecure Frontend Application */
const PS = {
  state: {
    view: "dashboard",
    orgId: "",
    orgs: [],
    user: null,
  },

  esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  },

  fmtDate(iso) {
    if (!iso) return "Never";
    try { return new Date(iso).toLocaleString(); } catch { return iso; }
  },

  scoreColor(score) {
    const n = Number(score || 0);
    if (n >= 85) return "var(--emerald)";
    if (n >= 65) return "var(--amber)";
    return "var(--rose)";
  },

  gradeBadge(grade, score) {
    const g = grade || "N/A";
    const c = g === "N/A" ? "var(--muted)" : this.scoreColor(score);
    const bg = g === "N/A" ? "var(--surface-2)" : (score >= 85 ? "var(--emerald-soft)" : score >= 65 ? "var(--amber-soft)" : "var(--rose-soft)");
    return `<span class="grade-chip" style="background:${bg};color:${c}">${this.esc(g)}</span>`;
  },

  pill(text, cls) {
    const k = String(cls || text || "neutral").toLowerCase().replace(/\s+/g, "_");
    return `<span class="pill ${this.esc(k)}">${this.esc(text)}</span>`;
  },

  toast(msg, kind = "ok") {
    const stack = document.getElementById("toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  },

  openModal(title, subtitle, bodyHtml, footerHtml = "") {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-subtitle").textContent = subtitle || "";
    document.getElementById("modal-body").innerHTML = bodyHtml;
    document.getElementById("modal-footer").innerHTML = footerHtml || `<button class="btn secondary sm" onclick="PS.closeModal()">Close</button>`;
    document.getElementById("modal-backdrop").hidden = false;
  },

  closeModal() {
    document.getElementById("modal-backdrop").hidden = true;
  },

  async api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "include",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401 && path !== "/api/auth/me") {
      location.replace("/login.html?sso=expired");
      throw new Error("Authentication required.");
    }
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  },

  orgQuery(prefix = "?") {
    return this.state.orgId ? `${prefix}org_id=${encodeURIComponent(this.state.orgId)}` : "";
  },

  async init() {
    // Theme
    const savedTheme = localStorage.getItem("ps_theme") || "dark";
    document.documentElement.setAttribute("data-theme", savedTheme);
    document.getElementById("btn-theme").onclick = () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("ps_theme", next);
    };
    document.getElementById("btn-menu").onclick = () => {
      document.getElementById("sidebar").classList.toggle("open");
    };
    document.getElementById("modal-close").onclick = () => this.closeModal();
    document.getElementById("modal-backdrop").onclick = (e) => {
      if (e.target.id === "modal-backdrop") this.closeModal();
    };

    // Enforce Pulse Home SSO authentication before rendering app
    try {
      const me = await this.api("/api/auth/me");
      if (!me || !me.authenticated || !me.user) {
        const nextHash = location.hash.replace(/^#/, "");
        location.replace("/login.html" + (nextHash ? "?next=" + encodeURIComponent(nextHash) : ""));
        return;
      }
      this.state.user = me.user;
      const name = me.user.full_name || me.user.email || "Pulse Operator";
      document.getElementById("op-name").textContent = name;
      document.getElementById("op-role").textContent = me.user.is_admin ? (me.user.role || "Master Admin") : (me.user.role || "Technician");
      const initials = name.split(/\s+/).map((p) => p[0]).join("").slice(0, 2).toUpperCase() || "PS";
      document.getElementById("op-avatar").textContent = initials;
      if (!me.user.is_admin) {
        const navSet = document.getElementById("nav-settings");
        if (navSet) navSet.style.display = "none";
        const syncBtn = document.getElementById("btn-sync-rmm");
        if (syncBtn) syncBtn.style.display = "none";
      }
    } catch {
      location.replace("/login.html");
      return;
    }

    const signOutBtn = document.getElementById("btn-sign-out");
    if (signOutBtn) {
      signOutBtn.onclick = async () => {
        try { await this.api("/api/auth/logout", { method: "POST" }); } catch {}
        location.replace("/login.html?sso=loggedout");
      };
    }

    // Nav clicks
    document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
      btn.onclick = () => {
        document.getElementById("sidebar").classList.remove("open");
        this.navigate(btn.dataset.view);
      };
    });

    document.getElementById("btn-sync-rmm").onclick = () => this.syncPulseRmm();
    document.getElementById("btn-export-report").onclick = () => {
      const oid = this.state.orgId || this.state.orgs[0]?.id || "";
      if (!oid) return this.toast("Add or sync an organization first.", "err");
      window.open(`/api/reports/client?org_id=${encodeURIComponent(oid)}`, "_blank", "noopener");
    };

    await this.loadOrgs();

    // Check URL hash or query param
    const hash = location.hash.replace(/^#/, "");
    const valid = ["dashboard", "domains", "darkweb", "surface", "findings", "compliance", ...(this.state.user?.is_admin ? ["settings"] : [])];
    this.navigate(valid.includes(hash) ? hash : "dashboard");
  },

  async loadOrgs() {
    const data = await this.api("/api/organizations");
    this.state.orgs = data.organizations || [];
    const sel = document.getElementById("global-org-select");
    const cur = this.state.orgId;
    const isAllAllowed = (this.state.user?.allowed_clients || ["all"]).includes("all");
    const allLabel = isAllAllowed ? `All Clients (${this.state.orgs.length})` : `All My Clients (${this.state.orgs.length})`;
    const showAllOption = isAllAllowed || this.state.orgs.length > 1;
    sel.innerHTML = (showAllOption ? `<option value="">${allLabel}</option>` : "") +
      this.state.orgs.map((o) => `<option value="${this.esc(o.id)}">${this.esc(o.name)}${o.code ? ` (${this.esc(o.code)})` : ""}</option>`).join("");
    if (this.state.orgs.some((o) => o.id === cur)) {
      sel.value = cur;
    } else if (!showAllOption && this.state.orgs.length === 1) {
      sel.value = this.state.orgs[0].id;
    } else {
      sel.value = "";
    }
    this.state.orgId = sel.value;
    sel.onchange = () => {
      this.state.orgId = sel.value;
      this.render();
    };
  },

  navigate(view) {
    this.state.view = view;
    location.hash = view;
    document.querySelectorAll(".nav-item[data-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === view);
    });
    const titles = {
      dashboard: ["Security Dashboard", "Unified multi-tenant external posture, email authentication & dark web exposure monitor"],
      domains: ["Domain & Email Security Scanner", "Live SPF, DKIM, DMARC, DNSSEC, TLS, HTTP headers, RDAP & DNSBL checks"],
      darkweb: ["Dark Web & Credential Monitor", "Live infostealer, breach, ransomware leak-site & k-anonymity password intelligence"],
      surface: ["External Attack Surface & Brand Protection", "Certificate Transparency subdomain inventory, dangling CNAMEs & lookalike domains"],
      findings: ["Security Findings & SecOps Queue", "Prioritized remediation queue with 1-click PulseRMM SecOps ticket escalation"],
      compliance: ["CIS Controls v8 & Cyber Insurance Readiness", "Automated readiness tracking combining PulseSecure, PulseRMM & PulsePatch telemetry"],
      settings: ["Integrations & Threat Intel API Keys", "Connect PulseRMM SecOps, Pulse Home SSO & optional BYO threat feeds (HIBP, Shodan, DeHashed, VT)"],
    };
    const [t, s] = titles[view] || titles.dashboard;
    document.getElementById("page-title").textContent = t;
    document.getElementById("page-subtitle").textContent = s;
    this.render();
  },

  async refreshBadges() {
    try {
      const b = await this.api(`/api/badges${this.orgQuery()}`);
      document.getElementById("badge-domains").textContent = b.domains_count || 0;
      const dwBadge = document.getElementById("badge-darkweb");
      dwBadge.textContent = b.active_exposures || 0;
      dwBadge.style.display = b.active_exposures > 0 ? "" : "none";
      const fBadge = document.getElementById("badge-findings");
      fBadge.textContent = b.open_findings || 0;
      fBadge.style.display = b.open_findings > 0 ? "" : "none";
    } catch {}
  },

  async render() {
    this.refreshBadges();
    const c = document.getElementById("view-container");
    c.innerHTML = `<div class="loading-box">Loading ${this.esc(this.state.view)}...</div>`;
    try {
      if (this.state.view === "dashboard") await this.renderDashboard(c);
      else if (this.state.view === "domains") await this.renderDomains(c);
      else if (this.state.view === "darkweb") await this.renderDarkWeb(c);
      else if (this.state.view === "surface") await this.renderSurface(c);
      else if (this.state.view === "findings") await this.renderFindings(c);
      else if (this.state.view === "compliance") await this.renderCompliance(c);
      else if (this.state.view === "settings") await this.renderSettings(c);
    } catch (err) {
      c.innerHTML = `<div class="card"><strong style="color:var(--rose)">Error:</strong> ${this.esc(err.message)}</div>`;
    }
  },

  async syncPulseRmm() {
    const btn = document.getElementById("btn-sync-rmm");
    btn.disabled = true;
    btn.textContent = "Syncing...";
    try {
      const r = await this.api("/api/integrations/pulsermm/sync", { method: "POST" });
      this.toast(`Synced ${r.synced_orgs} client(s), added ${r.domains_added} domain(s) & ${r.targets_added} dark web target(s).`);
      await this.loadOrgs();
      await this.render();
    } catch (err) {
      this.toast(err.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sync PulseRMM";
    }
  },

  // ---------------- DASHBOARD ----------------
  async renderDashboard(c) {
    const data = await this.api(`/api/dashboard${this.orgQuery()}`);
    const k = data.kpis || {};
    document.getElementById("badge-domains").textContent = k.domains_count || 0;
    const dwBadge = document.getElementById("badge-darkweb");
    dwBadge.textContent = k.active_exposures || 0;
    dwBadge.style.display = k.active_exposures > 0 ? "" : "none";
    const fBadge = document.getElementById("badge-findings");
    fBadge.textContent = k.open_findings || 0;
    fBadge.style.display = k.open_findings > 0 ? "" : "none";

    c.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Security Posture</span>
          <div class="row" style="justify-content:space-between">
            <span class="kpi-value" style="color:${k.grade === "N/A" ? "var(--muted)" : this.scoreColor(k.security_score)}">${k.scanned_domains ? `${k.security_score}/100` : "—"}</span>
            ${this.gradeBadge(k.grade, k.security_score)}
          </div>
          <span class="kpi-sub">${k.scanned_domains} of ${k.domains_count} domain(s) scanned</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Critical / High Risks</span>
          <span class="kpi-value" style="color:${k.critical_count > 0 ? "var(--rose)" : k.high_count > 0 ? "var(--amber)" : "var(--emerald)"}">${k.critical_count} / ${k.high_count}</span>
          <span class="kpi-sub">${k.open_findings} total open domain findings</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Dark Web Exposures</span>
          <span class="kpi-value" style="color:${k.active_exposures > 0 ? "var(--rose)" : "var(--emerald)"}">${k.active_exposures}</span>
          <span class="kpi-sub">${k.darkweb_targets} active watch target(s)</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Attack Surface</span>
          <span class="kpi-value">${k.subdomains_discovered}</span>
          <span class="kpi-sub">${k.lookalike_hits} registered lookalike domain(s)</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">CIS / Insurance Readiness</span>
          <span class="kpi-value" style="color:${this.scoreColor(k.compliance_pct)}">${k.compliance_pct}%</span>
          <span class="kpi-sub">${k.organizations_count} client org(s) monitored</span>
        </div>
      </div>

      <!-- Instant Prospect / Ad-Hoc Domain Scanner -->
      <div class="card">
        <div class="card-hdr">
          <div>
            <h2>Instant Live Domain Security Audit</h2>
            <p>Run a real-time SPF, DKIM, DMARC, DNSSEC, TLS, HTTP headers, RDAP, DNSBL &amp; subdomain audit on any domain (great for QBRs &amp; sales prospects)</p>
          </div>
        </div>
        <form id="quick-scan-form" class="row">
          <input class="input" id="quick-scan-domain" style="max-width:340px" placeholder="e.g. bk-designs.com or clientdomain.com" required />
          <button type="submit" class="btn primary" id="quick-scan-btn">Run Live Scan</button>
        </form>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-hdr">
            <div><h2>Client Security Posture</h2><p>Monitored domains &amp; email authentication grades</p></div>
            <button class="btn secondary xs" onclick="PS.navigate('domains')">Manage Domains</button>
          </div>
          ${data.domains.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Domain</th><th>Grade</th><th>SPF / DKIM / DMARC</th><th>Action</th></tr></thead>
              <tbody>
                ${data.domains.slice(0, 8).map((d) => `
                  <tr>
                    <td>
                      <a href="#" onclick="PS.openDomainDetail('${this.esc(d.id)}');return false" style="color:var(--accent);font-weight:600;text-decoration:none">${this.esc(d.domain)}</a>
                      <div class="muted" style="font-size:11px">${this.esc(d.org_name)}</div>
                    </td>
                    <td>${this.gradeBadge(d.grade, d.score)} <span class="muted">${d.last_scan_at ? d.score : ""}</span></td>
                    <td>${this.pill(d.spf_status)} ${this.pill(d.dkim_status)} ${this.pill(d.dmarc_policy || d.dmarc_status, d.dmarc_status)}</td>
                    <td><button class="btn secondary xs" onclick="PS.scanDomain('${this.esc(d.id)}', this)">Scan</button></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>` : `<div class="empty-state">No domains monitored yet. Click <strong>Sync PulseRMM</strong> above or add one in Domain Scanner.</div>`}
        </div>

        <div class="card">
          <div class="card-hdr">
            <div><h2>Active Dark Web Exposures</h2><p>Live infostealer, breach &amp; ransomware leak detections</p></div>
            <button class="btn secondary xs" onclick="PS.navigate('darkweb')">Open Dark Web</button>
          </div>
          ${data.exposures.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Severity</th><th>Exposure</th><th>Source</th><th>Action</th></tr></thead>
              <tbody>
                ${data.exposures.slice(0, 8).map((e) => `
                  <tr>
                    <td>${this.pill(e.severity)}</td>
                    <td>
                      <strong>${this.esc(e.breach_name)}</strong>
                      <div class="muted" style="font-size:11px">${this.esc(e.exposed_email || e.exposed_domain)} &bull; ${this.esc(e.org_name)}</div>
                    </td>
                    <td><span class="muted">${this.esc(e.source)}</span></td>
                    <td>${e.ticket_id ? this.pill(e.ticket_id, "ok") : `<button class="btn secondary xs" onclick="PS.escalateExposure('${this.esc(e.id)}', this)">SecOps Ticket</button>`}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>` : `<div class="empty-state">No active Dark Web exposures detected. Run a scan in Dark Web Monitor to check client domains &amp; VIP emails.</div>`}
        </div>
      </div>

      <div class="card">
        <div class="card-hdr">
          <div><h2>Top Priority Open Findings</h2><p>Actionable security issues sorted by severity</p></div>
          <button class="btn secondary xs" onclick="PS.navigate('findings')">View All Findings</button>
        </div>
        ${data.findings.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Organization</th><th>Finding &amp; Remediation</th><th>SecOps</th></tr></thead>
            <tbody>
              ${data.findings.slice(0, 10).map((f) => `
                <tr>
                  <td>${this.pill(f.severity)}</td>
                  <td>${this.esc(f.org_name)}</td>
                  <td>
                    <strong>${this.esc(f.title)}</strong>
                    <div class="muted" style="font-size:11.5px">${this.esc(f.remediation)}</div>
                  </td>
                  <td>${f.ticket_id ? this.pill(f.ticket_id, "ok") : `<button class="btn secondary xs" onclick="PS.escalateFinding('${this.esc(f.id)}', this)">Escalate</button>`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">All clear — no open domain findings!</div>`}
      </div>
    `;

    document.getElementById("quick-scan-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const dom = document.getElementById("quick-scan-domain").value.trim();
      const btn = document.getElementById("quick-scan-btn");
      btn.disabled = true;
      btn.textContent = "Scanning live...";
      try {
        const res = await this.api("/api/domains/quick-scan", { method: "POST", body: JSON.stringify({ domain: dom }) });
        this.showScanModal(res.scan);
      } catch (err) {
        this.toast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Live Scan";
      }
    };
  },

  // ---------------- DOMAINS ----------------
  async renderDomains(c) {
    const data = await this.api(`/api/domains${this.orgQuery()}`);
    const domains = data.domains || [];
    const orgOptions = this.state.orgs.map((o) => `<option value="${this.esc(o.id)}" ${o.id === this.state.orgId ? "selected" : ""}>${this.esc(o.name)}</option>`).join("");

    c.innerHTML = `
      <div class="card">
        <div class="card-hdr">
          <div><h2>Add Monitored Domain</h2><p>Automatically runs a full live DNS/Email/TLS/Headers/CT scan and adds to Dark Web watch</p></div>
        </div>
        <form id="add-domain-form" class="form-row">
          <div class="field">
            <label>Client Organization</label>
            <select class="input" id="dom-org" required>${orgOptions || `<option value="">No orgs — sync PulseRMM first</option>`}</select>
          </div>
          <div class="field">
            <label>Domain Name</label>
            <input class="input" id="dom-name" placeholder="example.com" required />
          </div>
          <div class="field">
            <button type="submit" class="btn primary" id="add-dom-btn">Add &amp; Scan Domain</button>
          </div>
        </form>
      </div>

      <div class="card">
        <div class="card-hdr">
          <div><h2>Monitored Client Domains (${domains.length})</h2><p>Click any domain to inspect full DNS, Email Auth, Headers, TLS, RDAP &amp; Subdomain details</p></div>
        </div>
        ${domains.length ? `
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Domain</th><th>Client</th><th>Score / Grade</th>
                <th>SPF</th><th>DKIM</th><th>DMARC</th><th>DNSSEC</th>
                <th>Headers</th><th>Blacklist</th><th>Last Scan</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${domains.map((d) => `
                <tr>
                  <td><a href="#" onclick="PS.openDomainDetail('${this.esc(d.id)}');return false" style="color:var(--accent);font-weight:700;text-decoration:none">${this.esc(d.domain)}</a></td>
                  <td>${this.esc(d.org_name)}</td>
                  <td>${this.gradeBadge(d.grade, d.score)} <span class="muted">${d.last_scan_at ? `${d.score}/100` : ""}</span></td>
                  <td>${this.pill(d.spf_status)}</td>
                  <td>${this.pill(d.dkim_status)}</td>
                  <td>${this.pill(d.dmarc_policy || d.dmarc_status, d.dmarc_status)}</td>
                  <td>${d.dnssec_enabled ? this.pill("ON", "pass") : this.pill("OFF", "neutral")}</td>
                  <td>${d.headers_score}%</td>
                  <td>${d.blacklisted ? this.pill("LISTED", "critical") : this.pill("CLEAN", "pass")}</td>
                  <td class="muted" style="font-size:11.5px">${this.esc(this.fmtDate(d.last_scan_at))}</td>
                  <td>
                    <div class="row" style="flex-wrap:nowrap">
                      <button class="btn primary xs" onclick="PS.scanDomain('${this.esc(d.id)}', this)">Scan</button>
                      <button class="btn secondary xs" onclick="PS.openDomainDetail('${this.esc(d.id)}')">Inspect</button>
                      <button class="btn danger xs" onclick="PS.deleteDomain('${this.esc(d.id)}')">Del</button>
                    </div>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">No domains added yet.</div>`}
      </div>
    `;

    document.getElementById("add-domain-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const orgId = document.getElementById("dom-org").value;
      const domain = document.getElementById("dom-name").value.trim();
      const btn = document.getElementById("add-dom-btn");
      btn.disabled = true;
      btn.textContent = "Scanning live...";
      try {
        const res = await this.api("/api/domains", { method: "POST", body: JSON.stringify({ org_id: orgId, domain, scan_now: true }) });
        this.toast(`Scanned ${domain}: Grade ${res.domain?.grade || "N/A"} (${res.domain?.score || 0}/100)`);
        this.render();
      } catch (err) {
        this.toast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Add & Scan Domain";
      }
    };
  },

  async scanDomain(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "Scanning..."; }
    try {
      const res = await this.api(`/api/domains/${encodeURIComponent(id)}/scan`, { method: "POST" });
      this.toast(`Scan complete for ${res.domain.domain}: ${res.scan.score}/100 (${res.scan.grade})`);
      this.render();
    } catch (err) {
      this.toast(err.message, "err");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Scan"; }
    }
  },

  async deleteDomain(id) {
    if (!confirm("Remove this monitored domain and its scan history?")) return;
    await this.api(`/api/domains/${encodeURIComponent(id)}`, { method: "DELETE" });
    this.toast("Domain removed.");
    this.render();
  },

  async openDomainDetail(id) {
    try {
      const d = await this.api(`/api/domains/${encodeURIComponent(id)}/detail`);
      if (!d.latest_scan) {
        this.openModal(d.domain.domain, "Not scanned yet", `<div class="empty-state">Click <strong>Run Live Scan</strong> to gather DNS, Email Auth, Headers, TLS, RDAP &amp; Subdomain intelligence.</div>`,
          `<button class="btn primary sm" onclick="PS.closeModal();PS.scanDomain('${this.esc(id)}')">Run Live Scan</button><button class="btn secondary sm" onclick="PS.closeModal()">Close</button>`);
        return;
      }
      const scan = {
        domain: d.domain.domain,
        score: d.latest_scan.score,
        grade: d.latest_scan.grade,
        scanned_at: d.latest_scan.scanned_at,
        breakdown: d.latest_scan.summary?.breakdown || {},
        extra_intel: d.latest_scan.summary?.extra_intel || {},
        dns: d.latest_scan.dns || {},
        email_auth: d.latest_scan.email_auth || {},
        http_headers: d.latest_scan.http_headers || {},
        tls: d.latest_scan.tls || {},
        rdap: d.latest_scan.rdap || {},
        reputation: d.latest_scan.reputation || {},
        subdomains: d.subdomains || [],
        findings: d.findings || [],
      };
      this.showScanModal(scan, id);
    } catch (err) {
      this.toast(err.message, "err");
    }
  },

  showScanModal(s, domainId = "") {
    const ea = s.email_auth || {};
    const web = s.http_headers || {};
    const hdrs = web.headers || {};
    const br = s.breakdown || {};
    const body = `
      <div class="kpi-grid" style="margin-bottom:16px">
        <div class="kpi-card"><span class="kpi-label">Overall Score</span><div class="row" style="justify-content:space-between"><span class="kpi-value" style="color:${this.scoreColor(s.score)}">${s.score}/100</span>${this.gradeBadge(s.grade, s.score)}</div></div>
        <div class="kpi-card"><span class="kpi-label">Email Auth</span><span class="kpi-value">${br.email_auth ?? 0}<span class="muted" style="font-size:14px">/35</span></span></div>
        <div class="kpi-card"><span class="kpi-label">Web &amp; TLS</span><span class="kpi-value">${br.web_tls ?? 0}<span class="muted" style="font-size:14px">/25</span></span></div>
        <div class="kpi-card"><span class="kpi-label">DNS / Rep</span><span class="kpi-value">${(br.dns_hygiene ?? 0) + (br.reputation ?? 0)}<span class="muted" style="font-size:14px">/40</span></span></div>
      </div>

      <h3 style="margin:14px 0 8px;font-size:13.5px">Email Authentication</h3>
      <div class="grid-2" style="margin-bottom:10px">
        <div class="code-box"><strong>SPF (${this.esc(ea.spf?.status)} — ${ea.spf?.lookups ?? 0}/10 lookups):</strong><br>${this.esc(ea.spf?.record || "No SPF record")}</div>
        <div class="code-box"><strong>DMARC (${this.esc(ea.dmarc?.policy || ea.dmarc?.status)}):</strong><br>${this.esc(ea.dmarc?.record || "No DMARC record")}</div>
      </div>
      <div class="row" style="margin-bottom:14px">
        <span>DKIM Selectors: ${(ea.dkim?.found || []).length ? ea.dkim.found.map((x) => this.pill(x.selector, "pass")).join(" ") : this.pill("None detected", "warning")}</span>
        <span>MTA-STS: ${ea.mta_sts ? this.pill("Present", "pass") : this.pill("Missing", "neutral")}</span>
        <span>TLS-RPT: ${ea.tls_rpt ? this.pill("Present", "pass") : this.pill("Missing", "neutral")}</span>
        <span>BIMI: ${ea.bimi ? this.pill("Present", "pass") : this.pill("Missing", "neutral")}</span>
      </div>

      <h3 style="margin:14px 0 8px;font-size:13.5px">Web Security Headers (${web.headers_score ?? 0}%) &amp; TLS / RDAP</h3>
      <div class="row" style="margin-bottom:10px">
        ${Object.entries(hdrs).map(([k, v]) => this.pill(`${k}: ${v.present ? "OK" : "MISSING"}`, v.present ? "pass" : "warning")).join(" ")}
        ${web.redirects_to_https ? this.pill("HTTP->HTTPS Redirect", "pass") : this.pill("No HTTPS Redirect", "warning")}
        ${web.security_txt ? this.pill("security.txt", "pass") : ""}
        ${web.exposed_git ? this.pill("EXPOSED .git!", "critical") : ""}
        ${web.exposed_env ? this.pill("EXPOSED .env!", "critical") : ""}
      </div>
      <div class="grid-2">
        <div class="code-box">
          <strong>TLS Certificate (CT):</strong><br>
          Issuer: ${this.esc(s.tls?.issuer || "N/A")}<br>
          Expires: ${this.esc(s.tls?.not_after || "N/A")} ${typeof s.tls?.days_remaining === "number" ? `(${s.tls.days_remaining} days)` : ""}
        </div>
        <div class="code-box">
          <strong>RDAP Registration:</strong><br>
          Registrar: ${this.esc(s.rdap?.registrar || "N/A")}<br>
          Expires: ${this.esc(s.rdap?.expires_at || "N/A")} ${typeof s.rdap?.days_until_expiry === "number" ? `(${s.rdap.days_until_expiry} days)` : ""} &bull; Transfer Lock: ${s.rdap?.transfer_locked ? "Yes" : "Unconfirmed"}
        </div>
      </div>

      <h3 style="margin:14px 0 8px;font-size:13.5px">DNSBL Reputation &amp; DNS Infrastructure</h3>
      <div class="row" style="margin-bottom:8px">
        ${(s.reputation?.checks || []).map((c) => this.pill(`${c.list}: ${c.listed ? "LISTED" : "CLEAN"}`, c.listed ? "critical" : "pass")).join(" ")}
      </div>
      <div class="code-box" style="margin-bottom:14px">
        A: ${(s.dns?.a || []).join(", ") || "—"} | MX: ${(s.dns?.mx || []).join(", ") || "—"} | NS: ${(s.dns?.ns || []).join(", ") || "—"} | CAA: ${(s.dns?.caa || []).join(", ") || "None"} | DNSSEC: ${s.dns?.dnssec_enabled ? "Enabled" : "Disabled"}
      </div>

      <h3 style="margin:14px 0 8px;font-size:13.5px">Findings (${(s.findings || []).length})</h3>
      ${(s.findings || []).length ? `
        <table><thead><tr><th>Severity</th><th>Finding &amp; Remediation</th></tr></thead><tbody>
          ${s.findings.map((f) => `<tr><td>${this.pill(f.severity)}</td><td><strong>${this.esc(f.title)}</strong><div class="muted" style="font-size:11.5px">${this.esc(f.description)}</div><div style="color:var(--emerald);font-size:11.5px;margin-top:2px">Fix: ${this.esc(f.remediation)}</div></td></tr>`).join("")}
        </tbody></table>` : `<div class="empty-state">No findings — clean bill of health!</div>`}

      <h3 style="margin:14px 0 8px;font-size:13.5px">Discovered Subdomains (${(s.subdomains || []).length})</h3>
      ${(s.subdomains || []).length ? `
        <div class="table-wrap"><table><thead><tr><th>Hostname</th><th>IPs / CNAME</th><th>Takeover Risk</th></tr></thead><tbody>
          ${s.subdomains.slice(0, 15).map((sub) => `<tr><td class="mono">${this.esc(sub.hostname)}</td><td class="mono">${this.esc((sub.resolved_ips || []).join(", ") || sub.cname_target || "—")}</td><td>${sub.takeover_risk && sub.takeover_risk !== "none" ? this.pill(sub.takeover_risk, "critical") : this.pill("none", "neutral")}</td></tr>`).join("")}
        </tbody></table></div>` : `<div class="muted">No subdomains returned in this scan.</div>`}
    `;
    const footer = domainId
      ? `<button class="btn secondary sm" onclick="PS.scanLookalikes('${this.esc(domainId)}')">Scan Typosquats</button><button class="btn primary sm" onclick="PS.closeModal();PS.scanDomain('${this.esc(domainId)}')">Re-Scan Live</button><button class="btn secondary sm" onclick="PS.closeModal()">Close</button>`
      : `<button class="btn secondary sm" onclick="PS.closeModal()">Close</button>`;
    this.openModal(`Domain Security Report — ${s.domain}`, `Scanned ${this.fmtDate(s.scanned_at)}`, body, footer);
  },

  // ---------------- DARK WEB ----------------
  async renderDarkWeb(c) {
    const [tData, eData] = await Promise.all([
      this.api(`/api/darkweb/targets${this.orgQuery()}`),
      this.api(`/api/darkweb/exposures${this.orgQuery()}`),
    ]);
    const targets = tData.targets || [];
    const exposures = eData.exposures || [];
    const orgOptions = this.state.orgs.map((o) => `<option value="${this.esc(o.id)}" ${o.id === this.state.orgId ? "selected" : ""}>${this.esc(o.name)}</option>`).join("");

    c.innerHTML = `
      <div class="card">
        <div class="card-hdr">
          <div>
            <h2>Add Dark Web &amp; Infostealer Watch Target</h2>
            <p>Live built-in feeds: <strong>Hudson Rock Infostealer</strong> &bull; <strong>XposedOrNot</strong> &bull; <strong>Ransomware.live</strong> &bull; <strong>URLhaus</strong> (+ BYO HIBP v3 &amp; DeHashed in Settings)</p>
          </div>
          <button class="btn primary sm" id="btn-scan-all-dw">Scan All Watch Targets</button>
        </div>
        <form id="add-dw-form" class="form-row">
          <div class="field">
            <label>Client Organization</label>
            <select class="input" id="dw-org" required>${orgOptions}</select>
          </div>
          <div class="field">
            <label>Target Type</label>
            <select class="input" id="dw-type">
              <option value="domain">Corporate Domain</option>
              <option value="email">VIP / User Email</option>
              <option value="brand">Brand / Company Name (Ransomware Watch)</option>
            </select>
          </div>
          <div class="field">
            <label>Domain, Email, or Brand</label>
            <input class="input" id="dw-val" placeholder="domain.com or ceo@client.com" required />
          </div>
          <div class="field">
            <button type="submit" class="btn primary" id="add-dw-btn">Add &amp; Scan Now</button>
          </div>
        </form>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-hdr">
            <div><h2>Watched Assets (${targets.length})</h2><p>Monitored domains, VIP emails &amp; brand keywords</p></div>
          </div>
          ${targets.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Target</th><th>Type</th><th>Exposures</th><th>Checked</th><th>Actions</th></tr></thead>
              <tbody>
                ${targets.map((t) => `
                  <tr>
                    <td><strong>${this.esc(t.target_value)}</strong><div class="muted" style="font-size:11px">${this.esc(t.org_name)}</div></td>
                    <td>${this.pill(t.target_type, "neutral")}</td>
                    <td>${t.exposure_count > 0 ? this.pill(`${t.exposure_count} HIT(S)`, "critical") : this.pill("CLEAN", "pass")}</td>
                    <td class="muted" style="font-size:11px">${this.esc(this.fmtDate(t.last_checked_at))}</td>
                    <td>
                      <div class="row" style="flex-wrap:nowrap">
                        <button class="btn primary xs" onclick="PS.scanDarkWebTarget('${this.esc(t.id)}', this)">Scan</button>
                        <button class="btn danger xs" onclick="PS.deleteDarkWebTarget('${this.esc(t.id)}')">Del</button>
                      </div>
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>` : `<div class="empty-state">No dark web watch targets yet.</div>`}
        </div>

        <div class="card">
          <div class="card-hdr">
            <div><h2>Pwned Password Checker (k-Anonymity)</h2><p>Check if any password appears in known breaches — only the first 5 SHA-1 hex chars leave the Worker</p></div>
          </div>
          <form id="pwned-pw-form" class="row" style="margin-bottom:12px">
            <input type="password" class="input" id="pwned-pw-input" style="flex:1" placeholder="Enter password to check against HIBP Pwned Passwords..." required />
            <button type="submit" class="btn secondary" id="pwned-pw-btn">Check Exposure</button>
          </form>
          <div id="pwned-pw-result" class="muted" style="font-size:12.5px">Safe zero-knowledge check via HIBP k-Anonymity range API. Password is never stored or logged.</div>
        </div>
      </div>

      <div class="card">
        <div class="card-hdr">
          <div><h2>Detected Dark Web &amp; Credential Exposures (${exposures.length})</h2><p>Triage breaches, mark password resets sent, or escalate directly to PulseRMM SecOps</p></div>
        </div>
        ${exposures.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Source</th><th>Breach / Exposure</th><th>Target &amp; Client</th><th>Status</th><th>SecOps</th></tr></thead>
            <tbody>
              ${exposures.map((e) => `
                <tr>
                  <td>${this.pill(e.severity)}</td>
                  <td><span class="mono">${this.esc(e.source)}</span></td>
                  <td>
                    <strong>${this.esc(e.breach_name)}</strong>
                    <div class="muted" style="font-size:11.5px;max-width:440px">${this.esc(e.summary)}</div>
                    <div class="row" style="margin-top:4px;gap:4px">${(e.data_classes || []).slice(0, 5).map((dc) => this.pill(dc, "neutral")).join("")}</div>
                  </td>
                  <td><strong>${this.esc(e.exposed_email || e.exposed_domain)}</strong><div class="muted" style="font-size:11px">${this.esc(e.org_name)}</div></td>
                  <td>
                    <select class="input compact" style="min-width:130px" onchange="PS.updateExposureStatus('${this.esc(e.id)}', this.value)">
                      ${["new", "investigating", "reset_sent", "mitigated", "false_positive"].map((st) => `<option value="${st}" ${e.status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`).join("")}
                    </select>
                  </td>
                  <td>${e.ticket_id ? this.pill(e.ticket_id, "ok") : `<button class="btn secondary xs" onclick="PS.escalateExposure('${this.esc(e.id)}', this)">Escalate</button>`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">No dark web exposures detected for the selected scope.</div>`}
      </div>
    `;

    document.getElementById("add-dw-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("add-dw-btn");
      btn.disabled = true; btn.textContent = "Scanning...";
      try {
        const res = await this.api("/api/darkweb/targets", {
          method: "POST",
          body: JSON.stringify({
            org_id: document.getElementById("dw-org").value,
            target_type: document.getElementById("dw-type").value,
            target_value: document.getElementById("dw-val").value.trim(),
            scan_now: true,
          }),
        });
        const cnt = res.scan?.result?.exposures?.length || 0;
        this.toast(`Scanned ${res.target?.target_value}: ${cnt} exposure(s) found.`);
        this.render();
      } catch (err) { this.toast(err.message, "err"); }
      finally { btn.disabled = false; btn.textContent = "Add & Scan Now"; }
    };

    document.getElementById("btn-scan-all-dw").onclick = async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true; btn.textContent = "Scanning all...";
      try {
        const res = await this.api("/api/darkweb/scan-all", { method: "POST", body: JSON.stringify({ org_id: this.state.orgId }) });
        this.toast(`Scanned ${res.scanned} target(s): ${res.total_exposures} exposure(s) (${res.new_exposures} new).`);
        this.render();
      } catch (err) { this.toast(err.message, "err"); }
      finally { btn.disabled = false; btn.textContent = "Scan All Watch Targets"; }
    };

    document.getElementById("pwned-pw-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const pw = document.getElementById("pwned-pw-input").value;
      const out = document.getElementById("pwned-pw-result");
      out.textContent = "Checking HIBP k-Anonymity range...";
      try {
        const res = await this.api("/api/darkweb/pwned-password", { method: "POST", body: JSON.stringify({ password: pw }) });
        document.getElementById("pwned-pw-input").value = "";
        out.innerHTML = res.pwned
          ? `<span style="color:var(--rose);font-weight:700">COMPROMISED!</span> This password appeared <strong>${Number(res.occurrences).toLocaleString()}</strong> time(s) in known data breaches (SHA-1 prefix <span class="mono">${this.esc(res.sha1_prefix)}</span>). Rotate immediately.`
          : `<span style="color:var(--emerald);font-weight:700">NOT FOUND</span> in HIBP Pwned Passwords corpus (SHA-1 prefix <span class="mono">${this.esc(res.sha1_prefix)}</span>).`;
      } catch (err) {
        out.innerHTML = `<span style="color:var(--rose)">${this.esc(err.message)}</span>`;
      }
    };
  },

  async scanDarkWebTarget(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "Scanning..."; }
    try {
      const res = await this.api(`/api/darkweb/targets/${encodeURIComponent(id)}/scan`, { method: "POST" });
      this.toast(`Checked ${res.target.target_value}: ${res.result.exposures.length} exposure(s) (${res.new_exposures} new).`);
      this.render();
    } catch (err) { this.toast(err.message, "err"); }
    finally { if (btn) { btn.disabled = false; btn.textContent = "Scan"; } }
  },

  async deleteDarkWebTarget(id) {
    if (!confirm("Delete this Dark Web watch target?")) return;
    await this.api(`/api/darkweb/targets/${encodeURIComponent(id)}`, { method: "DELETE" });
    this.toast("Target removed.");
    this.render();
  },

  async updateExposureStatus(id, status) {
    try {
      await this.api(`/api/darkweb/exposures/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ status }) });
      this.toast(`Status updated to ${status.replace("_", " ")}.`);
      this.refreshBadges();
    } catch (err) { this.toast(err.message, "err"); }
  },

  async escalateExposure(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "Sending..."; }
    try {
      const r = await this.api(`/api/darkweb/exposures/${encodeURIComponent(id)}/escalate`, { method: "POST" });
      this.toast(`Escalated to PulseRMM SecOps ticket ${r.ticket_id}!`);
      this.render();
    } catch (err) {
      this.toast(err.message, "err");
      if (btn) { btn.disabled = false; btn.textContent = "Escalate"; }
    }
  },

  // ---------------- ATTACK SURFACE & BRAND ----------------
  async renderSurface(c) {
    const [surf, doms] = await Promise.all([
      this.api(`/api/attack-surface${this.orgQuery()}`),
      this.api(`/api/domains${this.orgQuery()}`),
    ]);
    const subs = surf.subdomains || [];
    const looks = surf.lookalikes || [];
    const domains = doms.domains || [];

    c.innerHTML = `
      <div class="card">
        <div class="card-hdr">
          <div><h2>Typosquatting &amp; Lookalike Domain Scanner</h2><p>Detect lookalike domains registered with active A or MX records (phishing / BEC defense)</p></div>
          <div class="row">
            <select class="input compact" id="lka-domain-select" style="width:220px">
              ${domains.map((d) => `<option value="${this.esc(d.id)}">${this.esc(d.domain)} (${this.esc(d.org_name)})</option>`).join("")}
            </select>
            <button class="btn primary sm" id="btn-scan-lka" ${domains.length ? "" : "disabled"}>Scan Lookalikes</button>
          </div>
        </div>
        ${looks.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Lookalike Domain</th><th>Target</th><th>Technique</th><th>Status</th><th>MX Records (Phishing Risk)</th><th>Risk</th></tr></thead>
            <tbody>
              ${looks.map((l) => `
                <tr>
                  <td class="mono"><strong>${this.esc(l.candidate_domain)}</strong></td>
                  <td>${this.esc(l.parent_domain)}</td>
                  <td>${this.pill(l.technique, "neutral")}</td>
                  <td>${l.registered ? this.pill("REGISTERED", "warning") : this.pill("Available", "neutral")}</td>
                  <td class="mono" style="font-size:11.5px">${this.esc((l.mx_records || []).join(", ") || "—")}</td>
                  <td>${this.pill(l.risk_level)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">Select a domain above and click <strong>Scan Lookalikes</strong> to check for registered typosquatting &amp; homoglyph domains.</div>`}
      </div>

      <div class="card">
        <div class="card-hdr">
          <div><h2>Discovered Subdomain Inventory (${subs.length})</h2><p>Enumerated from Certificate Transparency (crt.sh) &amp; resolved via DNS-over-HTTPS with dangling CNAME takeover checks</p></div>
        </div>
        ${subs.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Hostname</th><th>Client</th><th>Resolved IPs</th><th>CNAME</th><th>TLS Expiry</th><th>Takeover Risk</th></tr></thead>
            <tbody>
              ${subs.map((s) => `
                <tr>
                  <td class="mono"><strong>${this.esc(s.hostname)}</strong></td>
                  <td>${this.esc(s.org_name)}</td>
                  <td class="mono">${this.esc((s.resolved_ips || []).join(", ") || "—")}</td>
                  <td class="mono">${this.esc(s.cname_target || "—")}</td>
                  <td class="muted" style="font-size:11.5px">${this.esc(s.tls_not_after ? s.tls_not_after.slice(0, 10) : "—")}</td>
                  <td>${s.takeover_risk && s.takeover_risk !== "none" ? this.pill(s.takeover_risk, "critical") : this.pill("None", "pass")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">No subdomains discovered yet. Scan a domain in Domain Scanner to populate.</div>`}
      </div>
    `;

    const btn = document.getElementById("btn-scan-lka");
    if (btn) {
      btn.onclick = () => this.scanLookalikes(document.getElementById("lka-domain-select").value, btn);
    }
  },

  async scanLookalikes(domId, btn) {
    if (!domId) return;
    if (btn) { btn.disabled = true; btn.textContent = "Probing DNS..."; }
    try {
      const r = await this.api(`/api/domains/${encodeURIComponent(domId)}/lookalikes`, { method: "POST" });
      const reg = (r.lookalikes || []).filter((x) => x.registered).length;
      this.toast(`Checked ${r.lookalikes.length} lookalike variants for ${r.domain}: ${reg} registered.`);
      if (this.state.view === "surface") this.render();
    } catch (err) { this.toast(err.message, "err"); }
    finally { if (btn) { btn.disabled = false; btn.textContent = "Scan Lookalikes"; } }
  },

  // ---------------- FINDINGS ----------------
  async renderFindings(c) {
    const data = await this.api(`/api/findings?status=all${this.orgQuery("&")}`);
    const findings = data.findings || [];
    c.innerHTML = `
      <div class="card">
        <div class="card-hdr">
          <div><h2>Security Findings Queue (${findings.length})</h2><p>Track remediation progress or escalate directly to the PulseRMM SecOps Service Board</p></div>
        </div>
        ${findings.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Category</th><th>Client / Domain</th><th>Finding &amp; Remediation</th><th>Status</th><th>SecOps Ticket</th></tr></thead>
            <tbody>
              ${findings.map((f) => `
                <tr>
                  <td>${this.pill(f.severity)}</td>
                  <td>${this.pill(f.category, "neutral")}</td>
                  <td><strong>${this.esc(f.org_name)}</strong><div class="muted" style="font-size:11px">${this.esc(f.domain_name || "")}</div></td>
                  <td>
                    <strong>${this.esc(f.title)}</strong>
                    <div class="muted" style="font-size:11.5px">${this.esc(f.description)}</div>
                    <div style="color:var(--emerald);font-size:11.5px;margin-top:2px">Fix: ${this.esc(f.remediation)}</div>
                  </td>
                  <td>
                    <select class="input compact" style="min-width:120px" onchange="PS.updateFindingStatus('${this.esc(f.id)}', this.value)">
                      ${["open", "acknowledged", "resolved", "accepted_risk"].map((st) => `<option value="${st}" ${f.status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`).join("")}
                    </select>
                  </td>
                  <td>${f.ticket_id ? this.pill(f.ticket_id, "ok") : `<button class="btn secondary xs" onclick="PS.escalateFinding('${this.esc(f.id)}', this)">Escalate</button>`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="empty-state">No findings recorded yet.</div>`}
      </div>
    `;
  },

  async updateFindingStatus(id, status) {
    await this.api(`/api/findings/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ status }) });
    this.toast(`Finding updated to ${status}.`);
    this.refreshBadges();
  },

  async escalateFinding(id, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "Sending..."; }
    try {
      const r = await this.api(`/api/findings/${encodeURIComponent(id)}/escalate`, { method: "POST" });
      this.toast(`Created PulseRMM SecOps ticket ${r.ticket_id}!`);
      this.render();
    } catch (err) {
      this.toast(err.message, "err");
      if (btn) { btn.disabled = false; btn.textContent = "Escalate"; }
    }
  },

  // ---------------- COMPLIANCE ----------------
  async renderCompliance(c) {
    const oid = this.state.orgId || this.state.orgs[0]?.id || "";
    if (!oid) {
      c.innerHTML = `<div class="card"><div class="empty-state">Sync clients from PulseRMM first to evaluate CIS Controls v8 &amp; Cyber Insurance readiness.</div></div>`;
      return;
    }
    const data = await this.api(`/api/compliance?org_id=${encodeURIComponent(oid)}`);
    const checks = data.checks || [];
    const pass = checks.filter((x) => x.status === "pass").length;
    const pct = checks.length ? Math.round((pass / checks.length) * 100) : 0;
    const org = this.state.orgs.find((o) => o.id === oid);

    c.innerHTML = `
      <div class="card">
        <div class="card-hdr">
          <div>
            <h2>CIS Controls v8 &amp; Cyber Insurance Readiness — ${this.esc(org?.name || oid)}</h2>
            <p>${pass} of ${checks.length} controls passing (${pct}%). Automated controls update on every scan; click status to manually attest.</p>
          </div>
          <div class="row">
            <button class="btn secondary sm" onclick="PS.reEvalCompliance('${this.esc(oid)}')">Re-Evaluate</button>
            <a class="btn primary sm" href="/api/reports/client?org_id=${encodeURIComponent(oid)}" target="_blank" rel="noopener">Export Client Report &nearr;</a>
          </div>
        </div>
        <div class="bar-track" style="margin-bottom:16px"><div class="bar-fill" style="width:${pct}%;background:${this.scoreColor(pct)}"></div></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Control</th><th>Category</th><th>Requirement</th><th>Evidence</th><th>Status</th></tr></thead>
            <tbody>
              ${checks.map((chk) => `
                <tr>
                  <td class="mono"><strong>${this.esc(chk.control_id)}</strong></td>
                  <td>${this.pill(chk.category, "neutral")}</td>
                  <td><strong>${this.esc(chk.title)}</strong></td>
                  <td class="muted" style="font-size:12px">${this.esc(chk.evidence)}</td>
                  <td>
                    <select class="input compact" style="min-width:110px" onchange="PS.setComplianceStatus('${this.esc(chk.id)}', this.value)">
                      ${["pass", "warning", "fail", "unknown"].map((st) => `<option value="${st}" ${chk.status === st ? "selected" : ""}>${st.toUpperCase()}</option>`).join("")}
                    </select>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  },

  async reEvalCompliance(orgId) {
    await this.api("/api/compliance/evaluate", { method: "POST", body: JSON.stringify({ org_id: orgId }) });
    this.toast("Re-evaluated compliance checks.");
    this.render();
  },

  async setComplianceStatus(id, status) {
    const evidence = prompt("Optional attestation note / evidence:", `Manually attested as ${status.toUpperCase()}`);
    if (evidence === null) return this.render();
    await this.api(`/api/compliance/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ status, evidence }) });
    this.toast("Control attestation saved.");
    this.render();
  },

  // ---------------- SETTINGS ----------------
  async renderSettings(c) {
    const [sData, aData] = await Promise.all([this.api("/api/settings"), this.api(`/api/audit${this.orgQuery()}`)]);
    const s = sData.settings || {};
    const audit = aData.audit || [];
    const activeOrg = this.state.orgs.find((o) => o.id === this.state.orgId);
    const scopeText = activeOrg ? `Filtered to ${activeOrg.name}` : "All Clients";

    c.innerHTML = `
      <form id="settings-form" class="card">
        <div class="card-hdr">
          <div><h2>Pulse Apps Integration &amp; Auto-Ticketing</h2><p>Connect PulseSecure to PulseRMM for client sync &amp; SecOps ticket escalation</p></div>
          <button type="submit" class="btn primary sm">Save Settings</button>
        </div>
        <div class="form-row" style="margin-bottom:14px">
          <div class="field"><label>PulseRMM URL</label><input class="input" name="pulsermm_url" value="${this.esc(s.pulsermm_url || "")}" /></div>
          <div class="field"><label>PulseRMM Integration Token</label><input class="input mono" name="pulsermm_api_token" value="${this.esc(s.pulsermm_api_token || "")}" placeholder="prmm_ps_..." /></div>
          <div class="field">
            <label>Auto-Ticket Critical Findings to SecOps</label>
            <select class="input" name="auto_ticket_critical">
              <option value="true" ${s.auto_ticket_critical === "true" ? "selected" : ""}>Enabled (Auto-create SecOps tickets)</option>
              <option value="false" ${s.auto_ticket_critical !== "true" ? "selected" : ""}>Manual escalation only</option>
            </select>
          </div>
        </div>

        <h3 style="margin:18px 0 6px;font-size:14px">Optional BYO Threat Intelligence API Keys</h3>
        <p class="muted" style="margin:0 0 12px;font-size:12px">Built-in free feeds (Hudson Rock, XposedOrNot, Ransomware.live, URLhaus, HIBP Pwned Passwords, crt.sh, Cloudflare DoH, RDAP) work automatically. Add keys below to unlock deeper commercial coverage.</p>
        <div class="form-row">
          <div class="field"><label>Have I Been Pwned (HIBP v3 Key) ${s.hibp_api_key_configured ? this.pill("SET", "pass") : ""}</label><input class="input mono" name="hibp_api_key" value="${this.esc(s.hibp_api_key || "")}" placeholder="Optional HIBP API key" /></div>
          <div class="field"><label>Shodan API Key ${s.shodan_api_key_configured ? this.pill("SET", "pass") : ""}</label><input class="input mono" name="shodan_api_key" value="${this.esc(s.shodan_api_key || "")}" placeholder="Optional Shodan API key" /></div>
          <div class="field"><label>VirusTotal v3 Key ${s.virustotal_api_key_configured ? this.pill("SET", "pass") : ""}</label><input class="input mono" name="virustotal_api_key" value="${this.esc(s.virustotal_api_key || "")}" placeholder="Optional VirusTotal API key" /></div>
          <div class="field"><label>DeHashed Account Email</label><input class="input" name="dehashed_email" value="${this.esc(s.dehashed_email || "")}" placeholder="Optional DeHashed email" /></div>
          <div class="field"><label>DeHashed API Key ${s.dehashed_api_key_configured ? this.pill("SET", "pass") : ""}</label><input class="input mono" name="dehashed_api_key" value="${this.esc(s.dehashed_api_key || "")}" placeholder="Optional DeHashed API key" /></div>
        </div>
      </form>

      <div class="card">
        <div class="card-hdr"><div><h2>Recent Security Audit Log (${this.esc(scopeText)})</h2><p>Last scheduled sweep: ${this.esc(this.fmtDate(s.last_cron_at))}</p></div></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
            <tbody>
              ${audit.length ? audit.slice(0, 30).map((a) => `
                <tr>
                  <td class="muted" style="font-size:11.5px;white-space:nowrap">${this.esc(this.fmtDate(a.created_at))}</td>
                  <td>${this.esc(a.actor)}</td>
                  <td>${this.pill(a.action, "neutral")}</td>
                  <td class="mono">${this.esc(a.target)}</td>
                  <td class="muted" style="font-size:12px">${this.esc(a.detail)}</td>
                </tr>
              `).join("") : `<tr><td colspan="5" class="muted" style="text-align:center;padding:20px">No audit entries for ${this.esc(scopeText)}.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("settings-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.currentTarget);
      const body = Object.fromEntries(fd.entries());
      await this.api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
      this.toast("Settings saved.");
      this.render();
    };
  },
};

window.addEventListener("DOMContentLoaded", () => PS.init());
