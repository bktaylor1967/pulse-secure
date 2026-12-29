-- PulseSecure D1 Initial Schema (0001_init.sql)
-- Multi-tenant MSP Security Posture, Domain/Email Scanner, External Attack Surface & Dark Web Monitor

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  code TEXT NOT NULL DEFAULT '',
  primary_domain TEXT NOT NULL DEFAULT '',
  pulsermm_site_id TEXT DEFAULT '',
  security_score INTEGER NOT NULL DEFAULT 0,
  grade TEXT NOT NULL DEFAULT 'N/A',
  open_critical INTEGER NOT NULL DEFAULT 0,
  open_high INTEGER NOT NULL DEFAULT 0,
  darkweb_exposures INTEGER NOT NULL DEFAULT 0,
  last_scan_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  is_primary INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  score INTEGER NOT NULL DEFAULT 0,
  grade TEXT NOT NULL DEFAULT 'N/A',
  spf_status TEXT NOT NULL DEFAULT 'unknown',
  dkim_status TEXT NOT NULL DEFAULT 'unknown',
  dmarc_status TEXT NOT NULL DEFAULT 'unknown',
  dmarc_policy TEXT NOT NULL DEFAULT 'none',
  dnssec_enabled INTEGER NOT NULL DEFAULT 0,
  ssl_valid INTEGER NOT NULL DEFAULT 0,
  ssl_expires_at TEXT,
  headers_score INTEGER NOT NULL DEFAULT 0,
  blacklisted INTEGER NOT NULL DEFAULT 0,
  open_findings INTEGER NOT NULL DEFAULT 0,
  last_scan_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(org_id, domain),
  FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS domain_scans (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  score INTEGER NOT NULL DEFAULT 0,
  grade TEXT NOT NULL DEFAULT 'N/A',
  summary_json TEXT NOT NULL DEFAULT '{}',
  dns_json TEXT NOT NULL DEFAULT '{}',
  email_auth_json TEXT NOT NULL DEFAULT '{}',
  http_headers_json TEXT NOT NULL DEFAULT '{}',
  tls_json TEXT NOT NULL DEFAULT '{}',
  rdap_json TEXT NOT NULL DEFAULT '{}',
  reputation_json TEXT NOT NULL DEFAULT '{}',
  findings_json TEXT NOT NULL DEFAULT '[]',
  scanned_at TEXT NOT NULL,
  FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS subdomains (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'crt.sh',
  resolved_ips TEXT NOT NULL DEFAULT '[]',
  cname_target TEXT NOT NULL DEFAULT '',
  http_status INTEGER,
  server_header TEXT NOT NULL DEFAULT '',
  tls_issuer TEXT NOT NULL DEFAULT '',
  tls_not_after TEXT,
  takeover_risk TEXT NOT NULL DEFAULT 'none',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE(domain_id, hostname),
  FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS lookalike_domains (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  candidate_domain TEXT NOT NULL,
  technique TEXT NOT NULL DEFAULT 'variant',
  registered INTEGER NOT NULL DEFAULT 0,
  a_records TEXT NOT NULL DEFAULT '[]',
  mx_records TEXT NOT NULL DEFAULT '[]',
  risk_level TEXT NOT NULL DEFAULT 'low',
  checked_at TEXT NOT NULL,
  UNIQUE(domain_id, candidate_domain),
  FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS darkweb_targets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT 'domain',
  target_value TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  auto_ticket INTEGER NOT NULL DEFAULT 1,
  last_checked_at TEXT,
  exposure_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(org_id, target_type, target_value),
  FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS darkweb_exposures (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'osint',
  breach_name TEXT NOT NULL DEFAULT '',
  breach_date TEXT,
  exposed_email TEXT NOT NULL DEFAULT '',
  exposed_domain TEXT NOT NULL DEFAULT '',
  data_classes TEXT NOT NULL DEFAULT '[]',
  severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'new',
  summary TEXT NOT NULL DEFAULT '',
  raw_json TEXT NOT NULL DEFAULT '{}',
  fingerprint TEXT NOT NULL UNIQUE,
  ticket_id TEXT,
  detected_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (target_id) REFERENCES darkweb_targets(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_findings (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  domain_id TEXT,
  category TEXT NOT NULL DEFAULT 'domain',
  severity TEXT NOT NULL DEFAULT 'medium',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  fingerprint TEXT NOT NULL UNIQUE,
  ticket_id TEXT,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS compliance_checks (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  framework TEXT NOT NULL DEFAULT 'CIS-v8',
  control_id TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'General',
  status TEXT NOT NULL DEFAULT 'unknown',
  evidence TEXT NOT NULL DEFAULT '',
  auto_source TEXT NOT NULL DEFAULT 'auto',
  updated_at TEXT NOT NULL,
  UNIQUE(org_id, control_id),
  FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'technician',
  is_admin INTEGER NOT NULL DEFAULT 0,
  allowed_clients TEXT NOT NULL DEFAULT '["all"]',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL DEFAULT 'system',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domains_org ON domains(org_id);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON domain_scans(domain_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_subdomains_domain ON subdomains(domain_id);
CREATE INDEX IF NOT EXISTS idx_lookalikes_domain ON lookalike_domains(domain_id);
CREATE INDEX IF NOT EXISTS idx_dw_targets_org ON darkweb_targets(org_id);
CREATE INDEX IF NOT EXISTS idx_dw_exposures_org ON darkweb_exposures(org_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_org ON security_findings(org_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_compliance_org ON compliance_checks(org_id);
