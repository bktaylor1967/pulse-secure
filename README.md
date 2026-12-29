# PulseSecure — MSP Security Posture, Domain & Dark Web Monitor

Part of the **Pulse Apps** suite (`home.bk-designs.com`, `pulsermm.bk-designs.com`, `pulsepatch.bk-designs.com`, `pulsesecure.bk-designs.com`).

## Features
- **Domain & Email Security Scanner**: Live DNS-over-HTTPS analysis of SPF (syntax, lookup limit ≤ 10, qualifier strength), DKIM (14+ common selectors), DMARC (`p=none/quarantine/reject`, `rua`/`ruf`), BIMI, MTA-STS, TLS-RPT, DNSSEC, CAA, NS redundancy, RDAP expiry/transfer lock, HTTP security headers, `security.txt`, `.git`/`.env` exposure checks, and DNSBL reputation (Spamhaus DBL/ZEN, SpamCop, Barracuda).
- **External Attack Surface & Brand Protection**: Certificate Transparency (`crt.sh`) subdomain discovery, dangling CNAME / subdomain takeover detection, and typosquatting / lookalike domain monitoring (highlighting registered lookalikes with active MX records).
- **Dark Web & Credential Exposure Monitor**: Out-of-the-box live OSINT feeds (**Hudson Rock Cavalier Infostealer**, **XposedOrNot**, **Ransomware.live**, **URLhaus**, and **HIBP Pwned Passwords k-Anonymity**), plus optional BYO API keys for **HIBP v3**, **Shodan**, **DeHashed**, and **VirusTotal**.
- **CIS Controls v8 & Cyber Insurance Readiness**: Auto-populated 12-control client readiness scorecard + printable Executive Security Assessment report.
- **Pulse Apps Integration**: Pulse Home HMAC-SHA256 SSO handoff, bi-directional PulseRMM client sync, embedded PulseRMM sidebar views, and 1-click / automatic SecOps ticket escalation.

## Architecture
- Cloudflare Worker (`pulse-secure`) + Workers Static Assets (`./public`) + D1 (`pulse-secure-db`) + 6-hour Cron sweep (`0 */6 * * *`)
- Custom Domain: `https://pulsesecure.bk-designs.com`
