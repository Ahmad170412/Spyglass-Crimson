# Changelog

All notable changes to **Spyglass-Crimson** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [1.1.0] — 2026-10-27 — “Crimson Spectre”

The second release. Independent sources now run in parallel, version
fingerprints become keyless CVE matches, and the plan grows to 26 sources — with
a full pass over secret redaction and dashboard output escaping.

**Scope:** the gated active set grows from three modules to five — adding one
TLS handshake and one bounded zone-transfer attempt — under the same recorded
authorization, the same refusal of non-public address space, and the same
per-module caps.

### Added

- **Parallel source execution.** Independent sources now run concurrently in a
  small pool (up to 8) instead of queueing one behind another; derived sources
  (subdomains, CVE matching) still run last, fed by what the run found. Each
  source keeps its own timeout and its half-budget ceiling, so one hung
  upstream still cannot stretch the run. While a source is in flight its row
  is marked `running`, so the dashboard shows real in-flight work instead of
  inferring it from plan order — several steps now animate at once.
- **26 registered sources — NVD CVE matching** (keyless, derived). Harvests
  CPE fingerprints from this run (nmap `-sV` output and Shodan InternetDB),
  queries the NVD CVE API 2.0 one exact-version request per fingerprint
  (paced to the unauthenticated 5-per-30s limit, cached for 7 days), and
  renders a **Vulnerabilities** card: CVE · CVSS score · affected
  product:version, colour-ranked critical→low, each linking to the NVD entry.
  Findings are recorded as severity-ranked observations with honest framing —
  *matched by service version: potential, not verified* — Template checks
  remain the verification path. `SPYGLASS_MAX_NVD_LOOKUPS` caps the lookups
  (default 6), `SPYGLASS_NVD_API_KEY` is optional for the higher rate.
- **Opt-in service-version detection on Port scan** — a "Detect service
  versions" toggle beside the nmap module adds `-sV`, populating product,
  version and CPE fingerprints for CVE matching. Roughly doubles scan time,
  so it is off by default and travels in the run's `options`.
  (`{"version_detect": true}` on `POST /api/runs`; unknown options are a 400.)
- **HTTP security-header audit** — the single authorized probe now returns
  severity-ranked posture findings from the response it already has: missing
  HSTS/CSP (medium), missing clickjacking and MIME-sniffing protection (low),
  missing Referrer/Permissions-Policy (info), `Server:` version disclosure
  (info), and cookies without `Secure`/`HttpOnly` (medium — flags counted,
  values never stored). Each becomes an observation.
- **Five new passive sources and two new gated active modules** on top of the
  18 released in 1.0.0, bringing the plan to 25 before CVE matching:
  - **Passive DNS** — historical answers with first/last-seen timing, for
    domains and addresses alike.
  - **Common Crawl** — a second archive: historical URLs and hosts the project
    actually crawled, alongside Wayback.
  - **OpenPhish** — live phishing URLs aimed at a domain, matched locally
    against the feed.
  - **Attack blocklists** — Emerging Threats compromised IPs and blocklist.de,
    plain-text feeds matched locally so the address being checked is never
    sent to either provider.
  - **GreyNoise** — whether an address is observed scanning the internet, from
    the keyless community API.
  - **TLS certificate** (active) — one authorized handshake: chain, subject and
    SANs, validity and expiry, protocol, cipher, and whether it validates.
  - **Zone transfer** (active) — one bounded AXFR attempt against the
    authoritative nameservers; a refusal is reported as the healthy result it
    is, an allowed transfer becomes a high-severity observation.
- **Tor and SOCKS5 proxy support** — `SPYGLASS_TOR=1` routes passive lookups
  through the local Tor SOCKS port (`SPYGLASS_TOR_PORT`, default 9050, or
  9150 for Tor Browser), and `SPYGLASS_PROXY` takes any `socks5h`, `socks5`,
  `socks4`, or `http(s)` URL. The value is validated at startup and stops the
  server rather than silently falling back to a direct connection, because a
  proxy is a privacy decision. The Settings page's Network egress card and
  `/api/health` report the active route with credentials redacted. The active
  modules always connect directly, so the private-address check cannot be
  routed around.
- **Proxy tests** — resolution, validation, precedence, health reporting, and
  a startup failure for an unusable value.

### Changed

- **Run budget raised from 60s to 120s** (`SPYGLASS_RUN_BUDGET`): the plan
  grew from 18 sources to 26.
- **No source may take more than half the run budget.** A single slow upstream
  could previously consume the entire budget, after which every source behind
  it — including the derived subdomain source — was skipped. It is now cut at
  the half-way point and the plan continues.
- Sources that cannot act on the target's kind (WHOIS on a range, an
  address-scoped API on an ASN) record a skip reason instead of failing.
- Every skipped record now carries its reason, including budget exhaustion and
  the derived-subdomain source.
- The dashboard's target check accepts punycode TLDs and `host:port`, matching
  the API; unsupported schemes and embedded credentials are named in the error
  instead of surfacing as "Invalid domain label".
- **Results now render inside their own tabs.** The standalone Results tab is
  gone: a run appears directly beneath the Website or IP form that started it,
  as Shodan-style section cards — General Information, DNS Records, Hostnames,
  Open Ports with per-port service blocks, TLS, Web Response, Archived URLs and
  Findings — while a run is in flight a progress line stands in its place.
  Per-source status, skip reasons and raw payloads are collapsed into a single
  "Sources & status" disclosure, so the summary stays readable and nothing is
  lost. Each tab keeps its own most recent run: Website shows the latest
  domain run, IP the latest address, range or ASN run.
- **A live scan panel replaces the progress line.** While a run is in flight
  the tab shows a radar-sweep header with an elapsed clock, a shimmering
  progress bar, and a checklist of every planned source: the source in flight
  spins, finished rows report their record count, and skipped or failed rows
  keep their reason visible. The panel is built once per run and patched
  afterwards, so the sweep and spinner never restart between polls, and the
  result cards then fade in with a staggered entrance. All of it stops under
  `prefers-reduced-motion`, where state stays readable as text and colour.
- **The overview's duplicated "Active modules" list is gone.** The five gated
  modules were already listed under Data sources → Aggressive and now appear
  only there.
- **The dashboard reads as headings and labels, not prose.** Section titles
  (Data sources, API keys, Network egress) are large, centred headings, and
  each source group is a centred sub-heading with its meta beneath. Every
  source description is now two or three words — "Registrar & dates",
  "Records via DoH", "Ports & CVEs" — with the long sentence moved to the
  docs link and the run's own findings. The same trimming covers the Website
  and IP tool lists and the Settings key cards. Source health marks are
  larger: green for Ready, and a missing active-module binary now reads
  "Not found" in red rather than the same grey as everything else.

### Fixed

- `GET /api/aggressive-gate` normalises its target the way
  `POST /api/authorizations` does: a URL or an AS number no longer reports
  "not authorized" for a target that is authorized.
- The dashboard's active-module fallback list covers every gated module, so a
  run still validates when `/api/sources` is unreachable.
- Static assets carry a new cache-busting version after the asset edits.

### Security

- **API keys are redacted at a single choke point.** Keyed-source failures,
  upstream error bodies, run diagnostics, and API responses all pass through one
  redaction helper, so a provider error that echoes the request URL — Shodan puts
  its key in the query string — can no longer surface it in the dashboard, the
  API, or the log.
- **Dashboard output is escaped end to end.** An audit of every interpolation
  reaching `innerHTML` closed the remaining raw sinks: SOA serial, ASN strings
  from enrichment providers, port tiles, source ids, and MX priorities are now
  escaped alongside the row-, chip-, and date escaping already in place.

---

## [1.0.0] — 2026-10-21 — “Crystal Pudding”

The first stable release. Passive OSINT for domains and
IP addresses, with a local dashboard, a REST API, and 18 registered data sources.

**Scope:** active capability is limited to three gated,
bounded modules — an HTTP probe, a top-100 TCP port scan, and curated template
checks — each requiring a recorded authorization.

### Added

- **Website recon** — domain or public URL targets across RDAP, DNS, certificate
  transparency, subdomains, and historical URLs.
- **IP recon** — IPv4, IPv6, CIDR, and ASN targets across RDAP, routing, PTR,
  InternetDB, Tor exit status, and Spamhaus DROP.
- **18 data sources** — 10 keyless core sources, 5 optional-key enrichment
  providers (Shodan, Censys, IPinfo, AlienVault OTX, urlscan.io), and 3 gated
  active modules.
- **Tor exit detection** — matches an address against the Tor Project's bulk exit
  list, cached for an hour.
- **Spamhaus DROP** — matches an address against the hijacked and
  bulletproof-hosting netblock feed, v4 and v6, parsed locally.
- **HTTP probe** — one authorized HTTPS `GET`: status, server, content type,
  title, redirect target, and missing security headers. No redirects followed,
  64 KiB body cap, non-public address space refused.
- **Port scan** — authorized `nmap` TCP connect scan of the top 100 ports on one
  host, with no OS detection, NSE scripts, UDP, or discovery sweeps; 30-second
  cap and a hard 1000-port ceiling.
- **Template checks** — authorized `nuclei` run over curated detection-oriented
  tags, excluding `dos`, `fuzz`, `intrusive`, `brute-force`, and `default-login`,
  at 20 requests per second, 30 seconds, 50 findings, with out-of-band
  interaction and redirects disabled.
- **Scanner availability** — `/api/sources` reports whether `nmap` and `nuclei`
  are installed, so the dashboard disables modules whose binary is missing.
- **Source selection** — `POST /api/runs` accepts `sources` to narrow the core
  plan; enrichment providers stay planned and derived sources still run last.
- **Aggressive opt-in** — `POST /api/runs` accepts `aggressive`, which adds the
  active modules only when an authorization covers the target; `active_sources`
  optionally narrows the run to specific modules.
- **Authorization expiry** — records carry an `expires_at`; `ttl_days` is
  accepted on `POST /api/authorizations`.
- **Per-source health** — the latest outcome and latency of every source is
  recorded and surfaced by `/api/sources`.
- **CIDR aggregation** — per-IP sources write one `source_runs` row per source
  per run, with the sampled addresses inside it.
- **Normalised entity graph**, **REST API**, **local dashboard**, **credential
  store**, **run budget**, and **TTL response cache**.

### Changed

- `SPYGLASS_MAX_CIDR_HOSTS` and `SPYGLASS_MAX_CENSYS_LOOKUPS` are now enforced
  rather than documented.
- `SPYGLASS_HTTP_RETRIES` is now honoured by sources.
- Instance directories are created `0700`; the database `0600`.
- Dashboard checkboxes send real source ids, so the selected tools match the run.
- Source counts distinguish core, enrichment, and aggressive layers; `keyless`
  counts core sources only.

### Fixed

- **Run budget could be exceeded.** A hung source was joined by the executor and
  could stretch a 1s budget to ~5s. The worker is now abandoned at the deadline
  and the run continues under its own timeout.
- Entity provenance was overwritten by later writers; it is now preserved.
- Authorizations never expired.
- `mode` was persisted as `passive` even for website runs.
- CIDR runs wrote one `source_runs` row per address, inflating source counts.

### Security

- Host-header allowlist rejects non-loopback `Host` values (DNS-rebinding guard),
  configurable via `SPYGLASS_ALLOWED_HOSTS`.
- The HTTP probe refuses any address that is not globally routable (loopback,
  RFC 1918, CGNAT, link-local, reserved), and re-checks authorization inside the
  module. The port scan and template checks apply the same refusal, run one host
  only, are invoked without a shell, and enforce time, rate, and scope caps
  independently of the caller.
- `TEMPLATES_AUTO_RELOAD` is enabled only in debug mode.
- Expired cache entries are purged at startup.
- API keys are never written to the database, never returned by any endpoint,
  and never rendered back into the settings page.
- The server binds `127.0.0.1` only; API responses use `Cache-Control: no-store`.
- The credential fallback file is created with `0600` permissions.
- `.gitignore` excludes the instance directory, so the database and credential
  store cannot be committed by accident.

### Documentation

- `ETHICS.md` rewritten for the bounded active modules: what each one does, what
  it refuses to do, and the risk the operator accepts.
- `SECURITY.md` documents the Host-header guard and the active-module boundaries.
- `README.md` — all 18 sources, the new configuration and API parameters, and
  the install instructions for the optional `nmap` and `nuclei` binaries.

---

[Unreleased]: https://github.com/Ahmad170412/Spyglass-Crimson/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Ahmad170412/Spyglass-Crimson/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Ahmad170412/Spyglass-Crimson/releases/tag/v1.0.0
