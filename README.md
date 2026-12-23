# Nexus Hunter

An autonomous web security scanner. Point it at a target and it runs reconnaissance, vulnerability detection, exploitation and reporting as one pipeline, then returns a CVSS-scored report through a FastAPI backend and a React dashboard.

**Authorised testing only.** Use Nexus Hunter against systems you own or have written permission to test. The repository ships a deliberately vulnerable application for practice: start with that, or your own lab.

## The four phases

| Phase | What it does | Agents |
| --- | --- | --- |
| 1. Reconnaissance | Subdomain enumeration, DNS, port scanning, HTTP probing, crawling, URL and parameter harvesting | `subfinder`, `assetfinder`, `amass`, `dnstwist`, `httpx`, `naabu`, `masscan`, `katana`, `gau`, `paramspider` |
| 2. Vulnerability detection | Template and fuzzing checks, secret scanning, WAF fingerprinting, TLS posture | `nuclei`, `ffuf`, `gitleaks`, `wafw00f`, `ssl_tls` |
| 3. Exploitation | Payload-based confirmation of SQLi, NoSQLi, XSS, SSRF, LFI, XXE, SSTI, command injection, deserialization, LDAP injection, file upload, JWT and business logic flaws | `exploitation_agents/`, `sqlmap` |
| 4. Reporting | CVSS v3.1 scoring, then JSON, HTML and PDF output with an executive and a technical view | `reporting_agents/` |

Above the pipeline sits a controller ("AI Brain") that plans which agents to run for a given target, supervises them and writes the narrative parts of the report. Gemini is optional and used only for planning and prose. With no key set, the platform runs on local heuristics.

## Benchmark

`enterprise-vuln-app/` (VulnCorp) is a deliberately vulnerable enterprise app written to test the scanner. It plants 29 vulnerabilities across SQL injection, NoSQL injection, command injection, template injection, SSRF, file upload, LFI and XXE.

The last recorded full scan found **24 of 29 (82%)** of them in about **three minutes**, with a report generated for each finding.

To reproduce it:

```bash
git clone https://github.com/chaudharyanubhavsingh/nexus-hunter.git
cd nexus-hunter

# 1. the lab target, on http://localhost:3002
cd enterprise-vuln-app/backend
npm install
npm run dev

# 2. the scanner, on http://127.0.0.1:8000 (new terminal)
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL="sqlite+aiosqlite:///./nexus_hunter.db"
uvicorn main:app --host 127.0.0.1 --port 8000

# 3. the dashboard, on http://localhost:3000 (new terminal)
cd frontend
npm install
npm run dev
```

Then add `http://localhost:3002` as a target in the dashboard and start a full scan.

The default `DATABASE_URL` points at Postgres. Set the SQLite URL above for a run with no database server, or point it at your own Postgres instance. Redis is optional and used for caching and live updates.

## Tools the agents call

The agents shell out to these binaries and skip any that are missing, so install only what you need. Every path can be overridden with an environment variable.

| Tool | Used for | Install | Override |
| --- | --- | --- | --- |
| subfinder | subdomain enumeration | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | |
| assetfinder | subdomain enumeration | `go install github.com/tomnomnom/assetfinder@latest` | |
| amass | attack surface mapping | `go install -v github.com/owasp-amass/amass/v4/...@master` | `NEXUS_AMASS_BIN` |
| dnstwist | lookalike domain discovery | `pip install dnstwist` | |
| httpx | HTTP probing | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` | `NEXUS_HTTPX_BIN` |
| naabu | port scanning | `go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` | `NEXUS_NAABU_BIN` |
| masscan | port scanning | `apt install masscan`, or build from source | |
| katana | crawling and endpoint discovery | `go install github.com/projectdiscovery/katana/cmd/katana@latest` | `NEXUS_KATANA_BIN` |
| gau | URL harvesting from archives | `go install github.com/lc/gau/v2/cmd/gau@latest` | `NEXUS_GAU_BIN` |
| paramspider | parameter discovery | from its repository (devanshbatham/ParamSpider) | `NEXUS_PARAMSPIDER_BIN` |
| nuclei | template based checks | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` | `NEXUS_NUCLEI_BIN` |
| ffuf | content and parameter fuzzing | `go install github.com/ffuf/ffuf/v2@latest` | |
| sqlmap | SQL injection confirmation | `pip install sqlmap` | |
| wafw00f | WAF fingerprinting | `pip install wafw00f` | |
| gitleaks | secret scanning | `go install github.com/gitleaks/gitleaks/v8@latest` | `NEXUS_GITLEAKS_BIN` |

`openssl` is used for the TLS checks and ships with most systems.

## Configuration

Set these as environment variables before starting the backend.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgresql+asyncpg://nexus:nexus@localhost:5432/nexus_hunter` | Database. Use `sqlite+aiosqlite:///./nexus_hunter.db` for a local run with no server. |
| `REDIS_URL` | `redis://localhost:6379/0` | Cache and live updates. Optional. |
| `GOOGLE_API_KEY` | unset | Enables Gemini for planning and report prose. Without it the platform uses local heuristics and says so in the log. |
| `SECRET_KEY` | development placeholder | Session signing. Change it for anything other than local use. |
| `HOST`, `PORT` | `0.0.0.0`, `8000` | API bind address. |
| `SCAN_TIMEOUT` | `3600` | Seconds before a scan is abandoned. |

## Project layout

```
backend/              FastAPI application
  agents/             recon, vulnerability, exploitation and reporting agents
  agentic_ai/         controller, orchestrator, background service
  api/                REST and WebSocket endpoints
  core/               database, redis, scheduler, notifications
  workflows/templates scan workflow definitions
frontend/             React + TypeScript dashboard (Vite)
enterprise-vuln-app/  deliberately vulnerable app used as the benchmark target
```

## Limitations

- Three agents do not call their tool yet and return sample findings instead: the Nuclei agent, the repository-secret scanner and the OSINT agent. They are wired into the pipeline, so a scan that includes them reports placeholder results, not real ones. Everything in the benchmark table above is implemented.
- The exploitation agents confirm a finding with a payload and a response match. They do not chain findings or escalate a confirmed bug into impact.
- A missing tool is skipped with a warning rather than failing the scan, so a run without subfinder, httpx or nuclei installed is much weaker than the benchmark.
- One target per scan, with headers and rate limits configurable per target. Authenticated crawling needs the session supplied by hand.
- Findings are leads to verify, not a substitute for manual review.

## Licence

MIT, see [LICENSE](LICENSE). Authorised testing only: you are responsible for having permission for every target you scan.
