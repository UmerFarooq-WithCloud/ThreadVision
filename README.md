# SOC Threat Analyzer: Appwrite + Gemini pipeline

The backend pipeline for an AI-powered SOC dashboard. When someone uploads a log file to an Appwrite Storage bucket, an Appwrite Function sends it to Google Gemini and saves a structured threat analysis in the `threat_logs` table.

This repo has no frontend.

## How it works

```
 ┌──────────────┐  upload   ┌──────────────────────────┐
 │  User/script │ ────────► │ Storage bucket           │
 └──────────────┘           │ 6b13b48c0035ea7cce40     │
                            └────────────┬─────────────┘
                                         │ event: buckets.<id>.files.*.create
                                         ▼
                            ┌──────────────────────────┐
                            │ Function: threat-analyzer│  python-3.12
                            │ 1. download file (bytes) │
                            │ 2. decode + truncate     │
                            │ 3. Gemini (JSON schema)  │──► Google Gemini API
                            │ 4. normalize result      │
                            └────────────┬─────────────┘
                                         │ TablesDB.create_row
                                         ▼
                            ┌──────────────────────────┐
                            │ Database 6b13b4fb...     │
                            │ table: threat_logs       │
                            │ attack_type | severity | │
                            │ source_ip   | advice     │
                            └──────────────────────────┘
```

Gemini returns exactly this JSON:

```json
{ "attack_type": "SSH Brute Force", "severity": "Critical", "source_ip": "185.220.101.47", "advice": "1. ... 2. ..." }
```

## Folder structure

```
soc-threat-analyzer/
├── appwrite.config.json            # Appwrite CLI config (function definition)
├── README.md
├── .gitignore
├── .env.example                    # copy to .env for local scripts
├── functions/threat-analyzer/
│   ├── .env.example                # reference for the function's env vars
│   ├── requirements.txt
│   └── src/main.py                 # entrypoint: main(context)
├── scripts/
│   ├── setup_threat_logs.py        # creates threat_logs columns (idempotent)
│   ├── upload_sample.py            # uploads samples/*.log to the bucket
│   ├── deploy_function.py          # creates/updates + deploys the function via the SDK
│   ├── check_gemini.py             # verifies GEMINI_API_KEY works
│   ├── log_forwarder.py            # tails a server's logs and ships new lines to the bucket
│   ├── resource_monitor.py         # alerts when CPU / connection load is too high
│   ├── metrics_reporter.py         # per-server CPU/RAM/disk/network heartbeat -> server_metrics
│   └── setup_server_metrics.py     # creates the server_metrics table (run once)
├── deploy/
│   ├── install_forwarder.sh        # install the forwarder as a systemd service (Ubuntu)
│   ├── install_monitor.sh          # install the resource monitor as a systemd service (Ubuntu)
│   ├── install_metrics.sh          # install the metrics heartbeat as a systemd service (Ubuntu)
│   └── threat-forwarder.service    # reference systemd unit
├── samples/                        # ssh_bruteforce.log, sql_injection.log, benign.log
├── dashboard/
│   ├── server.py                   # local server: serves the page + JSON API (key stays server-side)
│   └── index.html                  # the dashboard UI
├── start-dashboard.bat             # double-click to open the dashboard (Windows)
└── tests/test_main.py              # pytest, fully mocked, no network
```

## Connecting live servers

Each monitored server runs two small agents that feed the same pipeline. Every
uploaded log is tagged with a **source** (the server name), shown in the dashboard's
"Server" column and "By server" chart.

On each Ubuntu server, as root, from the repo root (with a filled-in `.env`):

```bash
# 1. ship auth/web logs -> detects brute force, SQLi, etc.
sudo bash deploy/install_forwarder.sh journal ec2-server-01

# 2. alert on high CPU / connection load -> detects DoS, crypto-mining, runaway load
sudo bash deploy/install_monitor.sh ec2-server-01 80 100   # name, CPU%, conns-per-IP

# 3. live metrics heartbeat (CPU/RAM/disk/network) -> EC2 Infrastructure Monitoring cards
sudo bash deploy/install_metrics.sh ec2-server-01 EC2-Server-01 100.58.202.103
```

Use the **same server id** for all three on a given machine (here `ec2-server-01`)
so the dashboard links the logs, alerts and metrics to one card. On the second
server use `ec2-server-02` / `13.218.58.202`.

All three install as systemd services (auto-start on boot, restart on crash). Check
them with `sudo systemctl status threat-forwarder threat-monitor threat-metrics` and
`sudo journalctl -u threat-metrics -f`.

### EC2 Infrastructure Monitoring

The dashboard shows a dedicated **EC2 Infrastructure Monitoring** section: one card
per server (public IP, availability, CPU/RAM/disk, network, total logs, failed
logins, security alerts), a combined overview, and a per-server comparison chart.
Metrics come from the `server_metrics` table (created once with
`python scripts/setup_server_metrics.py`) via the `metrics_reporter.py` heartbeat.
A server whose heartbeat is older than 2.5 minutes shows **NOT CONNECTED / UNKNOWN**
rather than stale or fabricated numbers.

The agents read `.env` locally, so **no private SSH key or Appwrite key is ever sent
to this project or to the browser.** Give the servers an Appwrite key scoped to
`files.write` only.

## Environment variables

| Variable | Required | Default | Where it comes from |
|---|---|---|---|
| `GEMINI_API_KEY` | **yes** | – | https://aistudio.google.com/apikey |
| `APPWRITE_BUCKET_ID` | no | `6b13b48c0035ea7cce40` | Console → Storage |
| `APPWRITE_DATABASE_ID` | no | `6b13b4fb0016ed151f3f` | Console → Databases |
| `APPWRITE_THREAT_LOGS_ID` | no | `threat_logs` | Console → Databases → threat_logs → ID |
| `GEMINI_MODEL` | no | `gemini-3.8-flash` | – |
| `MAX_LOG_CHARS` | no | `200000` | – |
| `GEMINI_MAX_ATTEMPTS` | no | `3` | – |
| `STORE_FILE_METADATA` | no | `false` | set `true` to also store `file_id`, `file_name` |
| `APPWRITE_ENDPOINT` | local scripts only | `https://cloud.appwrite.io/v1` | Console → Settings (regional, e.g. `https://fra.cloud.appwrite.io/v1`) |
| `APPWRITE_PROJECT_ID` | local scripts only | – | Console → Settings → Project ID |
| `APPWRITE_API_KEY` | local scripts only | – | Console → Overview → Integrations → API keys |

**Why the function needs no Appwrite API key.** For every execution, Appwrite injects `APPWRITE_FUNCTION_API_ENDPOINT` and `APPWRITE_FUNCTION_PROJECT_ID` as environment variables. It also sends a short-lived **dynamic API key** in the `x-appwrite-key` request header. That key has exactly the permissions listed in the function's **Scopes** (`files.read`, `rows.write`). `main.py` reads it from the header, so you never store a long-lived Appwrite key in the function. `APPWRITE_API_KEY` is only a fallback for local runs.

## threat_logs schema

| Column | Type | Size | Required |
|---|---|---|---|
| `attack_type` | varchar | 255 | yes |
| `severity` | varchar | 32 | yes (`Critical`/`High`/`Medium`/`Low`/`Informational`) |
| `source_ip` | varchar | 255 | yes |
| `advice` | text | – | yes |
| `file_id` | varchar | 64 | no (only if `STORE_FILE_METADATA=true`) |
| `file_name` | varchar | 255 | no (only if `STORE_FILE_METADATA=true`) |

Create the columns with `python scripts/setup_threat_logs.py`.

## Deployment steps

1. **Local tools.** Install Python 3.11, Node.js LTS and Git. Then create and activate the virtual environment:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
   ```
2. **Install and test.**
   ```powershell
   pip install -r functions/threat-analyzer/requirements.txt pytest python-dotenv
   python -m pytest tests -q
   ```
3. **Appwrite details.** Copy `.env.example` to `.env`. Fill in `APPWRITE_ENDPOINT`, `APPWRITE_PROJECT_ID`, `APPWRITE_THREAT_LOGS_ID` and a server `APPWRITE_API_KEY`. The key needs these scopes: tables read/write, columns write, rows read/write, files read/write.
4. **Gemini key.** Add `GEMINI_API_KEY` to `.env`, then run `python scripts/check_gemini.py`. The output should end with `Response: GEMINI_OK`.
5. **Columns.** Run `python scripts/setup_threat_logs.py`. Then check Console → Databases → threat_logs → Columns: every column must show **available**.
6. **Deploy the function.**
   - Recommended, one command (uses the API key in `.env`, which needs functions read/write scope):
     ```powershell
     python scripts/deploy_function.py
     ```
     This creates or updates the function from `appwrite.config.json`. It copies `GEMINI_API_KEY` (as a secret) and the other env vars from `.env` into the function, uploads the code, and waits for the build to reach **ready**. Run it again after any code or env change. With this option you can skip step 7.

     Note: Appwrite Cloud does not offer `python-3.11`, so the function uses `python-3.12`.
   - With the CLI:
     ```powershell
     npm install -g appwrite-cli
     appwrite login
     # put projectId + endpoint in appwrite.config.json
     appwrite init project               # "Link this directory to an existing project"
     appwrite push functions --function-id threat-analyzer
     ```
   - Without the CLI:
     1. Zip the **contents** of `functions/threat-analyzer` (the `src/` folder and `requirements.txt`).
     2. Go to Console → Functions → Create function → Manual, runtime Python 3.12.
     3. Set entrypoint `src/main.py` and build command `pip install -r requirements.txt`, then upload the zip.
7. **Function settings.** In the Console, set the env var `GEMINI_API_KEY` (and `APPWRITE_THREAT_LOGS_ID` if the table ID is not `threat_logs`). Then set:
   - event: `buckets.6b13b48c0035ea7cce40.files.*.create`
   - scopes: `files.read` and `rows.write`
   - timeout: 300 s (Gemini can take 30-60 s per log)

   Finally, go to Deployments → **Redeploy** and wait for the build status **Ready**.
8. **End-to-end test.** Run `python scripts/upload_sample.py samples/ssh_bruteforce.log`. Check the result in two places:
   - Functions → threat-analyzer → Executions
   - Databases → threat_logs → Rows

## Dashboard

Start the dashboard in either of two ways:
- Double-click `start-dashboard.bat`.
- Run `python dashboard/server.py`.

Either way it opens **http://127.0.0.1:8000** in your browser. The page shows:
- **KPI tiles:** logs analyzed, Critical, High, threats detected, unique attacker IPs
- **Bar charts:** by severity, top attack types, top source IPs. Hover a bar to see its exact count and %.
- **Analyze a log file:** drag and drop a log. It is uploaded to the bucket, and the function analyzes it automatically.
- **Function activity:** the latest executions, marked completed, failed or processing
- **Threat log table:** filter by severity, search, and click a row to see the full advice

The page refreshes every 15 s and follows your system's light/dark theme.

How it is built:
- `dashboard/server.py` uses the Appwrite **server API key** from `.env`, so the key never reaches the browser.
- The server listens only on `127.0.0.1`, which means only your own computer can open it.
- Uploads must come from the dashboard page itself.
- Analysis text comes from attacker-controlled logs, so the page renders it as plain text only (no HTML) to block XSS.

Because the browser never talks to Appwrite directly, the dashboard does **not** need a Web platform or public read permissions on `threat_logs`.

## Testing

`tests/test_main.py` mocks Appwrite Storage, TablesDB and the Gemini client, so it makes no network calls. It covers:
- event filtering, the bucket check and manual execution
- empty body and empty file handling
- decoding and truncation
- retries with backoff and result normalization
- Appwrite errors, and that keys never appear in logs

```powershell
python -m pytest tests -q
```

**Manual re-analysis:** go to Console → Functions → threat-analyzer → Executions → **Execute**. Use method POST and body `{"fileId": "<file id>"}`.

Expected results with the samples:

| Sample | attack_type | severity | source_ip |
|---|---|---|---|
| `ssh_bruteforce.log` | SSH Brute Force | Critical (or High) | 185.220.101.47 |
| `sql_injection.log` | SQL Injection (+ Directory Traversal) | High / Critical | 45.146.164.110 |
| `benign.log` | No Threat Detected | Informational | Unknown |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `401 ... missing scope (files.read / rows.write)` | The function's scopes are missing | Functions → Settings → Scopes: tick `files.read` and `rows.write` (or `documents.write` on older servers), then **Redeploy** |
| `Unknown attribute` / `Invalid document structure: Unknown column` | A column is missing or misspelled | Run `scripts/setup_threat_logs.py`. Check that the column names exactly match the schema. If `STORE_FILE_METADATA=true`, create the metadata columns too |
| `Missing required attribute` | The table has extra required columns | Make them optional, or delete them |
| `Collection/Table with the requested ID could not be found` | Wrong `APPWRITE_THREAT_LOGS_ID` or database ID | Copy the table **ID** (not its name) from the Console into the function's env var, then redeploy |
| Gemini `API key not valid` / `403 PERMISSION_DENIED` | Wrong, expired or restricted key | Create a new key at aistudio.google.com/apikey, update the env var, redeploy |
| Gemini `429 RESOURCE_EXHAUSTED` | Free-tier quota or rate limit hit | Wait and retry. Raise `GEMINI_MAX_ATTEMPTS`, enable billing, or change `GEMINI_MODEL` |
| Gemini `404 model not found` | The model name is not available to your key | Set `GEMINI_MODEL` to a model your key lists |
| Execution status `failed` with a timeout | Large log or slow model | Raise the timeout (max 900 s) or lower `MAX_LOG_CHARS` |
| Function never runs after an upload | Wrong event string or bucket ID, or the function is disabled | Check the event `buckets.6b13b48c0035ea7cce40.files.*.create`, that the function is enabled, and that it was uploaded to that bucket |
| Execution says `skipped` | Upload went to another bucket, or the event wasn't a create | Upload to the configured bucket |
| Build fails | Wrong runtime, or a requirements install error | Runtime must be `python-3.12` (Appwrite Cloud does not offer 3.11), entrypoint `src/main.py`, build command `pip install -r requirements.txt`. Read the build logs |
| `422 Empty log file` | The uploaded file is empty | Upload a non-empty log |
| Env var change has no effect | Env vars are applied at deploy time | **Redeploy** after every env change |

## Security notes

- **Prompt-injection handling.** The log is wrapped between `<<<LOG_START>>>` and `<<<LOG_END>>>`. The system instruction tells Gemini that this content is **untrusted data** and that it must never follow instructions inside it. Injected text such as "ignore previous instructions" counts as a suspicious indicator. The output is also forced into a strict JSON schema and normalized, so a manipulated reply cannot write arbitrary fields. (`samples/sql_injection.log` contains such an injection attempt.)
- **No secrets in code.** Keys come only from `.env`, which is git-ignored, or from the function's env vars. The function uses Appwrite's short-lived dynamic key, and keys are never logged.
- **Least privilege.** The function only has the scopes `files.read` and `rows.write`.
- **Permissions.** Rows are created with no explicit permissions, so **nobody can read them publicly**. When you build the dashboard, add table-level **read** permissions for authenticated users or a team in Console → Databases → threat_logs → Settings → Permissions. Alternatively, read the rows through a server-side function.
- If a key ever ends up in chat, a screenshot or git, **rotate it immediately**.

## Contributors

- **Waleed Hassan** ([@waleedhassan-dev](https://github.com/waleedhassan-dev))
- **Umer Farooq** ([@UmerFarooq-WithCloud](https://github.com/UmerFarooq-WithCloud))
