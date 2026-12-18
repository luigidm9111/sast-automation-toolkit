# sast-automation-toolkit

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/dependencies-stdlib%20only-green) ![tests](https://img.shields.io/badge/tests-20%20passing-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

**Lingua / Language:** [Italiano](#italiano) · [English](#english)

> Non affiliato ne' approvato da Checkmarx o da altri vendor citati; i marchi appartengono ai rispettivi titolari. / Not affiliated with or endorsed by Checkmarx or any vendor mentioned; trademarks belong to their owners.

---

# Italiano

## Indice
1. [Problema risolto](#problema-risolto) · 2. [A chi serve](#a-chi-serve) · 3. [Architettura](#architettura) · 4. [Installazione](#installazione) · 5. [Uso](#uso) · 6. [Formato input](#formato-input) · 7. [Output di esempio](#output-di-esempio) · 8. [Estendere con un nuovo adapter](#estendere-con-un-nuovo-adapter) · 9. [Sicurezza, dry-run, idempotenza, audit](#sicurezza-dry-run-idempotenza-audit) · 10. [Cosa dimostra](#cosa-dimostra) · 11. [Struttura repo](#struttura-repo) · 12. [Documentazione pubblica](#documentazione-pubblica) · 13. [Licenza](#licenza)

## Problema risolto
Integrare un servizio SAST in CI richiede sempre le stesse operazioni: autenticarsi, risolvere i gruppi, creare (una volta sola) il progetto, avviare lo scan, attendere il completamento, esportare il report e capire cosa conta davvero tra molti finding duplicati. `sast-automation-toolkit` automatizza l'intero flusso via REST dietro un'interfaccia `SastAdapter`, con **dry-run** che mostra le chiamate senza rete, e una fase di **triage** deterministica (deduplica per `similarityId`, punteggio, quality gate) con exit code utilizzabile in pipeline.

## A chi serve
Team AppSec e DevSecOps che vogliono un gate SAST ripetibile in CI e un riepilogo prioritizzato dei risultati.

## Architettura
```mermaid
flowchart LR
    CLI --> P[pipeline] --> A{{SastAdapter}}
    A --> CX[CheckmarxOneAdapter - REST]
    A --> DR[DryRunAdapter]
    P --> T[triage: dedupe, score, gate] --> R[report MD/JSON]
    T -. solo aggregati .-> AI[LLM opzionale]
    R --> X[exit code: 0 gate ok, 1 gate ko, 2 errore]
```
Flusso della pipeline: `authenticate` → `resolve_groups` → `ensure_project` → `start_scan` → polling di `scan_status` (timeout, sleep iniettabile) → `get_results` (paginato) → [`export_report`] → triage.

## Installazione
Solo libreria standard Python (>= 3.9), nessun virtualenv:
```bash
git clone <url-del-repo> sast-automation-toolkit && cd sast-automation-toolkit
export PYTHONPATH=src
```

## Uso
```bash
# offline: triage di un export JSON (esempio sintetico)
python3 -m sast_toolkit summarize examples/sample_results.json --no-ai
# dry-run: mostra le chiamate che verrebbero fatte, nessuna rete
python3 -m sast_toolkit run --project demo --repo https://git.example.invalid/demo.git \
    --group team-a --dry-run --sample examples/sample_results.json --no-ai
# con un tenant: CX_REGION, CX_TENANT, CX_API_KEY (oppure CX_CLIENT_ID/CX_CLIENT_SECRET)
python3 -m sast_toolkit run --project demo --repo <git-url> --branch main --export pdf
```
Exit code: 0 gate superato, 1 gate fallito, 2 errore. Soglie: `--max-critical`, `--max-high` (default 0). Formati: `--format md|json`. Layer AI: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`; riceve solo aggregati (conteggi e nomi query), mai percorsi di codice; `--no-ai` lo disattiva.

### Screenshot (output reale dei comandi)
Triage offline:

![summarize](docs/img/01-summarize.png)

Dry-run della pipeline (chiamate previste + triage):

![dry-run](docs/img/02-dry-run.png)

Report Markdown renderizzato:

![report](docs/img/03-report-rendered.png)

Test:

![tests](docs/img/04-tests.png)

## Formato input
JSON con una lista `results` (struttura ispirata alla documentazione pubblica dell'API Results; dati sintetici):
```json
{"results": [{"type": "sast", "id": "r1", "similarityId": "s1", "status": "NEW", "state": "TO_VERIFY",
  "severity": "HIGH", "data": {"queryName": "SQL_Injection", "languageName": "Java",
  "nodes": [{"fileName": "/src/orders/Repo.java", "line": 42}]}}]}
```

## Output di esempio
```text
Unique actionable findings: **5** (raw: 7)
Quality gate: **FAIL** CRITICAL 1 > 0; HIGH 1 > 0
| 105.0 | CRITICAL | RECURRENT/CONFIRMED | Command_Injection | /src/util/Exec.java:17 |
| 60.0 | HIGH | NEW/TO_VERIFY | SQL_Injection | /src/orders/Repo.java:42 |
```
Punteggio: peso della severita' x fattore stato (es. `NOT_EXPLOITABLE` = 0) x fattore status (`NEW` > `RECURRENT`); deduplica per `similarityId`.

## Estendere con un nuovo adapter
Implementare `SastAdapter` (`adapter.py`) per un altro prodotto e passarlo a `run_scan` (`pipeline.py`):
```python
from sast_toolkit.adapter import SastAdapter

class MySastAdapter(SastAdapter):
    def authenticate(self): ...
    def resolve_groups(self, names): ...                 # -> [group_id]
    def ensure_project(self, name, group_ids): ...       # -> project_id (get-or-create)
    def start_scan(self, project_id, repo_url, branch): ...  # -> scan_id
    def scan_status(self, scan_id): ...                  # -> "Completed" | "Failed" | ...
    def get_results(self, scan_id): ...                  # -> lista risultati
    def export_report(self, scan_id, project_id, fmt="pdf"): ...  # -> bytes
```
Triage, quality gate e report non dipendono dal vendor.

## Sicurezza, dry-run, idempotenza, audit
* **`--dry-run`**: nessuna connessione di rete; `DryRunAdapter` registra e stampa ogni chiamata prevista (`[dry-run] POST /api/scans ...`).
* **Idempotenza**: `ensure_project` cerca per nome prima di creare; rieseguire non duplica i progetti.
* **Riautenticazione automatica** su 401 (una volta).
* **Audit**: la sequenza delle chiamate e' tracciata su stderr; il quality gate rende l'esito verificabile.
* Credenziali solo da variabili d'ambiente, mai loggate. L'AI vede solo aggregati.

## Cosa dimostra
Adapter + dry-run, polling con timeout e sleep iniettabile, riautenticazione su 401, paginazione, prioritizzazione deterministica, quality gate per CI, AI limitata ad aggregati, test con trasporto HTTP simulato.

## Struttura repo
```text
src/sast_toolkit/  cli.py  pipeline.py  adapter.py  triage.py  report.py  llm.py
examples/sample_results.json
docs/  architecture.md  img/*.png
tests/test_all.py
```
Test: `/usr/bin/python3 -I -m unittest -v`

## Documentazione pubblica
Il client si basa sulle API REST pubbliche del prodotto:
* Authentication API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/fm1ma9xg73dx9-authentication-api
* Projects API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/ry3bnvw1ikz2h-projects-service-rest-api
* Scans API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/07jx5a2de1zlu-scans-service-rest-api
* Results API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/etaffq7djsi3v-all-scanners-results-service-rest-api
* Reports (create): https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/7bf86350cfe72-create-a-report ; status/retrieval: https://docs.checkmarx.com/en/34965-93162-apis.html
* Groups (Access Management): https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/cwksiu1pdj1i7-retrieve-groups

## Licenza
MIT (vedi `LICENSE`). Progetto personale di portfolio, reimplementazione generica scritta da zero da documentazione pubblica. Non affiliato ne' approvato dai vendor citati.

---

# English

## Table of contents
1. [Problem solved](#problem-solved) · 2. [Who is it for](#who-is-it-for) · 3. [Architecture](#architecture-1) · 4. [Installation](#installation) · 5. [Usage](#usage) · 6. [Input format](#input-format) · 7. [Sample output](#sample-output) · 8. [Adding a new adapter](#adding-a-new-adapter) · 9. [Safety, dry-run, idempotency, audit](#safety-dry-run-idempotency-audit) · 10. [What it demonstrates](#what-it-demonstrates) · 11. [Repo layout](#repo-layout) · 12. [Public documentation](#public-documentation) · 13. [License](#license)

## Problem solved
Wiring a SAST service into CI always needs the same steps: authenticate, resolve groups, create the project once, start the scan, wait for completion, export the report, and work out what matters among many duplicate findings. `sast-automation-toolkit` automates the whole flow over REST behind a `SastAdapter` interface, with a **dry-run** that shows the calls without any network, and a deterministic **triage** stage (dedupe by `similarityId`, scoring, quality gate) with an exit code usable in pipelines.

## Who is it for
AppSec and DevSecOps teams that want a repeatable SAST gate in CI and a prioritised summary of results.

## Architecture
```mermaid
flowchart LR
    CLI --> P[pipeline] --> A{{SastAdapter}}
    A --> CX[CheckmarxOneAdapter - REST]
    A --> DR[DryRunAdapter]
    P --> T[triage: dedupe, score, gate] --> R[report MD/JSON]
    T -. aggregates only .-> AI[optional LLM]
    R --> X[exit code: 0 gate ok, 1 gate failed, 2 error]
```
Pipeline flow: `authenticate` → `resolve_groups` → `ensure_project` → `start_scan` → poll `scan_status` (timeout, injectable sleep) → `get_results` (paginated) → [`export_report`] → triage.

## Installation
Python standard library only (>= 3.9), no virtualenv:
```bash
git clone <repo-url> sast-automation-toolkit && cd sast-automation-toolkit
export PYTHONPATH=src
```

## Usage
```bash
python3 -m sast_toolkit summarize examples/sample_results.json --no-ai
python3 -m sast_toolkit run --project demo --repo https://git.example.invalid/demo.git \
    --group team-a --dry-run --sample examples/sample_results.json --no-ai
# with a tenant: CX_REGION, CX_TENANT, CX_API_KEY (or CX_CLIENT_ID/CX_CLIENT_SECRET)
python3 -m sast_toolkit run --project demo --repo <git-url> --branch main --export pdf
```
Exit codes: 0 gate passed, 1 gate failed, 2 error. Thresholds: `--max-critical`, `--max-high` (default 0). Formats: `--format md|json`. AI layer: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`; it only receives aggregates (counts and query names), never code paths; `--no-ai` disables it.

Screenshots of the real command output (same images as in the Italian section): `docs/img/01-summarize.png`, `02-dry-run.png`, `03-report-rendered.png`, `04-tests.png`.

![dry-run](docs/img/02-dry-run.png)

## Input format
JSON with a `results` list (structure inspired by the public Results API documentation; synthetic data). See the example in the Italian section and `examples/sample_results.json`.

## Sample output
```text
Unique actionable findings: **5** (raw: 7)
Quality gate: **FAIL** CRITICAL 1 > 0; HIGH 1 > 0
| 105.0 | CRITICAL | RECURRENT/CONFIRMED | Command_Injection | /src/util/Exec.java:17 |
```
Score: severity weight x state factor (e.g. `NOT_EXPLOITABLE` = 0) x status factor (`NEW` > `RECURRENT`); dedupe by `similarityId`.

## Adding a new adapter
Implement `SastAdapter` (`adapter.py`: `authenticate`, `resolve_groups`, `ensure_project`, `start_scan`, `scan_status`, `get_results`, `export_report`) for another product and pass it to `run_scan` (`pipeline.py`). Triage, quality gate and reporting are vendor-independent (skeleton in the Italian section).

## Safety, dry-run, idempotency, audit
* **`--dry-run`**: no network at all; `DryRunAdapter` records and prints every planned call.
* **Idempotency**: `ensure_project` looks up by name before creating; re-running does not duplicate projects.
* **Automatic re-authentication** on 401 (once).
* **Audit**: the call sequence is traced on stderr; the quality gate makes the outcome verifiable.
* Credentials from environment variables only, never logged. The AI sees aggregates only.

## What it demonstrates
Adapter + dry-run, polling with timeout and injectable sleep, re-auth on 401, pagination, deterministic prioritisation, CI quality gate, AI restricted to aggregates, tests with a simulated HTTP transport.

## Repo layout
See the tree in the Italian section. Tests: `/usr/bin/python3 -I -m unittest -v`.

## Public documentation
The client is based on the product's public REST APIs (Authentication, Projects, Scans, Results, Reports, Groups; URLs in the Italian section).

## License
MIT (see `LICENSE`). Personal portfolio project, a generic reimplementation written from scratch from public documentation. Not affiliated with or endorsed by the vendors mentioned.
