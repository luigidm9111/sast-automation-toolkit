# sast-automation-toolkit

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/core-stdlib%20only-green) ![tests](https://img.shields.io/badge/tests-31%20passing-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

**Lingua / Language:** [Italiano](#italiano) · [English](#english)

> Non affiliato ne' approvato da Checkmarx, GitLab o da altri vendor citati; i marchi appartengono ai rispettivi titolari. / Not affiliated with or endorsed by Checkmarx, GitLab or any vendor mentioned; trademarks belong to their owners.

---

# Italiano

## Indice
1. [Problema risolto](#problema-risolto) · 2. [A chi serve](#a-chi-serve) · 3. [Architettura](#architettura) · 4. [Installazione](#installazione) · 5. [Uso CLI](#uso-cli) · 6. [Formato policy YAML/JSON e input](#formato-policy-yamljson-e-input) · 7. [Screenshot](#screenshot) · 8. [Come estendere](#come-estendere) · 9. [Sicurezza, dry-run, idempotenza, audit](#sicurezza-dry-run-idempotenza-audit) · 10. [Struttura repo](#struttura-repo) · 11. [Documentazione pubblica](#documentazione-pubblica) · 12. [Contatti](#contatti) · 13. [Licenza](#licenza)

## Problema risolto
Gestire Checkmarx One su molti repository e team richiede spesso attivita' operative ripetitive che vanno oltre la singola scansione CI:
- orchestrare scan SAST via REST dietro un'interfaccia `SastAdapter` con **dry-run**, polling, paginazione, export e triage deterministico (deduplica per `similarityId`, scoring e quality gate);
- gestire in modo dichiarativo il **RBAC** su Checkmarx One (`plan` con diff, `apply` idempotente, `audit` di drift, utenti disabilitati e privilegi a livello tenant);
- produrre **reportistica custom** multi-formato (`md`, `html`, `csv`, `json`) con filtri per severita'/stato/query/progetto, confronto **trend vs baseline** e selezione delle sezioni;
- verificare la **compliance delle pipeline GitLab** (presenza di job SAST in `.gitlab-ci.yml`, recency dell'ultimo scan Checkmarx, superamento quality gate), proporre remediation MR in dry-run e avviare **scan manuali** su Checkmarx One e/o pipeline GitLab tramite API key/token.

## A chi serve
Team AppSec, Platform Security e DevSecOps che vogliono estendere Checkmarx One e integrarlo con GitLab CI/CD in modo automatizzato, ripetibile e sicuro per default (`dry-run`).

## Architettura
```mermaid
flowchart LR
    CLI[cli.py<br/>summarize · report · run · rbac · compliance]
    CLI --> PL[pipeline.py<br/>run_scan]
    CLI --> RB[rbac.py<br/>plan · apply · audit]
    CLI --> PC[pipeline_compliance.py<br/>check · remediate · trigger-scan]
    CLI --> TR[triage.py<br/>dedupe · filter · trend · gate]

    PL --> CXA{{SastAdapter}}
    RB --> CXA
    PC --> CXA
    CXA --> CX[CheckmarxOneAdapter<br/>REST + OIDC API Key]
    CXA --> CXDR[DryRunAdapter<br/>fixture sintetiche]

    PC --> GLA[GitLabAdapter<br/>REST v4 + PRIVATE-TOKEN]
    PC --> GLDR[DryRunGitLabAdapter<br/>fixture sintetiche]

    TR --> RP[report.py<br/>MD · HTML · CSV · JSON]
    TR -. solo aggregati opt-in .-> AI[LLMClient opzionale]
    AI -.-> RP
```

Flusso modulare:
- **Checkmarx One (`adapter.py`)**: autenticazione OIDC (`CX_API_KEY` o `CX_CLIENT_ID`/`CX_CLIENT_SECRET`), progetti, applicazioni, scan, polling stato, risultati paginati, export report e endpoint Access Management Phase 1 (`/api/access-management/*`).
- **GitLab (`gitlab.py`)**: GitLab REST API v4 (`GITLAB_URL`, `GITLAB_TOKEN`) con paginazione via header `x-next-page` per progetti, `.gitlab-ci.yml`, pipeline, job, branch e Merge Request.
- **Triage & Reporting (`triage.py`, `report.py`)**: deduplica deterministica, filtri, trend rispetto a una baseline e rendering in Markdown, HTML, CSV e JSON.

## Installazione
Core in sola libreria standard Python (`>= 3.9`, nessun virtualenv richiesto). `PyYAML` e' opzionale e usato solo per leggere file di policy RBAC `.yaml`/`.yml` e fare il parsing strutturato di `.gitlab-ci.yml` (le policy JSON funzionano con la sola stdlib).

```bash
git clone https://github.com/luigidm9111/sast-automation-toolkit sast-automation-toolkit && cd sast-automation-toolkit
export PYTHONPATH=src
```

## Uso CLI
Tutti i comandi di modifica lavorano in **dry-run di default**; per eseguire chiamate reali verso istanze configurate via variabili d'ambiente occorre passare esplicitamente `--apply`.

### 1. Reportistica custom e triage (`summarize` / `report`)
```bash
# Triage veloce offline
python3 -m sast_toolkit summarize examples/sample_results.json --no-ai

# Report custom con filtri, trend rispetto alla baseline ed export HTML su file
python3 -m sast_toolkit report examples/sample_results.json \
  --baseline examples/sample_baseline_results.json \
  --severity CRITICAL,HIGH \
  --project payments-api \
  --sections summary,gate,severity,trend,findings,hotspots \
  --format html --out-file /tmp/sast_report.html
```
Formati supportati: `--format md|html|csv|json`. Filtri: `--severity`, `--status`, `--state`, `--project-filter`, `--query`. Soglie quality gate: `--max-critical`, `--max-high` (default `0`).

### 2. RBAC Checkmarx One (`rbac plan | apply | audit`)
```bash
# Plan/diff su fixture sintetica (nessuna chiamata di rete)
python3 -m sast_toolkit rbac plan \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json

# Audit sicurezza RBAC (drift, utenti disabilitati con accesso, privilegi tenant-wide)
python3 -m sast_toolkit rbac audit \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json

# Apply in dry-run (aggiungere --apply per applicare su tenant reale; --prune per rimuovere extra)
python3 -m sast_toolkit rbac apply \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json
```

### 3. Compliance pipeline GitLab e scan manuali (`compliance check | trigger-scan`)
```bash
# Audit compliance GitLab CI + Checkmarx con piano di remediation MR in dry-run
python3 -m sast_toolkit compliance check \
  --gitlab-fixture examples/gitlab_compliance_fixture.json \
  --cx-fixture examples/cx_compliance_fixture.json \
  --reference-date 2026-12-20T12:00:00Z \
  --max-age-days 14 --max-critical 0 --max-high 0 --remediate

# Avvio manuale scan Checkmarx e/o pipeline GitLab (dry-run di default; --apply per eseguire)
python3 -m sast_toolkit compliance trigger-scan \
  --project fintech/checkout-web \
  --target both \
  --gitlab-fixture examples/gitlab_compliance_fixture.json \
  --cx-fixture examples/cx_compliance_fixture.json
```

### 4. Pipeline SAST end-to-end (`run`)
```bash
# Dry-run completo con output sintetico
python3 -m sast_toolkit run --project demo --repo https://git.example.invalid/demo.git \
  --group team-a --dry-run --sample examples/sample_results.json

# Esecuzione su istanza reale (richiede CX_REGION, CX_TENANT, CX_API_KEY o CX_CLIENT_ID/CX_CLIENT_SECRET)
python3 -m sast_toolkit run --project demo --repo <git-url> --branch main --apply --export pdf
```

**Variabili d'ambiente:**
- Checkmarx One: `CX_REGION` (es. `eu`, `us`, `deu`), `CX_TENANT`, `CX_API_KEY` (oppure `CX_CLIENT_ID` + `CX_CLIENT_SECRET`).
- GitLab: `GITLAB_URL` (default `https://gitlab.com`), `GITLAB_TOKEN`.
- AI opzionale (disattivata di default, attivabile con `--ai`): `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL` (riceve solo aggregati numerici e nomi query, mai codice sorgente o path).

**Exit code:** `0` successo / gate superato / compliant; `1` quality gate fallito / audit FAIL / progetti non compliant; `2` errore di configurazione, input o API.

## Formato policy YAML/JSON e input

### Policy RBAC (`examples/rbac_policy.yaml` o equivalente JSON)
```yaml
tenant: demo-tenant
groups:
  - appsec-team
  - dev-payments
roles:
  - ast-admin
  - ast-scanner
  - ast-viewer
assignments:
  - entity_type: group          # user | group | client
    entity_name: appsec-team
    resource_type: application  # tenant | application | project
    resource_name: core-banking
    roles:
      - ast-scanner
      - ast-viewer
```
In JSON usa le stesse chiavi (`tenant`, `groups`, `roles`, `assignments`).

### Input risultati SAST (`examples/sample_results.json`)
```json
{
  "results": [
    {
      "type": "sast",
      "id": "r1",
      "similarityId": "s1",
      "status": "NEW",
      "state": "TO_VERIFY",
      "severity": "HIGH",
      "data": {
        "queryName": "SQL_Injection",
        "languageName": "Java",
        "nodes": [{"fileName": "/src/orders/Repo.java", "line": 42}]
      }
    }
  ]
}
```

## Screenshot
Le prime schermate mostrano **anteprime UI chat in stile Copilot** alimentate dall'output reale del motore su fixture sintetiche (nessuna istanza Checkmarx/GitLab reale interrogata; il core resta CLI/libreria):

### Interfaccia chat AI (anteprima UX su output reali)

Compliance pipeline GitLab, remediation MR in dry-run e scan manuale (`compliance check --remediate`, `compliance trigger-scan`):

![ai-chat-compliance](docs/img/01-ai-chat-compliance.png)

Drift RBAC, security audit e riepilogo trend CRITICAL/HIGH rispetto alla baseline (`rbac plan`, `rbac audit`, `report`):

![ai-chat-rbac-report](docs/img/02-ai-chat-rbac-report.png)

Report HTML custom renderizzato in Chrome headless su dati sintetici:

![report-html-rendered](docs/img/04-report-html-rendered.png)

### Output CLI e suite test (dettaglio tecnico secondario)

<details>
<summary>Espandi screenshot terminale CLI e test unitari</summary>

RBAC `plan` e `audit`:

![rbac-plan-audit](docs/img/01-rbac-plan-audit.png)

Compliance pipeline GitLab + remediation dry-run + `trigger-scan`:

![compliance-check](docs/img/02-compliance-check.png)

Report custom CLI con filtri e confronto trend vs baseline:

![report-custom-cli](docs/img/03-report-custom-cli.png)

Suite di unit test (`31/31` passanti; screenshot storico pre-flag `--reference-date` mostra `30/30`):

![tests](docs/img/05-tests.png)

</details>

## Come estendere
- **Nuovo servizio SAST**: implementare la classe base `SastAdapter` in `src/sast_toolkit/adapter.py` (`authenticate`, `resolve_groups`, `ensure_project`, `start_scan`, `scan_status`, `get_results`, `export_report`) e passarla a `run_scan` (`pipeline.py`). Triage, quality gate e reportistica sono indipendenti dal vendor.
- **Altro provider Git / CI**: implementare gli stessi metodi di `GitLabAdapter` (`src/sast_toolkit/gitlab.py`) per interrogare file CI, pipeline, job e aprire branch/MR.
- **Regole di compliance o formati report**: estendere `DEFAULT_SCAN_PATTERNS` / `evaluate_ci_config` in `src/sast_toolkit/pipeline_compliance.py` o aggiungere renderer/sezioni in `src/sast_toolkit/report.py`.

## Sicurezza, dry-run, idempotenza, audit
- **Dry-run di default**: `run`, `rbac apply`, `compliance check --remediate` e `compliance trigger-scan` non effettuano chiamate di modifica senza `--apply`; in assenza di rete o con `--fixture` usano `DryRunAdapter` e `DryRunGitLabAdapter`.
- **Idempotenza**: `ensure_project` esegue lookup prima di creare; `rbac plan/apply` calcola il diff saltando le assegnazioni gia' allineate (`noop`); la remediation GitLab verifica eventuali Merge Request gia' aperte sul branch `chore/add-checkmarx-sast-ci`.
- **Audit RBAC**: rileva drift di ruolo (`ROLE_DRIFT`), assegnazioni mancanti o non gestite (`MISSING_ASSIGNMENT`, `UNMANAGED_ASSIGNMENT`), utenti disabilitati con accesso attivo (`DISABLED_USER_WITH_ACCESS`), privilegi elevati a livello tenant (`TENANT_WIDE_PRIVILEGE`) e assegnazioni dirette a utenti (`DIRECT_USER_ASSIGNMENT`).
- **Gestione credenziali e token**: API key e token sono letti esclusivamente da variabili d'ambiente e mai stampati nei log; su HTTP 401 l'adapter Checkmarx tenta la riautenticazione automatica una volta. Il layer AI e' disattivato di default e riceve solo conteggi aggregati e nomi query.
- **Verifica**: **non testato end-to-end su istanze live Checkmarx One o GitLab**; test ed esempi usano trasporti HTTP simulati e fixture sintetiche. `compliance check` supporta `--reference-date` (alias `--now`, ISO; default: `datetime.now(timezone.utc)`) per mantenere riproducibile `fintech/payments-api` dopo la scadenza `2027-01-02`.

## Struttura repo
```text
src/sast_toolkit/
  __init__.py             __main__.py             adapter.py
  cli.py                  gitlab.py               llm.py
  pipeline.py             pipeline_compliance.py  rbac.py
  report.py               triage.py
examples/
  sample_results.json     sample_baseline_results.json
  rbac_policy.yaml        rbac_state_fixture.json
  cx_compliance_fixture.json  gitlab_compliance_fixture.json
docs/
  architecture.md         img/*.png
tests/
  test_all.py             test_extensions.py
```
Esecuzione test: `/usr/bin/python3 -I -m unittest discover -v`

## Documentazione pubblica
Il toolkit si basa esclusivamente sulle API REST pubbliche documentate dai rispettivi vendor:
- **Checkmarx One**
  - API Documentation Overview: https://docs.checkmarx.com/en/34965-68772-checkmarx-one-api-documentation.html
  - Authentication API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/fm1ma9xg73dx9-authentication-api
  - Access Management Service Phase 1 (RBAC): https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/elplz9ei98nhg-access-management-service-phase-1
  - Retrieve Groups: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/cwksiu1pdj1i7-retrieve-groups
  - Projects Service REST API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/ry3bnvw1ikz2h-projects-service-rest-api
  - Applications Service REST API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/szojm2v0j748d-applications-service-rest-api
  - Scans Service REST API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/branches/main/07jx5a2de1zlu-scans-service-rest-api
  - All Scanners Results Service REST API: https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/etaffq7djsi3v-all-scanners-results-service-rest-api
  - Reports (Create a Report): https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/7bf86350cfe72-create-a-report
- **GitLab REST API v4**
  - REST API Overview: https://docs.gitlab.com/api/rest/
  - Projects API: https://docs.gitlab.com/api/projects/
  - Pipelines API: https://docs.gitlab.com/api/pipelines/
  - Jobs API: https://docs.gitlab.com/api/jobs/
  - Repository Files API: https://docs.gitlab.com/api/repository_files/

## Contatti
Per maggiori informazioni: **luigidm91@gmail.com**

## Licenza
MIT (vedi `LICENSE`). Progetto personale di portfolio scritto da zero sulla base della documentazione pubblica. Non affiliato ne' approvato da Checkmarx, GitLab o altri vendor citati.

---

# English

## Table of contents
1. [Problem solved](#problem-solved) · 2. [Who is it for](#who-is-it-for) · 3. [Architecture](#architecture-1) · 4. [Installation](#installation) · 5. [CLI usage](#cli-usage) · 6. [Policy YAML/JSON & input format](#policy-yamljson--input-format) · 7. [Screenshots](#screenshots) · 8. [Extending](#extending) · 9. [Safety, dry-run, idempotency, audit](#safety-dry-run-idempotency-audit) · 10. [Repo layout](#repo-layout) · 11. [Public documentation](#public-documentation) · 12. [Contact](#contact) · 13. [License](#license)

## Problem solved
Operating Checkmarx One across many repositories and teams involves repetitive work beyond running a single CI scan:
- orchestrating SAST scans over REST behind a `SastAdapter` interface with **dry-run**, polling, pagination, report export, and deterministic triage (deduplication by `similarityId`, scoring, quality gate);
- managing **Checkmarx One RBAC** declaratively (`plan` diff, idempotent `apply`, security `audit` for role drift, disabled users, and tenant-wide privileges);
- generating **custom multi-format reports** (`md`, `html`, `csv`, `json`) with severity/status/state/query/project filters, **baseline trend comparison**, and configurable sections;
- checking **GitLab pipeline compliance** (SAST job presence in `.gitlab-ci.yml`, Checkmarx scan recency, quality gate status), planning remediation MRs in dry-run, and **manually triggering** Checkmarx scans and/or GitLab pipelines via API key/token.

## Who is it for
AppSec, Platform Security, and DevSecOps teams looking to extend Checkmarx One and automate GitLab CI/CD security compliance with safe dry-run defaults.

## Architecture
```mermaid
flowchart LR
    CLI[cli.py<br/>summarize · report · run · rbac · compliance]
    CLI --> PL[pipeline.py<br/>run_scan]
    CLI --> RB[rbac.py<br/>plan · apply · audit]
    CLI --> PC[pipeline_compliance.py<br/>check · remediate · trigger-scan]
    CLI --> TR[triage.py<br/>dedupe · filter · trend · gate]

    PL --> CXA{{SastAdapter}}
    RB --> CXA
    PC --> CXA
    CXA --> CX[CheckmarxOneAdapter<br/>REST + OIDC API Key]
    CXA --> CXDR[DryRunAdapter<br/>synthetic fixtures]

    PC --> GLA[GitLabAdapter<br/>REST v4 + PRIVATE-TOKEN]
    PC --> GLDR[DryRunGitLabAdapter<br/>synthetic fixtures]

    TR --> RP[report.py<br/>MD · HTML · CSV · JSON]
    TR -. opt-in aggregates only .-> AI[optional LLMClient]
    AI -.-> RP
```

Module responsibilities:
- **Checkmarx One (`adapter.py`)**: OIDC auth (`CX_API_KEY` or `CX_CLIENT_ID`/`CX_CLIENT_SECRET`), projects, applications, scans, status polling, paginated results, report export, and Access Management Phase 1 endpoints (`/api/access-management/*`).
- **GitLab (`gitlab.py`)**: GitLab REST API v4 (`GITLAB_URL`, `GITLAB_TOKEN`) with `x-next-page` pagination for projects, `.gitlab-ci.yml`, pipelines, jobs, branches, and Merge Requests.
- **Triage & Reporting (`triage.py`, `report.py`)**: deterministic deduplication, filtering, baseline trend diffing, and Markdown/HTML/CSV/JSON rendering.

## Installation
Python standard library only (`>= 3.9`, no virtualenv required) for core and JSON workflows. `PyYAML` is optional for reading `.yaml`/`.yml` RBAC policies and structured parsing of `.gitlab-ci.yml` (JSON policies work with stdlib alone).

```bash
git clone https://github.com/luigidm9111/sast-automation-toolkit sast-automation-toolkit && cd sast-automation-toolkit
export PYTHONPATH=src
```

## CLI usage
All mutating commands run in **dry-run mode by default**; live API calls require passing `--apply` explicitly alongside environment credentials.

### 1. Custom reporting & triage (`summarize` / `report`)
```bash
# Quick offline triage
python3 -m sast_toolkit summarize examples/sample_results.json --no-ai

# Custom filtered report with baseline trend and HTML export
python3 -m sast_toolkit report examples/sample_results.json \
  --baseline examples/sample_baseline_results.json \
  --severity CRITICAL,HIGH \
  --project payments-api \
  --sections summary,gate,severity,trend,findings,hotspots \
  --format html --out-file /tmp/sast_report.html
```
Formats: `--format md|html|csv|json`. Filters: `--severity`, `--status`, `--state`, `--project-filter`, `--query`. Gate thresholds: `--max-critical`, `--max-high` (default `0`).

### 2. Checkmarx One RBAC (`rbac plan | apply | audit`)
```bash
# Plan/diff against synthetic fixture (no network)
python3 -m sast_toolkit rbac plan \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json

# RBAC security audit (role drift, disabled users with access, tenant-wide privileges)
python3 -m sast_toolkit rbac audit \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json

# Dry-run apply (pass --apply to execute on a live tenant; --prune to remove unmanaged)
python3 -m sast_toolkit rbac apply \
  --policy examples/rbac_policy.yaml \
  --fixture examples/rbac_state_fixture.json
```

### 3. GitLab pipeline compliance & manual scan triggers (`compliance check | trigger-scan`)
```bash
# Audit GitLab CI + Checkmarx compliance and plan dry-run remediation MRs
python3 -m sast_toolkit compliance check \
  --gitlab-fixture examples/gitlab_compliance_fixture.json \
  --cx-fixture examples/cx_compliance_fixture.json \
  --reference-date 2026-12-20T12:00:00Z \
  --max-age-days 14 --max-critical 0 --max-high 0 --remediate

# Manually trigger Checkmarx scan and/or GitLab pipeline (dry-run by default; --apply to execute)
python3 -m sast_toolkit compliance trigger-scan \
  --project fintech/checkout-web \
  --target both \
  --gitlab-fixture examples/gitlab_compliance_fixture.json \
  --cx-fixture examples/cx_compliance_fixture.json
```

### 4. End-to-end SAST pipeline (`run`)
```bash
python3 -m sast_toolkit run --project demo --repo https://git.example.invalid/demo.git \
  --group team-a --dry-run --sample examples/sample_results.json

# Live tenant execution (requires CX_REGION, CX_TENANT, CX_API_KEY or CX_CLIENT_ID/CX_CLIENT_SECRET)
python3 -m sast_toolkit run --project demo --repo <git-url> --branch main --apply --export pdf
```

**Environment variables:**
- Checkmarx One: `CX_REGION` (e.g. `eu`, `us`, `deu`), `CX_TENANT`, `CX_API_KEY` (or `CX_CLIENT_ID` + `CX_CLIENT_SECRET`).
- GitLab: `GITLAB_URL` (default `https://gitlab.com`), `GITLAB_TOKEN`.
- Optional AI (disabled by default, opt-in via `--ai`): `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL` (receives numeric aggregates and query names only, never source code or file paths).

**Exit codes:** `0` pass / compliant; `1` quality gate failed / RBAC audit FAIL / non-compliant projects; `2` configuration, input, or API error.

## Policy YAML/JSON & input format
RBAC policies (`examples/rbac_policy.yaml` or JSON equivalent) declare `tenant`, `groups`, `roles`, and `assignments` (`entity_type`: `user|group|client`, `entity_name`, `resource_type`: `tenant|application|project`, `resource_name`, `roles`). See the Italian section above for the YAML policy and SAST results JSON examples.

## Screenshots
The lead previews below show **Copilot-style natural-language AI chat UI mockups** populated with real engine outputs executed against synthetic fixtures (no live Checkmarx or GitLab instances were targeted; the core remains CLI/library-first):

### AI chat interface (UX preview with real engine output)

GitLab pipeline compliance, dry-run remediation MR plan, and manual scan trigger (`compliance check --remediate`, `compliance trigger-scan`):

![ai-chat-compliance](docs/img/01-ai-chat-compliance.png)

RBAC drift, security audit, and CRITICAL/HIGH trend summary vs baseline (`rbac plan`, `rbac audit`, `report`):

![ai-chat-rbac-report](docs/img/02-ai-chat-rbac-report.png)

Rendered HTML custom report on synthetic data:

![report-html-rendered](docs/img/04-report-html-rendered.png)

### Technical CLI & test outputs (secondary details)

<details>
<summary>Expand raw CLI terminal and unit test screenshots</summary>

- `docs/img/01-rbac-plan-audit.png` — RBAC `plan` and `audit`
- `docs/img/02-compliance-check.png` — GitLab `compliance check --remediate` and `trigger-scan`
- `docs/img/03-report-custom-cli.png` — Custom filtered report with baseline trend (CLI Markdown)
- `docs/img/05-tests.png` — Unit test suite (`30/30` historical capture; current suite is `31/31` passing with `--reference-date` test)

![rbac-plan-audit](docs/img/01-rbac-plan-audit.png)

![compliance-check](docs/img/02-compliance-check.png)

![report-custom-cli](docs/img/03-report-custom-cli.png)

![tests](docs/img/05-tests.png)

</details>

## Extending
- **New SAST backend**: subclass `SastAdapter` in `src/sast_toolkit/adapter.py` (`authenticate`, `resolve_groups`, `ensure_project`, `start_scan`, `scan_status`, `get_results`, `export_report`) and pass it to `run_scan` (`pipeline.py`). Triage, gates, and reporting remain vendor-independent.
- **Other Git / CI platforms**: implement the `GitLabAdapter` interface (`src/sast_toolkit/gitlab.py`) for CI file retrieval, pipelines, jobs, branches, and pull/merge requests.
- **Compliance & reporting**: extend `DEFAULT_SCAN_PATTERNS` / `evaluate_ci_config` in `src/sast_toolkit/pipeline_compliance.py` or add custom sections/renderers in `src/sast_toolkit/report.py`.

## Safety, dry-run, idempotency, audit
- **Dry-run by default**: `run`, `rbac apply`, `compliance check --remediate`, and `compliance trigger-scan` never mutate external systems without `--apply`; offline fixtures use `DryRunAdapter` and `DryRunGitLabAdapter`.
- **Idempotency**: `ensure_project` looks up before creating; `rbac plan/apply` diffs and skips `noop` entries; remediation checks for existing open MRs on `chore/add-checkmarx-sast-ci`.
- **RBAC audit**: flags `ROLE_DRIFT`, `MISSING_ASSIGNMENT`, `UNMANAGED_ASSIGNMENT`, `DISABLED_USER_WITH_ACCESS`, `TENANT_WIDE_PRIVILEGE`, and `DIRECT_USER_ASSIGNMENT`.
- **Credential hygiene**: API keys and tokens come solely from environment variables and are never logged; Checkmarx 401 responses trigger one automatic re-authentication attempt; optional AI stays off unless `--ai` is passed and only sees aggregate counts.
- **Verification**: **not tested end-to-end against live Checkmarx One or GitLab instances**; tests and examples use synthetic fixtures and mocked HTTP transports. `compliance check` supports `--reference-date` (alias `--now`, ISO date/datetime; default `datetime.now(timezone.utc)`) so `fintech/payments-api` stays reproducible past the `2027-01-02` recency window.

## Repo layout
See the directory tree in the Italian section. Run tests with `/usr/bin/python3 -I -m unittest discover -v`.

## Public documentation
Built strictly from public Checkmarx One and GitLab REST API v4 documentation (documented API endpoints listed in the Italian section above).

## Contact
For more information: **luigidm91@gmail.com**

## License
MIT (see `LICENSE`). Personal portfolio project written from scratch from public documentation. Not affiliated with or endorsed by Checkmarx, GitLab, or any vendor mentioned.
