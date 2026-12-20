# Architecture

## Overview

`sast-automation-toolkit` combines Checkmarx One orchestration, declarative RBAC management, multi-format custom reporting, and GitLab pipeline compliance behind dry-run-first adapters.

```mermaid
flowchart LR
    CLI[cli.py<br/>summarize · report · run · rbac · compliance]
    CLI --> PL[pipeline.py<br/>run_scan]
    CLI --> RB[rbac.py<br/>load_policy · fetch_state · plan · apply · audit]
    CLI --> PC[pipeline_compliance.py<br/>check · remediate · trigger_manual_scan]
    CLI --> TR[triage.py<br/>parse · dedupe · filter · trend · gate]

    PL --> AD{{SastAdapter}}
    RB --> AD
    PC --> AD
    AD --> CX[CheckmarxOneAdapter<br/>REST + OIDC API Key]
    AD --> DR[DryRunAdapter<br/>synthetic fixtures]

    PC --> GL{{GitLabAdapter}}
    GL --> GLR[GitLabAdapter<br/>REST v4 + PRIVATE-TOKEN]
    GL --> GLDR[DryRunGitLabAdapter<br/>synthetic fixtures]

    TR --> RP[report.py<br/>MD / HTML / CSV / JSON]
    TR -. opt-in aggregates only .-> AI[llm.py<br/>optional LLMClient]
    AI -.-> RP
```

## Workflows

### 1. SAST Scan & Triage (`pipeline.py`, `triage.py`, `report.py`)
1. `authenticate` (OIDC refresh-token API key or client credentials; automatic single retry on HTTP 401)
2. `resolve_groups` -> `ensure_project` (idempotent get-or-create)
3. `start_scan` -> polling `scan_status` (configurable timeout and injectable `sleep`)
4. `get_results` (offset pagination) -> optional `export_report`
5. `triage`: filter (`severity`, `state`, `status`, `project`, `query`), deduplicate by `similarityId`, score findings, compare against optional `--baseline`, evaluate quality gate (`--max-critical`, `--max-high`), and render to Markdown, HTML, CSV, or JSON.

### 2. Declarative Checkmarx One RBAC (`rbac.py`)
```mermaid
flowchart TD
    POL[Policy YAML / JSON] --> NORM[normalize_policy]
    CX[Checkmarx IAM State<br/>users, groups, clients, apps, projects, assignments] --> PLAN[plan_rbac]
    NORM --> PLAN
    PLAN --> |action: create / update / noop / unmanaged / delete| APPLY[apply_rbac<br/>dry-run unless --apply]
    NORM --> AUDIT[audit_rbac]
    CX --> AUDIT
    AUDIT --> FINDINGS[ROLE_DRIFT · DISABLED_USER_WITH_ACCESS<br/>TENANT_WIDE_PRIVILEGE · DIRECT_USER_ASSIGNMENT]
```

### 3. GitLab Pipeline Compliance & Manual Scan Trigger (`pipeline_compliance.py`, `gitlab.py`)
- Evaluates each GitLab project's `.gitlab-ci.yml` for SAST/Checkmarx jobs (`evaluate_ci_config`), latest default-branch pipeline and job status, matching Checkmarx One project scan recency (`max_age_days`), and quality gate thresholds.
- `plan_remediation`: creates remediation branch + `.gitlab-ci.yml` snippet + Merge Request (`dry_run=True` by default; idempotent check for existing open MR when `--apply` is used).
- `trigger_manual_scan`: triggers a Checkmarx One scan, a GitLab CI pipeline, or both (`--target checkmarx|gitlab|both`, dry-run by default).

## Verification Scope
All unit tests (`tests/test_all.py`, `tests/test_extensions.py`) and CLI examples execute offline using synthetic fixtures (`examples/*.json`, `examples/rbac_policy.yaml`) and mocked HTTP transports.
