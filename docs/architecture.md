# Architecture

```mermaid
flowchart LR
    CLI[cli.py] --> PL[pipeline.run_scan]
    PL --> AD{{SastAdapter}}
    AD --> CX[CheckmarxOneAdapter<br/>REST, urllib]
    AD --> DR[DryRunAdapter<br/>logs calls, synthetic data]
    PL --> TR[triage.py<br/>dedupe, score, gate]
    TR --> RP[report.py<br/>MD / JSON]
    TR -. aggregates only .-> AI[optional LLM]
    AI -.-> RP
    CLI --> OFF[summarize: offline results JSON] --> TR
```
