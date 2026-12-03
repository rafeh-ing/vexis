# VEXIS

Predictive Exposure Intelligence platform (PFE project).
Goal: forecast exploitation of vulnerabilities before they appear in CISA KEV,
combine the forecast with client context (reachability, criticality), and
produce an uncertainty-aware risk score and a remediation plan.

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pip install -r requirements.lock.txt
nbstripout --install
```

## Repository map
- `docs/log/`        engineering log (LaTeX)
- `docs/decisions/`  decision records D-xxx
- `docs/protocol/`   hypotheses and evaluation protocol
- `docs/data/`       sources, licences, data card
- `data/`            raw / interim / processed (not in Git)
- `notebooks/`       named L<layer>_<nn>_<topic>.ipynb
- `src/vexis/`       reusable code

## Status
Layer 0: feasibility and protocol (in progress)
