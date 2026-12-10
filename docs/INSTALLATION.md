# Installation

## Requirements

- Python 3.12 (developed and tested on 3.12.3)
- pip, `venv`
- No system services, no root, no network access to any host — the
  project runs entirely on local synthetic data.

## Setup

```bash
git clone https://github.com/Akhil-DSec/healthcare-linux-audit-monitor.git
cd healthcare-linux-audit-monitor

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Dependencies: `streamlit` (dashboard), `pytest` (tests),
`matplotlib` (architecture diagram generation only).

## Verify the install

```bash
# Regenerate the seeded synthetic datasets
python -m src.cli seed
# normal_week.log: 206 events
# incident.log: 49 events

# Run the test suite (70 tests)
python -m pytest tests/ -q
# 70 passed

# Analyze both datasets
python -m src.cli analyze data/normal_week.log \
    --fim-root data/fim_root --baseline data/baseline.json
# exit 1 — 2 High alerts

python -m src.cli analyze data/incident.log \
    --fim-root data/fim_incident --baseline data/baseline.json
# exit 2 — 50 alerts, 6 Critical
```

## Run the dashboard

```bash
streamlit run app.py
# Local URL: http://localhost:8501
```

The dashboard reads the seeded datasets and, when `data/alerts.db`
exists (created by any `analyze` run), serves the stored triage queue
with working status updates.

## Regenerating the architecture diagram

```bash
python scripts/make_architecture_diagram.py
# writes docs/architecture.png (1425x896)
```

## Troubleshooting

- **`ModuleNotFoundError: No module named 'streamlit'`** — the venv
  is not activated, or `pip install -r requirements.txt` was run
  outside it. Activate `.venv` first.
- **`error: [Errno 2] No such file or directory: 'data/...'`** — run
  commands from the repository root, or run `python -m src.cli seed`
  to regenerate `data/`.
- **Streamlit port already in use** — pass
  `--server.port <another-port>`.
