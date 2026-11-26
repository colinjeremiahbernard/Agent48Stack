# Agent48Stack

**Ops & Data Anomaly Investigator** built for **Agent Stack 48** following **01 REASON → 02 CONNECT → 03 ACT → 04 PROVE**.

## Architecture
- **01 REASON**: Breaks incoming incident alerts or custom prompts into testable hypotheses.
- **02 CONNECT**: Introspects a read-only SQLite connector (seeded Payments & Orders Ops DB or user-uploaded `.csv` / `.sqlite`), structured JSONL service logs, and deployment timeline.
- **03 ACT**: Runs read-only `SELECT` SQL slices, computes baseline-vs-incident deltas, rules out healthy counterfactuals, correlates logs/deploys, and prepares an actionable remediation payload.
- **04 PROVE**: Seals a verifiable **Proof Bundle** containing SHA-256 checksums for every query result, exact row counts, Markdown/JSON exports, and one-click remediation dispatch logging.

Works **100% locally out of the box** via the deterministic SQL & log engine, and optionally enhances hypothesis planning & synthesis with **Gemini** when `GEMINI_API_KEY` is provided.

## Running Locally

### Backend (FastAPI)
```powershell
cd backend
uvicorn app.main:app --reload --port 8000
```

### Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.
