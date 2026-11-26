from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from .agent_engine import InvestigationRunner
from .connectors import registry
from .models import (
    AlertPreset,
    DataSourceInfo,
    InvestigationRequest,
    ProofBundle,
    RemediateRequest,
    RemediateResponse,
)
from .seed_data import ALERT_PRESETS, DATA_DIR

REMEDIATION_LOG_PATH = DATA_DIR / "remediation_audit.jsonl"

app = FastAPI(
    title="Agent48Stack API",
    description="Ops & Data Anomaly Investigator — Reason · Connect · Act · Prove",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "Agent48Stack"}


@app.get("/api/sources", response_model=DataSourceInfo)
def get_active_source(source_id: str | None = None) -> DataSourceInfo:
    try:
        return registry.get_source_info(source_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/presets", response_model=list[AlertPreset])
def get_presets() -> list[AlertPreset]:
    return ALERT_PRESETS


@app.post("/api/reset-demo", response_model=DataSourceInfo)
def reset_demo_source() -> DataSourceInfo:
    return registry.reset_to_demo()


@app.post("/api/upload", response_model=DataSourceInfo)
async def upload_dataset(file: UploadFile = File(...)) -> DataSourceInfo:
    filename = file.filename or "dataset.csv"
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    lower = filename.lower()
    try:
        if lower.endswith(".csv"):
            return registry.import_csv(filename, raw_bytes)
        if lower.endswith(".db") or lower.endswith(".sqlite") or lower.endswith(".sqlite3"):
            return registry.import_sqlite(filename, raw_bytes)
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a .csv, .db, or .sqlite file.",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/investigate", response_model=ProofBundle)
async def investigate(req: InvestigationRequest) -> ProofBundle:
    try:
        runner = InvestigationRunner()
        return await runner.run(
            prompt=req.prompt,
            alert_title=req.alert_title,
            source_id=req.source_id,
            gemini_api_key=req.gemini_api_key,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Investigation failed: {exc}") from exc


@app.post("/api/investigate/stream")
async def investigate_stream(req: InvestigationRequest) -> StreamingResponse:
    queue: asyncio.Queue[dict] = asyncio.Queue()

    def emit(event: dict) -> None:
        queue.put_nowait(event)

    async def worker() -> None:
        try:
            runner = InvestigationRunner(emit=emit)
            bundle = await runner.run(
                prompt=req.prompt,
                alert_title=req.alert_title,
                source_id=req.source_id,
                gemini_api_key=req.gemini_api_key,
            )
            await queue.put({"type": "complete", "bundle": bundle.model_dump()})
        except Exception as exc:
            await queue.put({"type": "error", "message": str(exc)})
        finally:
            await queue.put({"type": "done"})

    asyncio.create_task(worker())

    async def event_generator() -> AsyncGenerator[str, None]:
        while True:
            item = await queue.get()
            if item.get("type") == "done":
                break
            yield f"data: {json.dumps(item)}\n\n"
            # Tiny yield so UI clearly animates stage transitions smoothly
            await asyncio.sleep(0.05)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/remediate", response_model=RemediateResponse)
def dispatch_remediation(req: RemediateRequest) -> RemediateResponse:
    dispatched_at = datetime.now(timezone.utc).isoformat()
    receipt_id = f"REM-{uuid.uuid4().hex[:8].upper()}"
    entry = {
        "receipt_id": receipt_id,
        "bundle_id": req.bundle_id,
        "dispatched_at": dispatched_at,
        "action_type": req.action_type,
        "target": req.target,
        "title": req.title,
        "payload": req.payload,
    }
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with REMEDIATION_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    return RemediateResponse(
        status="dispatched",
        dispatched_at=dispatched_at,
        receipt_id=receipt_id,
        target=req.target,
        action_type=req.action_type,
        payload=req.payload,
    )
