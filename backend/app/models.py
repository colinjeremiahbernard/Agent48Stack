from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


StageType = Literal["REASON", "CONNECT", "ACT", "PROVE"]
HypothesisStatus = Literal["pending", "confirmed", "ruled_out", "inconclusive"]


class TableColumn(BaseModel):
    name: str
    type: str


class TableSummary(BaseModel):
    name: str
    row_count: int
    columns: list[TableColumn]


class DataSourceInfo(BaseModel):
    source_id: str
    source_name: str
    source_type: Literal["seeded_ops", "uploaded_csv", "uploaded_sqlite"]
    tables: list[TableSummary]
    log_entries_count: int = 0
    deploy_events_count: int = 0


class AlertPreset(BaseModel):
    id: str
    title: str
    severity: Literal["critical", "high", "medium"]
    service: str
    prompt: str
    summary: str


class Hypothesis(BaseModel):
    id: str
    title: str
    rationale: str
    target_tool: str
    status: HypothesisStatus = "pending"
    finding: str = ""


class ToolExecution(BaseModel):
    step_index: int
    stage: StageType
    tool_name: str
    title: str
    input_payload: dict[str, Any] = Field(default_factory=dict)
    output_summary: str
    sql_query: str | None = None
    rows_preview: list[dict[str, Any]] = Field(default_factory=list)
    row_count: int | None = None
    duration_ms: float = 0.0
    result_sha256: str | None = None
    timestamp: str


class EvidenceItem(BaseModel):
    metric: str
    segment: str
    baseline_value: str
    incident_value: str
    delta_pct: float
    verified: bool = True
    query_hash: str


class RemediationDraft(BaseModel):
    action_type: Literal["rollback_config", "pagerduty_incident", "slack_escalation", "schema_index_patch"]
    target: str
    title: str
    severity: Literal["critical", "high", "medium"]
    summary: str
    payload: dict[str, Any]
    status: Literal["draft", "dispatched"] = "draft"
    dispatched_at: str | None = None


class ProofBundle(BaseModel):
    bundle_id: str
    investigated_at: str
    source_id: str
    source_name: str
    alert_title: str
    prompt: str
    engine_mode: Literal["gemini", "deterministic"]
    root_cause: str
    confidence_score: float
    impact_summary: str
    hypotheses: list[Hypothesis]
    steps: list[ToolExecution]
    evidence: list[EvidenceItem]
    ruled_out: list[str]
    correlated_logs: list[dict[str, Any]]
    correlated_deploys: list[dict[str, Any]]
    remediation: RemediationDraft
    verification_hash: str
    markdown_report: str


class InvestigationRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=2000)
    alert_title: str | None = None
    source_id: str | None = None
    gemini_api_key: str | None = None


class RemediateRequest(BaseModel):
    bundle_id: str
    action_type: str
    target: str
    title: str
    payload: dict[str, Any]


class RemediateResponse(BaseModel):
    status: Literal["dispatched"]
    dispatched_at: str
    receipt_id: str
    target: str
    action_type: str
    payload: dict[str, Any]
