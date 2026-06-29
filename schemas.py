"""
Schemas. Two layers:
  1. RawEvent / EnrichedEvent  -> what flows through the pipeline.
  2. Incident                  -> the structured JSON output your notebook asked for
                                  (Type, Source, RCA, Incident + correlation).

The agent reasoning steps return *typed* objects via Gemini controlled generation
(response_schema), so you never parse free-text. Deterministic fields (type, source,
severity) are set by code, never by the LLM.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class Domain(str, enum.Enum):
    NETWORK = "network"
    SECURITY = "security"
    VULNERABILITY = "vulnerability"
    ATM = "atm"
    PHYSICAL = "physical"
    BRAND_FRAUD = "brand_fraud"
    EMAIL_SECURITY = "email_security"
    UNKNOWN = "unknown"


class Severity(str, enum.Enum):
    INFO = "info"
    WARNING = "warning"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---- pipeline-internal models -------------------------------------------------

class RawEvent(BaseModel):
    """Normalized event as it lands on Kafka topic `noc.events`."""
    event_id: str
    source: str                         # SolarWinds, FortiSIEM, Darktrace, ...
    event_type: str                     # "Node Down", "Failed Login", ...
    asset: str = ""                     # hostname / IP / ATM id / domain
    message: str = ""                   # raw payload / detail line
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    attributes: dict[str, str] = Field(default_factory=dict)


class ContextBundle(BaseModel):
    """Everything the deterministic enrichment layer gathered for an asset."""
    cmdb: dict[str, str] = Field(default_factory=dict)        # owner, location, criticality
    asset_info: dict[str, str] = Field(default_factory=dict)  # model, OS, role
    runbook_refs: list[str] = Field(default_factory=list)     # wiki / KB links
    recent_logs: list[str] = Field(default_factory=list)      # Loki context window


class EnrichedEvent(BaseModel):
    raw: RawEvent
    domain: Domain
    severity: Severity
    context: ContextBundle = Field(default_factory=ContextBundle)


# ---- LLM-returned sub-objects (controlled generation) -------------------------

class RootCause(BaseModel):
    summary: str = Field(description="One-paragraph plain-language root cause.")
    probable_cause: str = Field(description="The single most likely root cause.")
    evidence: list[str] = Field(description="Concrete log lines / facts supporting it.")
    confidence: float = Field(description="0.0-1.0 confidence in the root cause.")


class Remediation(BaseModel):
    recommended_actions: list[str] = Field(description="Ordered remediation steps.")
    rollback_note: str = Field(default="", description="How to back out if it fails.")
    oem_reference: str = Field(default="", description="OEM/vendor KB or escalation path.")
    automatable: bool = Field(description="True only if action is safe to script.")


# ---- Agent 4: anomaly detection (deterministic early warning) -----------------

class AnomalySignal(BaseModel):
    """Pre-incident / attack early-warning signal. Emitted by code, not the LLM."""
    anomaly: bool = True
    risk: Severity = Field(description="Risk level of the anomaly.")
    warning: str = Field(description="Human-readable early warning.")
    kind: str = Field(default="", description="login_spike | traffic_spike | port_scan | cpu_spike | repeated_failure")
    asset: str = ""
    observed: float = Field(default=0.0, description="Observed value (count or metric).")
    threshold: float = Field(default=0.0, description="Threshold that was crossed.")
    window_seconds: int = 0


# ---- the output object -------------------------------------------------------

class Incident(BaseModel):
    """Structured JSON output. This is what gets emitted to sinks."""
    incident_id: str
    type: Domain                         # <- "Type" from the notebook
    sources: list[str]                   # <- "Source" (can be multiple, post-correlation)
    severity: Severity
    title: str
    summary: str                         # LLM event summary
    early_warning: bool = False          # predicted/leading-indicator, not yet impacting
    correlated_event_ids: list[str] = Field(default_factory=list)
    affected_assets: list[str] = Field(default_factory=list)
    rca: RootCause                       # <- "RCA"
    remediation: Remediation
    anomaly: AnomalySignal | None = None # <- Agent 4 early-warning signal, if any
    ticket_id: str = ""                  # <- Agent 5 (Jira) ticket reference
    requires_human_signoff: bool = True  # bank policy: no autonomous action
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_json(self) -> str:
        return self.model_dump_json(indent=2)

    def to_ai_record(self) -> dict:
        """Flat AI-output record written back to Loki for Grafana (the shape the
        dashboards query). Deterministic fields + LLM-written narrative combined."""
        return {
            "incident_id": self.incident_id,
            "type": self.type.value.upper(),
            "source": ", ".join(self.sources),
            "severity": self.severity.value.capitalize(),
            "incident": self.title,
            "summary": self.summary,
            "root_cause": self.rca.probable_cause,
            "confidence": self.rca.confidence,
            "recommendation": self.remediation.recommended_actions,
            # Flat, query-friendly mirrors so Grafana tables get clean columns
            # straight from `| json` (no array explosion, no client-side join).
            "recommendation_text": " | ".join(self.remediation.recommended_actions) or "-",
            "affected_assets": self.affected_assets,
            "affected_assets_text": ", ".join(self.affected_assets) or "-",
            "device": ", ".join(self.affected_assets) or "-",   # drill-down "Device" column
            "correlated_event_ids": self.correlated_event_ids,
            "correlated_count": len(self.correlated_event_ids),
            # Lifecycle status the Incident Details table reads directly.
            "status": ("Early Warning" if self.early_warning
                       else ("Ticketed" if self.ticket_id else "Open")),
            "early_warning": self.early_warning,
            "ticket_id": self.ticket_id,
            "timestamp": self.detected_at.isoformat(),
        }


# ---- Agent 5: Jira ticketing (action) ----------------------------------------

class JiraResult(BaseModel):
    """Result of a ticket action. Creating/updating a ticket routes to humans;
    it is not autonomous remediation, so it's allowed under bank policy."""
    ticket: str = Field(description="Ticket key, e.g. NOC-1001.")
    status: str = Field(description="Created | Updated | Closed | NoOp | Error")
    action: str = ""
    priority: str = ""
    url: str = ""


# ---- Agent 6: reporting (aggregation) ----------------------------------------

class IncidentReport(BaseModel):
    """Daily/weekly/monthly rollup over emitted incidents. Deterministic."""
    period: str                          # daily | weekly | monthly
    window_start: datetime | None = None
    window_end: datetime | None = None
    total_incidents: int = 0
    critical_incidents: int = 0
    early_warnings: int = 0
    by_domain: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    top_issue: str = ""
    top_assets: list[str] = Field(default_factory=list)
    open_tickets: int = 0
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_json(self) -> str:
        return self.model_dump_json(indent=2)
