"""
ADK-native version of the reasoning layer, answering: how do agents connect to
Loki, then correlate -> RCA -> summarize based on the logs.

THE CORE DESIGN RULE (ADK constraint):
  An LlmAgent with `output_schema` set CANNOT call tools. So the agent that reads
  Loki (a tool call) and the agent that emits structured JSON must be DIFFERENT
  agents. Pattern:

    [deterministic correlate]  ->  investigator (Loki tool, free text)
                                ->  rca_structurer (output_schema, no tools)
                                ->  summarizer    (output_schema, no tools)
                                ->  remediator     (output_schema, no tools)

  State flows between them via output_key (writes session.state[key]) and
  {key} templating in the next agent's instruction (reads it back).

  Correlation is NOT an agent — it's code that runs before the chain and seeds
  the session state with the already-grouped event context.

    pip install google-adk google-genai
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.tools import ToolContext
from pydantic import BaseModel, Field

from config import settings
from schemas import RootCause, Remediation
from connectors.loki_client import query_range


# ─────────────────────────────────────────────────────────────────────────────
# 1. CONNECT LOKI = define it as a tool the investigator agent can call.
#    ADK turns this Python function into a tool from its signature + docstring.
#    `tool_context` is auto-injected by ADK (never shown to the model) and lets
#    the tool read session state — here, the reference timestamp of the event.
# ─────────────────────────────────────────────────────────────────────────────
def query_loki(asset: str, minutes: int, tool_context: ToolContext) -> dict:
    """Fetch recent log lines for an asset from Loki, around the incident time.

    Use this to gather evidence before deciding a root cause. Call it once per
    affected asset, and again with a wider `minutes` window if you need more
    history.

    Args:
        asset: hostname / IP / ATM id / domain to pull logs for.
        minutes: how many minutes of history before the incident to fetch.

    Returns:
        dict with `asset` and `lines` (newest-first log lines).
    """
    # Anchor the window on the event time the correlator stored in state.
    ref_iso = tool_context.state.get("reference_time")
    ref = datetime.fromisoformat(ref_iso) if ref_iso else datetime.now(timezone.utc)
    end_ns = int(ref.timestamp() * 1e9)
    start_ns = int((ref - timedelta(minutes=minutes)).timestamp() * 1e9)
    limit = settings.loki.context_line_limit
    lines: list[str] = []
    for label in settings.loki.asset_labels:        # device_id, host, ...
        lines = query_range(f'{{{label}=~".*{asset}.*"}}', start_ns, end_ns, limit)
        if lines:
            break
    if not lines:
        lines = query_range(f'{settings.loki.broad_selector} |= `{asset}`',
                            start_ns, end_ns, limit)
    return {"asset": asset, "lines": lines[:50]}


# ─────────────────────────────────────────────────────────────────────────────
# 2. AGENTS. Note which have tools (NO output_schema) vs output_schema (NO tools).
# ─────────────────────────────────────────────────────────────────────────────

class _Investigation(BaseModel):
    pass  # investigator returns free text, not structured — no schema attached.


class _Summary(BaseModel):
    title: str = Field(description="Short incident title.")
    summary: str = Field(description="2-3 sentence NOC/SOC summary for on-call.")


# --- investigator: HAS the Loki tool, so NO output_schema (free-text notes) ---
investigator = LlmAgent(
    name="loki_investigator",
    model=settings.gemini.deep_model,
    instruction=(
        "You investigate a NOC/SOC incident for a bank.\n\n"
        "Grouped event context:\n{event_context}\n\n"
        "Affected assets: {assets}\n\n"
        "For each affected asset, call `query_loki` to pull recent logs (start with "
        "15 minutes; widen if needed). Read the returned lines and write concise "
        "investigation notes: what the logs show, the sequence of events, and which "
        "facts point to a cause. Quote the specific log lines you rely on. Do not "
        "guess beyond the evidence."
    ),
    tools=[query_loki],               # connecting Loki happens here
    output_key="investigation",       # -> session.state["investigation"]
)

# --- rca_structurer: NO tools, HAS output_schema -> guaranteed RootCause JSON ---
rca_structurer = LlmAgent(
    name="rca_structurer",
    model=settings.gemini.deep_model,
    instruction=(
        "You are an RCA engine. Using ONLY the investigation notes and event "
        "context below, produce the root cause as JSON matching the schema. "
        "Lower the confidence if evidence is weak. Never invent evidence.\n\n"
        "Event context:\n{event_context}\n\n"
        "Investigation notes:\n{investigation}"
    ),
    output_schema=RootCause,          # controlled generation; no tools allowed
    output_key="rca",                 # -> session.state["rca"]
)

# --- summarizer: NO tools, HAS output_schema, reads the RCA it now depends on ---
summarizer = LlmAgent(
    name="summarizer",
    model=settings.gemini.fast_model,
    instruction=(
        "Summarize the incident for an on-call engineer as JSON matching the "
        "schema. Be terse and factual. Use the root cause to frame why it matters.\n\n"
        "Event context:\n{event_context}\n\n"
        "Root cause:\n{rca}"
    ),
    output_schema=_Summary,
    output_key="summary",
)

# --- remediator: NO tools, HAS output_schema ---------------------------------
remediator = LlmAgent(
    name="remediator",
    model=settings.gemini.deep_model,
    instruction=(
        "Recommend remediation as JSON matching the schema. Advisory only — assume "
        "a human approves before execution. Mark automatable=true ONLY for low-risk, "
        "reversible actions.\n\nRoot cause:\n{rca}"
    ),
    output_schema=Remediation,
    output_key="remediation",
)

# ─────────────────────────────────────────────────────────────────────────────
# 3. CHAIN. SequentialAgent runs them in order, passing state along.
#    investigator(Loki) -> rca_structurer -> summarizer -> remediator
# ─────────────────────────────────────────────────────────────────────────────
incident_pipeline = SequentialAgent(
    name="noc_soc_incident_pipeline",
    sub_agents=[investigator, rca_structurer, summarizer, remediator],
)


# ─────────────────────────────────────────────────────────────────────────────
# 4. INVOKE per correlated group (called from the Kafka loop). Correlation already
#    happened deterministically; we seed state with the grouped context and run.
# ─────────────────────────────────────────────────────────────────────────────
async def analyze_group(event_context: str, assets: list[str], reference_time: datetime) -> dict:
    """Run the ADK pipeline over one correlated group; return state dict with
    keys: investigation, rca, summary, remediation."""
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    session_service = InMemorySessionService()
    app, user, sid = "noc-soc", "agent-mesh", f"grp-{int(reference_time.timestamp())}"
    await session_service.create_session(
        app_name=app, user_id=user, session_id=sid,
        state={
            "event_context": event_context,
            "assets": ", ".join(assets),
            "reference_time": reference_time.isoformat(),
        },
    )
    runner = Runner(agent=incident_pipeline, app_name=app, session_service=session_service)
    msg = types.Content(role="user", parts=[types.Part(text="Analyze this incident group.")])
    async for _event in runner.run_async(user_id=user, session_id=sid, new_message=msg):
        pass  # we read results from state, not the event stream

    session = await session_service.get_session(app_name=app, user_id=user, session_id=sid)
    return {
        "investigation": session.state.get("investigation"),
        "rca": session.state.get("rca"),            # dict matching RootCause
        "summary": session.state.get("summary"),    # dict matching _Summary
        "remediation": session.state.get("remediation"),
    }
