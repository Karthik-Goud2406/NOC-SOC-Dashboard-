"""
Offline demo. Runs the ENTIRE pipeline (classify -> enrich -> correlate -> summarize
-> RCA -> remediation -> Incident JSON) with NO Kafka, NO Loki, NO GCP needed.

It monkeypatches the Gemini agents and Loki/CMDB lookups with stubs, then feeds a
synthetic event stream that deliberately triggers correlation rules (network outage,
brute force, active intrusion, ATM tamper).

    python -m orchestrator --demo
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone, timedelta
from typing import Callable

from schemas import RawEvent, RootCause, Remediation
from agents import reasoning


# --- stub the LLM agents so the demo runs offline -----------------------------
def _stub_summary(block: str):
    from agents.reasoning import _Summary
    head = block.splitlines()[0]
    return _Summary(title=head[:60], summary="(demo) " + head)

def _stub_rca(block: str) -> RootCause:
    return RootCause(summary="(demo) inferred root cause from correlated signals",
                     probable_cause="upstream link/auth failure",
                     evidence=["demo evidence line"], confidence=0.62)

def _stub_remediation(block: str, rca: RootCause) -> Remediation:
    return Remediation(recommended_actions=["Verify link", "Check auth logs", "Escalate if persists"],
                       rollback_note="No change applied; advisory only.",
                       oem_reference="kb://oem/generic", automatable=False)

reasoning.summarize_event = _stub_summary
reasoning.run_rca = _stub_rca
reasoning.run_remediation = _stub_remediation

# --- stub enrichment (no Loki/CMDB) -------------------------------------------
import enrichment
from schemas import ContextBundle
enrichment.enrich = lambda ev: ContextBundle(
    cmdb={"asset": ev.asset, "criticality": "high", "branch": ev.attributes.get("branch", "")},
    asset_info={"os": "windows", "role": "edge"},
    runbook_refs=[f"kb://{ev.source}/{ev.event_type}".lower().replace(" ", "_")],
    recent_logs=[f"(demo) prior log line for {ev.asset}"],
)

# --- stub kafka publish (no broker) -------------------------------------------
from connectors import kafka_producer
kafka_producer.publish_incident = lambda inc: None


def _ev(source, etype, asset, branch="", offset_s=0, msg="", attrs=None) -> RawEvent:
    attributes = dict(attrs or {})
    if branch:
        attributes["branch"] = branch
    return RawEvent(
        event_id=f"E-{uuid.uuid4().hex[:8]}", source=source, event_type=etype,
        asset=asset, message=msg or f"{etype} on {asset}",
        timestamp=datetime.now(timezone.utc) + timedelta(seconds=offset_s),
        attributes=attributes,
    )


def run_demo(handle_event: Callable[[RawEvent], None]) -> None:
    print("=" * 70, "\nDEMO: synthetic NOC/SOC event stream\n", "=" * 70, sep="")

    stream = [
        # 1) network outage: flap then node down on same host -> correlated CRITICAL
        _ev("SolarWinds", "Interface Flap", "core-sw01.bosl.lc", offset_s=0),
        _ev("SolarWinds", "Node Down",      "core-sw01.bosl.lc", offset_s=30),

        # 2) brute force: failed logins same host. >=3 -> correlation; >=5 -> Agent 4
        #    anomaly fires the "Potential brute-force attack" early warning.
        _ev("FortiSIEM", "Failed Login", "vpn-gw.bosl.lc", offset_s=5),
        _ev("FortiSIEM", "Failed Login", "vpn-gw.bosl.lc", offset_s=20),
        _ev("FortiSIEM", "Failed Login", "vpn-gw.bosl.lc", offset_s=40),
        _ev("FortiSIEM", "Failed Login", "vpn-gw.bosl.lc", offset_s=45),
        _ev("FortiSIEM", "Failed Login", "vpn-gw.bosl.lc", offset_s=48),
        # ...then lateral movement on same host -> active_intrusion CRITICAL
        _ev("Darktrace", "Lateral Movement", "vpn-gw.bosl.lc", offset_s=60),

        # 3) ATM physical tamper: edge unauth access + ATM offline, same branch
        _ev("Raspberry AI", "Unauthorized Access", "atm-edge-12", branch="BR-CASTRIES", offset_s=10),
        _ev("ATM Platform", "ATM Offline",         "atm-12",      branch="BR-CASTRIES", offset_s=70),

        # 4) standalone: DMARC failure
        _ev("Sendmarc", "DMARC Failure", "bankofstlucia.lc", offset_s=15),

        # 5) Agent 4 point-metric anomalies (no correlation rule needed)
        _ev("SolarWinds", "High CPU", "db01.bosl.lc", offset_s=12, attrs={"cpu": "96"}),
        _ev("FortiSIEM", "Port Scan", "dmz-fw.bosl.lc", offset_s=18),
    ]

    for ev in stream:
        print(f"\n>>> ingest: {ev.source} / {ev.event_type} / {ev.asset}")
        handle_event(ev)

    # --- Agent 5 (Jira) + Agent 6 (Reporting) rollup over everything emitted ---
    from sinks.jira_agent import jira
    from agents.reporting import reporter

    print("\n" + "=" * 70 + "\nAGENT 5 — JIRA TICKETS\n" + "=" * 70)
    for inc_id, rec in jira._store.items():
        print(f"  {rec['key']:<10} sev={rec['severity'].value:<8} {inc_id}")

    print("\n" + "=" * 70 + "\nAGENT 6 — DAILY REPORT\n" + "=" * 70)
    print(reporter.report("daily").to_json())
