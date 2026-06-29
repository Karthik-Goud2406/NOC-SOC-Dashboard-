"""
Orchestrator. The pipeline, in order:

  Kafka event
     -> classify        (deterministic: domain + severity)
     -> enrich          (CMDB/asset/runbook + Loki context window)
     -> correlate       (deterministic sliding-window rules; early warning)
     -> summarize       (Gemini fast)
     -> RCA             (Gemini deep)
     -> remediation     (Gemini deep, advisory)
     -> Incident JSON   -> sinks (print/ticket/notify/grafana/kafka)

Run:  python -m orchestrator           (live, needs Kafka+Loki+GCP)
      python -m orchestrator --demo    (offline demo, mock Gemini, synthetic events)
"""
from __future__ import annotations

import logging
import sys
import uuid

from config import settings
from schemas import RawEvent, EnrichedEvent, Incident, Domain
from taxonomy import classify
import enrichment
from agents.correlation import Correlator, CorrelationGroup
from agents.anomaly import AnomalyDetector
from agents import reasoning
from schemas import AnomalySignal
from sinks.outputs import emit
from connectors import kafka_producer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("orchestrator")

_correlator = Correlator()
_detector = AnomalyDetector()


def _context_block(group: CorrelationGroup) -> str:
    """Flatten a correlation group into the text the LLM agents reason over."""
    lines = []
    if group.is_correlated:
        lines.append(f"CORRELATED INCIDENT (rule: {group.rule.name})")
    else:
        lines.append("STANDALONE EVENT")
    for e in group.events:
        r = e.raw
        lines.append(
            f"\n- source={r.source} type={r.event_type} asset={r.asset} "
            f"severity={e.severity.value} time={r.timestamp.isoformat()}\n"
            f"  message: {r.message}\n"
            f"  cmdb: {e.context.cmdb}\n"
            f"  asset: {e.context.asset_info}\n"
            f"  runbooks: {e.context.runbook_refs}"
        )
        if e.context.recent_logs:
            ctx = "\n    ".join(e.context.recent_logs[:25])
            lines.append(f"  recent_logs (Loki):\n    {ctx}")
    return "\n".join(lines)


def _build_incident(group: CorrelationGroup, block: str,
                    anomaly: AnomalySignal | None = None) -> Incident:
    summary = reasoning.summarize_event(block)
    rca = reasoning.run_rca(block)
    remediation = reasoning.run_remediation(block, rca)

    sources = sorted({e.raw.source for e in group.events})
    assets = sorted({e.raw.asset for e in group.events if e.raw.asset})
    # Type = correlated incident's dominant domain (or the single event's domain).
    dtype = group.events[0].domain if not group.is_correlated else _dominant_domain(group)

    return Incident(
        incident_id=f"INC-{uuid.uuid4().hex[:10]}",
        type=dtype,
        sources=sources,
        severity=group.severity,
        title=summary.title,
        summary=summary.summary,
        # Agent 4 fires an early warning even when correlation hasn't yet.
        early_warning=group.early_warning or anomaly is not None,
        correlated_event_ids=[e.raw.event_id for e in group.events],
        affected_assets=assets,
        rca=rca,
        remediation=remediation,
        anomaly=anomaly,
        requires_human_signoff=settings.require_human_signoff,
    )


def _dominant_domain(group: CorrelationGroup) -> Domain:
    # Security/ATM/physical outrank network when correlated.
    priority = [Domain.SECURITY, Domain.PHYSICAL, Domain.ATM,
                Domain.VULNERABILITY, Domain.BRAND_FRAUD,
                Domain.EMAIL_SECURITY, Domain.NETWORK]
    present = {e.domain for e in group.events}
    for d in priority:
        if d in present:
            return d
    return group.events[0].domain


def handle_event(ev: RawEvent) -> Incident:
    """Pipeline entrypoint. Passed to the Kafka consumer as the callback."""
    domain, severity = classify(ev)
    enriched = EnrichedEvent(raw=ev, domain=domain, severity=severity, context=enrichment.enrich(ev))
    anomaly = _detector.observe(enriched)          # Agent 4: early-warning signal
    group = _correlator.add(enriched)
    incident = _build_incident(group, _context_block(group), anomaly)
    emit(incident)
    try:
        kafka_producer.publish_incident(incident)
    except Exception as e:
        log.warning("could not publish incident to kafka: %s", e)
    return incident


def main() -> None:
    if "--demo" in sys.argv:
        from demo import run_demo
        run_demo(handle_event)
        return
    from connectors.kafka_consumer import run_consumer
    run_consumer(handle_event)


if __name__ == "__main__":
    main()
