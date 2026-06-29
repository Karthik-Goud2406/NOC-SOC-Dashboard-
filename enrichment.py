"""
Context enrichment (deterministic). Before the LLM reasons, it gets facts:
  - CMDB        : owner, business criticality, location/branch  (your "QO CMDB")
  - asset_info  : OS, model, role, OEM                          (your "OEM / spec")
  - runbook_refs: KB / wiki links for this signature            (your "wiki/notif")
  - recent_logs : Loki context window

These are stubbed with the integration interface you plug your real systems into
(ServiceNow CMDB, ManageEngine inventory, Confluence/wiki, SNMP MIB). The shape is
what matters — swap the bodies for real API calls.
"""
from __future__ import annotations

from schemas import RawEvent, ContextBundle
from connectors.loki_client import context_for_event


def _lookup_cmdb(asset: str) -> dict[str, str]:
    # TODO: ServiceNow / your CMDB. Return owner, criticality, branch, etc.
    return {"asset": asset, "criticality": "unknown", "owner": "unassigned"}


def _lookup_asset(asset: str) -> dict[str, str]:
    # TODO: ManageEngine inventory / SNMP MIB. Return OS, model, role, OEM.
    return {"asset": asset, "os": "unknown", "role": "unknown"}


def _runbooks(source: str, event_type: str) -> list[str]:
    # TODO: map (source,event_type) -> KB/wiki article URLs.
    return [f"kb://runbooks/{source}/{event_type.replace(' ', '_')}".lower()]


def enrich(ev: RawEvent) -> ContextBundle:
    asset = ev.asset or ev.attributes.get("host", "")
    return ContextBundle(
        cmdb=_lookup_cmdb(asset),
        asset_info=_lookup_asset(asset),
        runbook_refs=_runbooks(ev.source, ev.event_type),
        recent_logs=context_for_event(ev),   # <- the Loki read
    )
