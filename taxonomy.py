"""
Deterministic layer. Per your dual probabilistic/deterministic conviction:
classification (domain/severity) and correlation rules are CODE, never the LLM.
The LLM only writes summaries, RCA narrative and remediation suggestions.

Built directly from your source/event table.
"""
from __future__ import annotations

from schemas import Domain, Severity, RawEvent

# (source, event_type) -> (domain, base_severity)
TAXONOMY: dict[tuple[str, str], tuple[Domain, Severity]] = {
    ("SolarWinds", "Node Down"):           (Domain.NETWORK,       Severity.CRITICAL),
    ("SolarWinds", "Interface Flap"):      (Domain.NETWORK,       Severity.WARNING),
    ("FortiSIEM", "Failed Login"):         (Domain.SECURITY,      Severity.WARNING),
    ("Darktrace", "Lateral Movement"):     (Domain.SECURITY,      Severity.CRITICAL),
    ("Tenable", "Critical CVE"):           (Domain.VULNERABILITY, Severity.HIGH),
    ("ATM Platform", "ATM Offline"):       (Domain.ATM,           Severity.CRITICAL),
    ("Raspberry AI", "Amber LED"):         (Domain.PHYSICAL,      Severity.WARNING),
    ("Raspberry AI", "Unauthorized Access"): (Domain.PHYSICAL,    Severity.CRITICAL),
    ("ZeroFox", "Fraud Domain"):           (Domain.BRAND_FRAUD,   Severity.HIGH),
    ("Sendmarc", "DMARC Failure"):         (Domain.EMAIL_SECURITY, Severity.MEDIUM),
}


# Fallbacks for events that don't match the static (source, event_type) table —
# e.g. real Kafka feeds where the source system already stamped severity/category.
_SEV_MAP = {
    "critical": Severity.CRITICAL, "crit": Severity.CRITICAL,
    "high": Severity.HIGH, "major": Severity.HIGH,
    "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM,
    "warning": Severity.WARNING, "warn": Severity.WARNING, "minor": Severity.WARNING,
    "info": Severity.INFO, "informational": Severity.INFO,
}
_DOM_MAP = {
    "network": Domain.NETWORK, "security": Domain.SECURITY,
    "vulnerability": Domain.VULNERABILITY, "atm": Domain.ATM,
    "physical": Domain.PHYSICAL, "brand": Domain.BRAND_FRAUD,
    "email": Domain.EMAIL_SECURITY, "email_security": Domain.EMAIL_SECURITY,
}


def classify(ev: RawEvent) -> tuple[Domain, Severity]:
    # The source system's own severity (if present) is authoritative — a device
    # that says "critical" outranks a generic taxonomy default. Domain comes from
    # the static table, else the event's category, else unknown.
    src_sev = _SEV_MAP.get(ev.attributes.get("severity", "").lower())
    hit = TAXONOMY.get((ev.source, ev.event_type))
    if hit:
        dom, tax_sev = hit
        return dom, (src_sev or tax_sev)
    dom = _DOM_MAP.get(ev.attributes.get("category", "").lower(), Domain.UNKNOWN)
    return dom, (src_sev or Severity.INFO)


# Domain -> the team a recommendation escalates to (deterministic; used by the
# recommendation AI stream / Grafana "Escalation Team" column).
ESCALATION: dict[Domain, str] = {
    Domain.NETWORK:        "Network Team",
    Domain.SECURITY:       "SOC / Security Team",
    Domain.EMAIL_SECURITY: "SOC / Security Team",
    Domain.VULNERABILITY:  "Vulnerability Management",
    Domain.ATM:            "ATM Operations",
    Domain.PHYSICAL:       "Branch Security",
    Domain.BRAND_FRAUD:    "Fraud / Brand Protection",
    Domain.UNKNOWN:        "NOC On-Call",
}


def escalation_team(domain: Domain) -> str:
    return ESCALATION.get(domain, "NOC On-Call")


# --- Correlation rules --------------------------------------------------------
# Each rule: a set of (source, event_type) signatures that, when seen together on
# a related asset inside the time window, are escalated into one incident.
# `key_fn` decides what "related" means (same host, same branch, same domain...).

def _host(ev: RawEvent) -> str:
    return ev.asset.split(".")[0].lower() if ev.asset else ""

def _branch(ev: RawEvent) -> str:
    return ev.attributes.get("branch", "")


class CorrelationRule:
    def __init__(self, name, signatures, key_fn, window_min, severity, early_warning=False):
        self.name = name
        self.signatures = set(signatures)         # {(source, event_type), ...}
        self.key_fn = key_fn
        self.window_min = window_min
        self.severity = severity
        self.early_warning = early_warning


RULES: list[CorrelationRule] = [
    CorrelationRule(
        name="network_outage",
        signatures=[("SolarWinds", "Interface Flap"), ("SolarWinds", "Node Down")],
        key_fn=_host, window_min=10, severity=Severity.CRITICAL,
    ),
    CorrelationRule(
        # Brute force: many failed logins same source host -> escalate.
        name="brute_force_attempt",
        signatures=[("FortiSIEM", "Failed Login")],
        key_fn=_host, window_min=10, severity=Severity.HIGH, early_warning=True,
    ),
    CorrelationRule(
        # Active intrusion: auth failures followed by lateral movement.
        name="active_intrusion",
        signatures=[("FortiSIEM", "Failed Login"), ("Darktrace", "Lateral Movement")],
        key_fn=_host, window_min=30, severity=Severity.CRITICAL,
    ),
    CorrelationRule(
        # Exploited vuln: known CVE on the asset Darktrace flags moving laterally.
        name="exploited_vulnerability",
        signatures=[("Tenable", "Critical CVE"), ("Darktrace", "Lateral Movement")],
        key_fn=_host, window_min=1440, severity=Severity.CRITICAL,
    ),
    CorrelationRule(
        # ATM down because its branch network link dropped (not the ATM itself).
        name="atm_outage_network",
        signatures=[("ATM Platform", "ATM Offline"), ("SolarWinds", "Node Down")],
        key_fn=_branch, window_min=15, severity=Severity.CRITICAL,
    ),
    CorrelationRule(
        # Physical tamper: edge sensor unauthorized access + ATM going dark.
        name="atm_physical_tamper",
        signatures=[("Raspberry AI", "Unauthorized Access"), ("ATM Platform", "ATM Offline")],
        key_fn=_branch, window_min=15, severity=Severity.CRITICAL,
    ),
    CorrelationRule(
        # Phishing campaign: spoof domain registered + DMARC failures observed.
        name="phishing_campaign",
        signatures=[("ZeroFox", "Fraud Domain"), ("Sendmarc", "DMARC Failure")],
        key_fn=lambda ev: "brand", window_min=720, severity=Severity.HIGH, early_warning=True,
    ),
]
