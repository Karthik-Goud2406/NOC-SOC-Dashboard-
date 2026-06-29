"""
Central configuration. Everything is env-overridable so the same code runs
locally (docker-compose Kafka/Loki) and on GCP (Agent Engine + managed Kafka).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

# Load .env (next to this file, and cwd) BEFORE the dataclass defaults read os.getenv.
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
    load_dotenv()  # also pick up a .env in the current working directory
except ImportError:
    pass


def _csv(env: str, default: str) -> list[str]:
    return [x.strip() for x in os.getenv(env, default).split(",") if x.strip()]


@dataclass(frozen=True)
class KafkaConfig:
    bootstrap_servers: str = os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")
    # One raw-event topic, partitioned by source. Sources land normalized events here.
    events_topic: str = os.getenv("KAFKA_EVENTS_TOPIC", "noc.events")
    # Enriched incidents get published back for Grafana/downstream consumers.
    incidents_topic: str = os.getenv("KAFKA_INCIDENTS_TOPIC", "noc.incidents")
    group_id: str = os.getenv("KAFKA_GROUP_ID", "noc-soc-agent-mesh")
    # earliest = replay from start on first run; latest = only new events.
    auto_offset_reset: str = os.getenv("KAFKA_OFFSET_RESET", "latest")
    # SASL/SSL for managed Kafka (Confluent Cloud / MSK). Empty = PLAINTEXT local.
    security_protocol: str = os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")
    sasl_mechanism: str = os.getenv("KAFKA_SASL_MECHANISM", "")
    sasl_username: str = os.getenv("KAFKA_SASL_USERNAME", "")
    sasl_password: str = os.getenv("KAFKA_SASL_PASSWORD", "")


@dataclass(frozen=True)
class LokiConfig:
    base_url: str = os.getenv("LOKI_URL", "http://localhost:3100")
    # Multi-tenant Loki sends this as the X-Scope-OrgID header (per-tenant isolation).
    tenant_id: str = os.getenv("LOKI_TENANT", "bosl")
    username: str = os.getenv("LOKI_USER", "")
    password: str = os.getenv("LOKI_PASSWORD", "")
    timeout_s: int = int(os.getenv("LOKI_TIMEOUT", "15"))
    # How far back to pull context logs around an event.
    context_window_minutes: int = int(os.getenv("LOKI_CONTEXT_MIN", "15"))
    context_line_limit: int = int(os.getenv("LOKI_CONTEXT_LIMIT", "200"))
    # Which labels identify an asset, tried in order. Different shippers label
    # differently: Promtail/syslog -> host; this deployment -> device_id.
    asset_labels: tuple = tuple(_csv("LOKI_ASSET_LABELS", "device_id,host,hostname,instance"))
    # Extra matcher AND-ed into the asset selector so context = actual EVENT logs,
    # not metric time-series. `source=~".+"` excludes metric streams (no source label).
    context_label_filter: str = os.getenv("LOKI_CONTEXT_FILTER", 'source=~".+"')
    # Broad selector used by the free-text fallback (must match SOME label that is
    # always present). Excludes ai-agent so the agents never read their OWN output
    # back as "context" (avoids a feedback loop); excludes metric streams too.
    broad_selector: str = os.getenv("LOKI_BROAD_SELECTOR", '{source=~".+", source!="ai-agent"}')
    # --- AI write-back: agents push their output to a dedicated Loki stream so
    # Grafana can visualize it. Label value used as `source` on the AI streams.
    ai_source_label: str = os.getenv("LOKI_AI_SOURCE", "ai-agent")
    push_enabled: bool = os.getenv("LOKI_PUSH_ENABLED", "true").lower() == "true"


@dataclass(frozen=True)
class GeminiConfig:
    use_vertex: bool = os.getenv("GOOGLE_GENAI_USE_VERTEXAI", "true").lower() == "true"
    project: str = os.getenv("GCP_PROJECT", "")
    location: str = os.getenv("GCP_LOCATION", "asia-south1")  # DPDP residency
    # High-volume cheap tier for triage/correlation; deep tier for RCA/remediation.
    # Swap to gemini-3.5-flash / gemini-3.1-pro as you re-baseline.
    fast_model: str = os.getenv("GEMINI_FAST_MODEL", "gemini-3.1-flash")
    deep_model: str = os.getenv("GEMINI_DEEP_MODEL", "gemini-3.1-pro")
    temperature: float = float(os.getenv("GEMINI_TEMPERATURE", "0.1"))


@dataclass(frozen=True)
class ClaudeConfig:
    # Anthropic Claude. Either a direct API key, or Claude-on-Vertex (in-region,
    # DPDP residency). Fast tier = triage/summary; deep tier = RCA/remediation.
    api_key: str = os.getenv("ANTHROPIC_API_KEY", "")
    use_vertex: bool = os.getenv("CLAUDE_USE_VERTEX", "false").lower() == "true"
    project: str = os.getenv("GCP_PROJECT", "")
    region: str = os.getenv("CLAUDE_VERTEX_REGION", os.getenv("GCP_LOCATION", "asia-south1"))
    fast_model: str = os.getenv("CLAUDE_FAST_MODEL", "claude-haiku-4-5-20251001")
    deep_model: str = os.getenv("CLAUDE_DEEP_MODEL", "claude-opus-4-8")
    max_tokens: int = int(os.getenv("CLAUDE_MAX_TOKENS", "1024"))
    temperature: float = float(os.getenv("CLAUDE_TEMPERATURE", "0.1"))


@dataclass(frozen=True)
class OpenAIConfig:
    # OpenAI. Structured Outputs (json_schema, strict) guarantee typed objects.
    # Fast tier = high-volume summary/triage; deep tier = RCA/remediation reasoning.
    api_key: str = os.getenv("OPENAI_API_KEY", "")
    base_url: str = os.getenv("OPENAI_BASE_URL", "")     # set for Azure/proxy gateways
    fast_model: str = os.getenv("OPENAI_FAST_MODEL", "gpt-4o-mini")
    deep_model: str = os.getenv("OPENAI_DEEP_MODEL", "gpt-4.1")
    temperature: float = float(os.getenv("OPENAI_TEMPERATURE", "0.1"))
    # Reasoning models (o3/o4-mini/...) ignore temperature; set this for them.
    reasoning_effort: str = os.getenv("OPENAI_REASONING_EFFORT", "medium")


@dataclass(frozen=True)
class CorrelationConfig:
    # Sliding window the correlator holds events in memory before flushing.
    window_minutes: int = int(os.getenv("CORR_WINDOW_MIN", "30"))
    max_buffer: int = int(os.getenv("CORR_MAX_BUFFER", "5000"))


@dataclass(frozen=True)
class AnomalyConfig:
    # Agent 4 thresholds. Deterministic early-warning detection over a sliding
    # window — statistical, never the LLM. All env-overridable per environment.
    window_seconds: int = int(os.getenv("ANOMALY_WINDOW_S", "300"))
    failed_login_threshold: int = int(os.getenv("ANOMALY_LOGIN_FAILS", "5"))
    event_rate_threshold: int = int(os.getenv("ANOMALY_EVENT_RATE", "20"))
    cpu_threshold_pct: float = float(os.getenv("ANOMALY_CPU_PCT", "90"))
    traffic_threshold_mbps: float = float(os.getenv("ANOMALY_TRAFFIC_MBPS", "900"))
    distinct_ports_threshold: int = int(os.getenv("ANOMALY_PORTS", "10"))


@dataclass(frozen=True)
class JiraConfig:
    # Agent 5. Empty url -> in-memory simulation (no broker/creds needed for dev).
    url: str = os.getenv("JIRA_URL", "")
    user: str = os.getenv("JIRA_USER", "")
    token: str = os.getenv("JIRA_TOKEN", "")
    project: str = os.getenv("JIRA_PROJECT", "NOC")


@dataclass(frozen=True)
class Settings:
    kafka: KafkaConfig = field(default_factory=KafkaConfig)
    loki: LokiConfig = field(default_factory=LokiConfig)
    gemini: GeminiConfig = field(default_factory=GeminiConfig)
    claude: ClaudeConfig = field(default_factory=ClaudeConfig)
    openai: OpenAIConfig = field(default_factory=OpenAIConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    anomaly: AnomalyConfig = field(default_factory=AnomalyConfig)
    jira: JiraConfig = field(default_factory=JiraConfig)
    # Which LLM backend the reasoning agents use: "openai" | "claude" | "gemini".
    llm_provider: str = os.getenv("LLM_PROVIDER", "openai")
    # Bank context: nothing auto-executes. Remediation is advisory until signed off.
    require_human_signoff: bool = os.getenv("REQUIRE_HUMAN_SIGNOFF", "true").lower() == "true"


settings = Settings()
