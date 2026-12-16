import os
from typing import List, Optional

from pydantic import BaseModel, Field


class BotConfig(BaseModel):
    token: str = Field(default=os.getenv("BOT_TOKEN", ""), description="Telegram bot token")

class DatabaseConfig(BaseModel):
    url: str = Field(default=os.getenv("DATABASE_URL", "sqlite+aiosqlite:///sitedoctor.db"), description="PostgreSQL or SQLite connection URL")
    echo: bool = False

class AuditConfig(BaseModel):
    max_pages: int = 5
    max_depth: int = 3
    timeout_seconds: int = 30
    max_content_length: int = 1024 * 1024
    max_concurrency: int = 6
    port_check_opt_in: bool = Field(
        default=os.getenv("PORT_CHECK_OPT_IN", "").lower() in {"1", "true", "yes"},
        description="Explicit opt-in for standard web port reachability probes",
    )
    rdap_enabled: bool = Field(
        default=os.getenv("RDAP_ENABLED", "").lower() in {"1", "true", "yes"},
        description="Allow public RDAP lookup for domain age signals",
    )
    stale_days: int = Field(
        default=int(os.getenv("STALE_DAYS", "90")),
        description="Unchanged configuration fields older than this are flagged as stale",
    )
    deep_probe_enabled: bool = Field(
        default=os.getenv("DEEP_PROBE_ENABLED", "").lower() in {"1", "true", "yes"},
        description="Opt-in for configuration file probes and client asset secret scans",
    )
    browser_audit_enabled: bool = Field(
        default=os.getenv("BROWSER_AUDIT_ENABLED", "").lower() in {"1", "true", "yes"},
        description="Opt-in for headless browser accessibility checks",
    )
    screenshots_enabled: bool = Field(
        default=os.getenv("SCREENSHOTS_ENABLED", "").lower() in {"1", "true", "yes"},
        description="Save desktop/mobile screenshots during browser audit",
    )
    browser_timeout_seconds: int = Field(
        default=int(os.getenv("BROWSER_TIMEOUT_SECONDS", "30")),
        description="Timeout for the headless browser audit",
    )

class SecurityConfig(BaseModel):
    allowed_schemes: List[str] = ["http", "https"]
    max_redirects: int = 5

class LLMConfig(BaseModel):
    provider: str = Field(default=os.getenv("LLM_PROVIDER", "openai"), description="LLM provider: openai, gemini, groq, cosmo")
    api_key: Optional[str] = Field(default=os.getenv("LLM_API_KEY"), description="LLM API key")
    base_url: str = Field(default=os.getenv("LLM_BASE_URL", "https://api.openai.com/v1"), description="LLM base URL")
    model: str = Field(default=os.getenv("LLM_MODEL", "gpt-4o-mini"), description="LLM model")
    gemini_api_key: Optional[str] = Field(default=os.getenv("GEMINI_API_KEY"), description="Gemini API key")
    groq_api_key: Optional[str] = Field(default=os.getenv("GROQ_API_KEY"), description="Groq API key")
    cosmo_api_key: Optional[str] = Field(default=os.getenv("COSMO_API_KEY"), description="Cosmo API key")
    cosmo_api_url: str = Field(default=os.getenv("COSMO_API_URL", "https://app.cosmo.ci/api/v1/"), description="Cosmo API URL")

class AppConfig(BaseModel):
    bot: BotConfig = Field(default_factory=BotConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
