"""
Configuration management for VectorHunt AI platform.
Handles environment variables, security settings, and application configuration.
"""

import os
import json
import sqlite3
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DatabaseConfig:
    """Database configuration settings."""
    db_type: str = "sqlite"  # sqlite or postgresql
    host: str = "localhost"
    port: int = 5432
    name: str = "vectorhunt"
    user: str = "vectorhunt_user"
    password: str = ""
    path: str = "vectorhunt.db"  # SQLite database path
    ssl_mode: str = "prefer"
    pool_size: int = 10
    max_overflow: int = 20


@dataclass
class SecurityConfig:
    """Security-related configuration."""
    api_key_length: int = 32
    session_timeout: int = 3600  # 1 hour
    max_login_attempts: int = 5
    password_min_length: int = 12
    require_2fa: bool = True
    audit_log_retention_days: int = 90
    encryption_key: Optional[str] = None


@dataclass
class AIConfig:
    """AI and LLM configuration."""
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    gemini_api_key: Optional[str] = None
    local_llama_url: Optional[str] = "http://10.71.61.180:11434"
    local_llama_model: Optional[str] = "mistral:latest"
    model_name: str = "gpt-4"
    max_tokens: int = 4096
    temperature: float = 0.1
    timeout: int = 30
    retry_attempts: int = 3


@dataclass
class ExternalAPIConfig:
    """External API service configuration."""
    securitytrails_api_key: Optional[str] = "BrvBbJ_ecd1NrMiLSwzJnn4kyklHoUK7"
    leakix_api_key: Optional[str] = "srAiX3DjDOmiIF14HlRfuMw0qRQOxochx0Ig8CeYzhyGqQF0"
    shodan_api_key: Optional[str] = None
    virustotal_api_key: Optional[str] = None
    censys_api_id: Optional[str] = None
    censys_api_secret: Optional[str] = None
    hunter_api_key: Optional[str] = None
    binaryedge_api_key: Optional[str] = None


@dataclass
class DistributedConfig:
    """Distributed computing configuration."""
    enabled: bool = False
    broker_url: str = "redis://localhost:6379/0"
    result_backend: str = "redis://localhost:6379/0"
    worker_concurrency: int = 4
    task_timeout: int = 3600
    max_retries: int = 3


@dataclass
class StreamingConfig:
    """Real-time streaming configuration."""
    enabled: bool = True
    websocket_host: str = "localhost"
    websocket_port: int = 8081
    buffer_size: int = 1000
    cleanup_interval: int = 300


@dataclass
class IntegrationConfig:
    """External integration configuration."""
    siem: List[Dict[str, Any]] = field(default_factory=list)
    ticketing: List[Dict[str, Any]] = field(default_factory=list)
    slack_webhook: Optional[str] = None
    teams_webhook: Optional[str] = None


@dataclass
class ScanConfig:
    """Vulnerability scanning configuration."""
    max_concurrent_scans: int = 5
    scan_timeout: int = 3600  # 1 hour
    nmap_timing: str = "T4"
    nuclei_rate_limit: int = 150
    max_target_hosts: int = 1000
    enable_aggressive_scans: bool = False


@dataclass
class ReportConfig:
    """Report generation configuration."""
    output_formats: list = field(default_factory=lambda: ["json", "html", "pdf"])
    template_dir: str = "templates"
    max_report_size_mb: int = 100
    include_screenshots: bool = True
    anonymize_data: bool = False


class Config:
    """Main configuration class for VectorHunt AI."""
    
    def __init__(self, config_file: Optional[str] = None):
        self.config_file = config_file or os.getenv("VECTORHUNT_CONFIG", "config.json")
        self.base_dir = Path(__file__).parent.parent
        
        # Initialize configuration sections
        self.database = DatabaseConfig()
        self.security = SecurityConfig()
        self.ai = AIConfig()
        self.external_api = ExternalAPIConfig()
        self.scan = ScanConfig()
        self.report = ReportConfig()
        self.distributed = DistributedConfig()
        self.streaming = StreamingConfig()
        self.integrations = IntegrationConfig()
        
        # Application settings
        self.debug = os.getenv("DEBUG", "false").lower() == "true"
        self.log_level = os.getenv("LOG_LEVEL", "INFO")
        self.host = os.getenv("HOST", "0.0.0.0")
        self.port = int(os.getenv("PORT", "8080"))
        self.workers = int(os.getenv("WORKERS", "4"))
        
        # Load configuration
        self._load_config()
        self._validate_config()
    
    def _load_config(self) -> None:
        """Load configuration from file and environment variables."""
        # Load from file if exists
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    file_config = json.load(f)
                self._apply_config(file_config)
            except Exception as e:
                print(f"Warning: Could not load config file {self.config_file}: {e}")
        
        # Override with environment variables
        self._load_env_vars()
        
        # Set database type from environment
        if os.getenv("DB_TYPE"):
            self.database.db_type = os.getenv("DB_TYPE")
        if os.getenv("DB_PATH"):
            self.database.path = os.getenv("DB_PATH")
    
    def _load_env_vars(self) -> None:
        """Load configuration from environment variables."""
        # Database
        if os.getenv("DB_HOST"):
            self.database.host = os.getenv("DB_HOST")
        if os.getenv("DB_PORT"):
            self.database.port = int(os.getenv("DB_PORT"))
        if os.getenv("DB_NAME"):
            self.database.name = os.getenv("DB_NAME")
        if os.getenv("DB_USER"):
            self.database.user = os.getenv("DB_USER")
        if os.getenv("DB_PASSWORD"):
            self.database.password = os.getenv("DB_PASSWORD")
        
        # AI
        if os.getenv("OPENAI_API_KEY"):
            self.ai.openai_api_key = os.getenv("OPENAI_API_KEY")
        if os.getenv("ANTHROPIC_API_KEY"):
            self.ai.anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        if os.getenv("GEMINI_API_KEY"):
            self.ai.gemini_api_key = os.getenv("GEMINI_API_KEY")
        if os.getenv("LOCAL_LLAMA_URL"):
            self.ai.local_llama_url = os.getenv("LOCAL_LLAMA_URL")
        if os.getenv("LOCAL_LLAMA_MODEL"):
            self.ai.local_llama_model = os.getenv("LOCAL_LLAMA_MODEL")
        if os.getenv("AI_MODEL"):
            self.ai.model_name = os.getenv("AI_MODEL")

        # External APIs
        if os.getenv("SECURITYTRAILS_API_KEY"):
            self.external_api.securitytrails_api_key = os.getenv("SECURITYTRAILS_API_KEY")
        if os.getenv("LEAKIX_API_KEY"):
            self.external_api.leakix_api_key = os.getenv("LEAKIX_API_KEY")
        if os.getenv("SHODAN_API_KEY"):
            self.external_api.shodan_api_key = os.getenv("SHODAN_API_KEY")
        if os.getenv("VIRUSTOTAL_API_KEY"):
            self.external_api.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY")
        if os.getenv("CENSYS_API_ID"):
            self.external_api.censys_api_id = os.getenv("CENSYS_API_ID")
        if os.getenv("CENSYS_API_SECRET"):
            self.external_api.censys_api_secret = os.getenv("CENSYS_API_SECRET")
        if os.getenv("HUNTER_API_KEY"):
            self.external_api.hunter_api_key = os.getenv("HUNTER_API_KEY")
        if os.getenv("BINARYEDGE_API_KEY"):
            self.external_api.binaryedge_api_key = os.getenv("BINARYEDGE_API_KEY")
        
        # Security
        if os.getenv("ENCRYPTION_KEY"):
            self.security.encryption_key = os.getenv("ENCRYPTION_KEY")
        
        # Distributed
        if os.getenv("CELERY_BROKER_URL"):
            self.distributed.broker_url = os.getenv("CELERY_BROKER_URL")
        if os.getenv("CELERY_RESULT_BACKEND"):
            self.distributed.result_backend = os.getenv("CELERY_RESULT_BACKEND")
        
        # Streaming
        if os.getenv("WEBSOCKET_HOST"):
            self.streaming.websocket_host = os.getenv("WEBSOCKET_HOST")
        if os.getenv("WEBSOCKET_PORT"):
            self.streaming.websocket_port = int(os.getenv("WEBSOCKET_PORT"))
    
    def _apply_config(self, config_dict: Dict[str, Any]) -> None:
        """Apply configuration from dictionary."""
        for section_name, section_config in config_dict.items():
            if hasattr(self, section_name):
                section = getattr(self, section_name)
                for key, value in section_config.items():
                    if hasattr(section, key):
                        setattr(section, key, value)
    
    def _validate_config(self) -> None:
        """Validate configuration settings."""
        errors = []
        
        # Validate required AI keys
        if not self.ai.openai_api_key and not self.ai.anthropic_api_key and not self.ai.gemini_api_key:
            errors.append("At least one AI API key (OpenAI, Anthropic, or Gemini) is required")
        
        # Validate database settings
        if not self.database.password and self.database.host != "localhost":
            errors.append("Database password is required for remote connections")
        
        # Validate security settings
        if not self.security.encryption_key:
            errors.append("Encryption key is required for secure operations")
        
        if errors:
            raise ValueError(f"Configuration validation failed: {'; '.join(errors)}")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "database": self.database.__dict__,
            "security": {k: v for k, v in self.security.__dict__.items()
                        if k not in ["password", "encryption_key"]},
            "ai": {k: v for k, v in self.ai.__dict__.items()
                  if "key" not in k.lower()},
            "external_api": {k: v for k, v in self.external_api.__dict__.items()
                           if "key" not in k.lower() and "secret" not in k.lower()},
            "scan": self.scan.__dict__,
            "report": self.report.__dict__,
            "debug": self.debug,
            "log_level": self.log_level,
            "host": self.host,
            "port": self.port,
            "workers": self.workers
        }
    
    def save_config(self, file_path: Optional[str] = None) -> None:
        """Save current configuration to file."""
        file_path = file_path or self.config_file
        config_dict = self.to_dict()
        
        with open(file_path, 'w') as f:
            json.dump(config_dict, f, indent=2)
    
    @property
    def database_url(self) -> str:
        """Get database connection URL."""
        if self.database.db_type == "sqlite":
            return f"sqlite:///{self.database.path}"
        else:
            return (f"postgresql://{self.database.user}:{self.database.password}"
                    f"@{self.database.host}:{self.database.port}/{self.database.name}")
    
    @property
    def is_production(self) -> bool:
        """Check if running in production mode."""
        return os.getenv("ENVIRONMENT", "development").lower() == "production"


# Global configuration instance
config = Config()