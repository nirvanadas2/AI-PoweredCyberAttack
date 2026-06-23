import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    APP_NAME: str = "Cybersecurity Log Analyzer"
    DEBUG: bool = True
    PORT: int = 8000
    HOST: str = "0.0.0.0"

    # Database URL: defaults to a local SQLite database for zero-config startup.
    # Can be overridden in .env to a PostgreSQL URL (e.g., postgresql://user:pass@localhost:5432/dbname)
    DATABASE_URL: str = "sqlite:///./cybersecurity_logs.db"

    # Ollama settings
    OLLAMA_API_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"

    # Tell Pydantic settings to read from .env if present
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

# Instantiate settings to be imported across the application
settings = Settings()
