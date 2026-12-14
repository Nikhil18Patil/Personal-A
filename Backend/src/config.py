from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Google OAuth
    google_client_id: str
    google_client_secret: str
    google_redirect_uri: str = "http://localhost:8000/auth/google/callback"
    # Only identity scopes now. Drive/Gmail scopes get added later, per plugin.
    google_scopes: str = "openid email profile"

    # Our own session tokens
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 * 24 * 7  # 7 days

    # Fernet key used to encrypt Google tokens at rest
    token_encryption_key: str

    database_url: str = "sqlite:///./app.db"
    frontend_url: str = "http://localhost:8000/"
    cookie_secure: bool = False  # set True in production (HTTPS)

    # Optional: only if the frontend runs on its own port. Comma-separated origins.
    cors_origins: str = ""

    # Agent / MCP
    groq_api_key: str | None = None
    agent_model: str = "openai/gpt-oss-120b"
    google_cloud_project: str | None = None  # only needed for a "quota project" 403


@lru_cache
def get_settings() -> Settings:
    return Settings()