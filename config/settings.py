from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://silmaril:silmaril@postgres:5432/silmaril"
    REDIS_URL: str = "redis://redis:6379"
    SECRET_KEY: str = "dev-secret-key"
    GOOGLE_SAFE_BROWSING_KEY: str = ""
    SHODAN_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""

    class Config:
        env_file = ".env"


settings = Settings()
