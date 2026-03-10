from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Web Security Quick Audit API"
    api_v1_prefix: str = "/api/v1"
    frontend_origin: str = "http://localhost:5173"
    request_timeout_seconds: float = 10.0
    user_agent: str = "WebSecurityQuickAudit/1.0"
    lab_only_mode: bool = False
    sensitive_paths: str = (
        "/.env,/.git/HEAD,/backup.zip,/config.php,"
        "/phpinfo.php,/server-status,/swagger-ui.html,/admin"
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def sensitive_path_list(self) -> list[str]:
        return [item.strip() for item in self.sensitive_paths.split(",") if item.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
