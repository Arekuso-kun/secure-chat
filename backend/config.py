"""Configurarea locală a serverului și a autentificării."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database: Path = Path("securechat-web.sqlite3")
    frontend_dist: Path = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    https_port: int = 8443
    session_seconds: int = 8 * 60 * 60
    rate_window: int = 60
    login_ip_limit: int = 15
    login_account_limit: int = 5
    register_ip_limit: int = 5
    lab_user: str | None = None
    research_results: Path = Path(__file__).resolve().parents[1] / "research" / "results"

    def can_view_research(self, username: str) -> bool:
        return username == self.lab_user
