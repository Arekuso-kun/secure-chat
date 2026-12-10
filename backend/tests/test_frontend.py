from starlette.testclient import TestClient

from backend.config import Settings
from backend.main import create_app


def test_spa_routes_serve_build_assets_without_intercepting_api(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text('<script type="module" src="/assets/index.js"></script>', encoding="utf-8")
    (dist / "assets" / "index.js").write_text("export {}", encoding="utf-8")
    settings = Settings(database=tmp_path / "test.sqlite3", frontend_dist=dist)

    with TestClient(create_app(settings), base_url="https://localhost:8443") as client:
        for route in ("/", "/login", "/register", "/chat", "/research"):
            response = client.get(route)
            assert response.status_code == 200 and "/assets/index.js" in response.text
            assert "connect-src 'self' wss://localhost:8443" in response.headers["content-security-policy"]
            assert response.headers["cache-control"] == "no-cache"
        assert client.get("/assets/index.js").text == "export {}"
        assert client.get("/assets/absent.js").status_code == 404
        assert client.get("/api/health").json() == {"status": "ok"}
        assert client.get("/api/absent").status_code == 404
        assert client.get("/ws/absent").status_code == 404


def test_missing_build_leaves_health_route_available(tmp_path):
    settings = Settings(database=tmp_path / "test.sqlite3", frontend_dist=tmp_path / "missing")
    with TestClient(create_app(settings), base_url="https://localhost:8443") as client:
        assert client.get("/").status_code == 503
        assert client.get("/api/health").status_code == 200
