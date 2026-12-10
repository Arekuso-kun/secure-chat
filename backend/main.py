"""API-ul aplicației de mesagerie securizată pentru SASI."""

from asyncio import Semaphore, to_thread
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .auth import AuthService
from .auth_routes import router as auth_router
from .config import Settings
from .database import Base, open_database
from .research_jobs import ResearchJobs, router as research_jobs_router
from .research_routes import router as research_router
from .security import RateLimiter, configured_https_host, require_https_host
from .websocket import ChatHub, router as chat_router


def create_app(settings: Settings = Settings()) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = open_database(settings.database)
        jobs = ResearchJobs(settings.research_results)
        try:
            Base.metadata.create_all(engine)
            app.state.auth = AuthService(engine, settings.session_seconds)
            if settings.lab_user is not None and not app.state.auth.user_exists(settings.lab_user):
                raise RuntimeError("Contul autorizat pentru pagina Experimente trebuie înregistrat înainte de pornire.")
            if settings.lab_user is not None:
                await to_thread(jobs.restore)
            app.state.chat = ChatHub(app.state.auth)
            app.state.limiter = RateLimiter(settings.rate_window)
            app.state.password_slots = Semaphore(2)
            app.state.research_jobs = jobs
            yield
        finally:
            try:
                await jobs.close()
            finally:
                engine.dispose()

    app = FastAPI(title="SASI · Mesagerie securizată", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"], www_redirect=False)
    app.include_router(auth_router)
    app.include_router(chat_router)
    app.include_router(research_router)
    app.include_router(research_jobs_router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
            f"connect-src 'self' wss://{configured_https_host(request)}"
        )
        if request.url.path.startswith(("/api/auth/", "/api/research/")) or request.url.path == "/api/users":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    assets = settings.frontend_dist / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="frontend-assets")

    @app.get("/", include_in_schema=False)
    @app.get("/login", include_in_schema=False)
    @app.get("/register", include_in_schema=False)
    @app.get("/chat", include_in_schema=False)
    @app.get("/research", include_in_schema=False)
    def frontend(request: Request) -> FileResponse:
        require_https_host(request)
        index = settings.frontend_dist / "index.html"
        if not index.is_file():
            raise HTTPException(503, "Interfața nu este compilată. Rulează npm run build în frontend.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
