from fastapi import FastAPI
import uvicorn
from pydantic import BaseModel
from .config import Settings
from .scanner import GDPRScanner
from .logger import audit

class ScanRequest(BaseModel):
    text: str

def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="GDPR Scanner API (Enterprise)", version="1.1.0")
    scanner = GDPRScanner(settings=settings)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/scan/text")
    def scan_text(req: ScanRequest):
        findings = scanner.scan_text(req.text, "api_text")
        audit('api_scan_text', findings=len(findings))
        return {"findings": findings}
    return app

def run_api(settings: Settings):
    app = create_app(settings)
    uvicorn.run(app, host=settings.app.listen_host, port=settings.app.api_port)

