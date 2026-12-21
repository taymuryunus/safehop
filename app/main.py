from urllib.parse import urlparse

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from app.config import get_settings
from app.qr_reader import QRDecodeError, extract_url_from_qr_bytes
from app.risk_engine import evaluate_risk
from app.schemas import ScanResponse
from app.unshortener import resolve_redirect_chain
from app.url_classifier import classify_url

settings = get_settings()


async def health_check(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "app": settings.app_name})


async def scan_url(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"detail": "Geçersiz JSON gövdesi."}, status_code=400)

    input_url = str(payload.get("url", "")).strip() if isinstance(payload, dict) else ""
    parsed = urlparse(input_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return JSONResponse({"detail": "Geçerli bir http/https URL girin."}, status_code=422)

    final_url, hops, blocked_reason = await resolve_redirect_chain(input_url)
    risk_score, risk_level, signals = evaluate_risk(
        input_url=input_url,
        final_url=final_url,
        hops=hops,
        blocked_reason=blocked_reason,
    )

    response = ScanResponse(
        input_url=input_url,
        final_url=final_url,
        redirect_count=max(len(hops) - 1, 0),
        hops=hops,
        risk_score=risk_score,
        risk_level=risk_level,
        signals=signals,
        blocked_reason=blocked_reason,
        url_category=classify_url(final_url or input_url),
    )
    return JSONResponse(response.to_dict())


async def scan_qr(request: Request) -> JSONResponse:
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return JSONResponse({"detail": "'file' alanı zorunludur."}, status_code=400)

    raw_bytes = await upload.read()
    if len(raw_bytes) > settings.max_qr_file_bytes:
        return JSONResponse({"detail": "QR dosyası boyut sınırını aşıyor."}, status_code=413)

    try:
        extracted_url = extract_url_from_qr_bytes(raw_bytes)
    except QRDecodeError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)

    final_url, hops, blocked_reason = await resolve_redirect_chain(extracted_url)
    risk_score, risk_level, signals = evaluate_risk(
        input_url=extracted_url,
        final_url=final_url,
        hops=hops,
        blocked_reason=blocked_reason,
    )

    response = ScanResponse(
        input_url=extracted_url,
        final_url=final_url,
        redirect_count=max(len(hops) - 1, 0),
        hops=hops,
        risk_score=risk_score,
        risk_level=risk_level,
        signals=signals,
        blocked_reason=blocked_reason,
        url_category=classify_url(final_url or extracted_url),
    )
    return JSONResponse(response.to_dict())


middleware = [
    Middleware(
        CORSMiddleware,
        allow_origins=[
            "https://taymuryunus.github.io",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )
]

app = Starlette(
    debug=(settings.app_env == "development"),
    middleware=middleware,
    routes=[
        Route("/health", health_check, methods=["GET"]),
        Route("/scan/url", scan_url, methods=["POST"]),
        Route("/scan/qr", scan_qr, methods=["POST"]),
    ],
)
