from io import BytesIO
from PIL import Image, UnidentifiedImageError

from app.config import get_settings


class QRDecodeError(Exception):
    """QR görseli okunamadığında veya doğrulanamadığında fırlatılır."""


def extract_url_from_qr_bytes(raw_bytes: bytes) -> str:
    settings = get_settings()

    if not raw_bytes:
        raise QRDecodeError("Boş dosya gönderildi.")

    if len(raw_bytes) > settings.max_qr_file_bytes:
        max_mb = settings.max_qr_file_bytes / (1024 * 1024)
        raise QRDecodeError(f"Dosya boyutu sınırını ({max_mb:.1f} MB) aşıyor.")

    try:
        with Image.open(BytesIO(raw_bytes)) as img:
            img.verify()
    except UnidentifiedImageError as exc:
        raise QRDecodeError("Geçerli bir görsel dosyası değil.") from exc

    # Opsiyonel pyzbar desteği (kuruluysa QR içeriğini çözer)
    try:
        from pyzbar.pyzbar import decode as decode_qr  # type: ignore
    except ImportError as exc:
        raise QRDecodeError(
            "QR kod çözümleme için 'pyzbar' ve sistemde 'zbar' kütüphanesi gerekli."
        ) from exc

    with Image.open(BytesIO(raw_bytes)) as img:
        decoded = decode_qr(img.convert("RGB"))

    if not decoded:
        raise QRDecodeError("Görselde okunabilir bir QR kod bulunamadı.")

    payload = decoded[0].data.decode("utf-8", errors="replace").strip()
    if not payload.startswith(("http://", "https://")):
        raise QRDecodeError(f"QR içeriği HTTP/HTTPS bağlantısı değil: {payload}")

    return payload
