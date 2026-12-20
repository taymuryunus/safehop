# SafeHop

QR kodlar ve bağlantılar için modüler risk analizi ve yönlendirme zinciri (`hops`) inceleme aracı.

- **Web Paneli (GitHub Pages):** [https://taymuryunus.github.io/safehop/](https://taymuryunus.github.io/safehop/)
- **Backend:** Starlette (ASGI) + Uvicorn + HTTPX + Pillow (`dataclass` tabanlı şemalar)
- **Termux Notu:** Python 3.14 / Android ortamında `pydantic-core` derlemesini atlamak için `python-pillow` sistem paketi ve `--system-site-packages` sanal ortamı kullanılır.

## Uç Noktalar
- `GET /health` — Servis durumu
- `POST /scan/url` — `{"url": "..."}` için yönlendirme takibi ve risk puanı
- `POST /scan/qr` — `multipart/form-data` (`file`) ile QR çözme ve risk analizi

## Testler
```bash
python -m unittest discover -s tests -v
```
