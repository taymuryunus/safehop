SafeHop

A Security-Focused URL and QR Code Analysis Platform

SafeHop is a security research project focused on URL risk assessment, HTTP redirect-chain inspection, and SSRF-aware outbound network protections.

The project combines a browser-based analysis interface with a Python backend to identify suspicious URL characteristics, inspect redirect behavior, and apply defensive network validation techniques.

Live Demo: https://taymuryunus.github.io/safehop/

Project Repository: https://github.com/taymuryunus/safehop/

---

Project Overview

SafeHop aims to make URL security analysis more transparent and accessible by combining heuristic detection with server-side network inspection.

Its primary focus areas are:

- URL structure and risk analysis.
- Suspicious domain and brand impersonation detection.
- HTTP redirect-chain inspection.
- SSRF-aware destination validation.
- DNS rebinding mitigation through IP-pinned connections.
- QR code destination analysis.
- Security testing and defensive engineering.

SafeHop is currently an actively developed prototype and research project.

Core Features

1. URL Risk Analysis

- Heuristic risk scoring from 0 to 100.
- Low, Medium, and High risk classification.
- Suspicious TLD detection.
- IP-based URL identification.
- URL shortener detection.
- Punycode and lookalike domain analysis.
- Potential brand impersonation detection.
- URL structure and component inspection.

2. Redirect Chain Inspection

- HTTP redirect tracking.
- Redirect-chain visualization.
- Domain transition analysis.
- Excessive redirect detection.
- Configurable redirect limits.
- Request timeout controls.

3. SSRF-Aware Network Protection

SafeHop incorporates defensive outbound networking mechanisms designed to reduce SSRF and DNS rebinding risks.

- URL scheme and destination validation.
- Private, loopback, link-local, and non-public IP address rejection.
- DNS resolution and address validation.
- IP-pinned outbound connections.
- Destination revalidation during redirect processing.
- Controlled redirect handling.
- Bounded outbound request behavior.

4. QR Code Analysis

- QR image upload.
- Browser-based QR scanning where supported.
- Camera-based scanning with user permission.
- URL extraction and risk analysis.
- Backend-assisted QR image processing.

5. Browser-Based Interface

- Single URL analysis.
- Bulk URL analysis for up to 25 entries.
- Visual risk score presentation.
- URL anatomy inspection.
- Risk signal breakdown.
- Local scan history.
- JSON report export.
- Optional backend API configuration.

---

System Architecture

SafeHop consists of two main components.

Browser Frontend

A lightweight interface built with HTML, CSS, and vanilla JavaScript. It supports local heuristic analysis and optional communication with the backend API.

Python Backend

An asynchronous ASGI application responsible for URL validation, redirect inspection, outbound connection protections, QR image processing, and risk assessment.

Analysis Workflow

              User Input
                  |
                  v
           Browser Interface
                  |
          +-------+-------+
          |               |
          v               v
     Local Analysis   Backend API
                          |
                          v
                    URL Validation
                          |
                          v
                    DNS Resolution
                          |
                          v
                 Destination Validation
                          |
                          v
                 Pinned HTTP Connection
                          |
                          v
                 Redirect Inspection
                          |
                          v
                    Risk Engine
                          |
                          v
                  Structured Report

---

Technology Stack

Component| Technology
Backend Framework| Starlette
ASGI Server| Uvicorn
HTTP Client| HTTPX
HTTP Transport| httpcore
Async Networking| AnyIO
Image Processing| Pillow
Domain Extraction| tldextract
Frontend| HTML, CSS, JavaScript
Testing| Python unittest
Development Environment| Termux / Android and GitHub Actions

---

API Endpoints

Health Check

GET /health

Returns the backend service status.

URL Analysis

POST /scan/url
Content-Type: application/json

Example request:

{
  "url": "https://example.com"
}

The endpoint validates the destination, inspects the redirect chain, and returns a structured risk assessment.

QR Image Analysis

POST /scan/qr
Content-Type: multipart/form-data

Accepts an image through the "file" field.

QR dependency note: Server-side QR decoding requires the optional "pyzbar" Python package and the system-level "zbar" library. These are not included in the default requirements.

Browser-based camera scanning depends on browser support for "BarcodeDetector".

---

Installation and Development

Requirements

- Python 3.12 or later
- pip
- Git

Clone the Repository

git clone https://github.com/taymuryunus/safehop.git
cd safehop

Create a Virtual Environment

python -m venv .venv
source .venv/bin/activate

Install Dependencies

python -m pip install -r requirements.txt

Configure Environment

cp .env.example .env

Available configuration variables:

Variable| Default| Description
"APP_NAME"| "SafeHop"| Application name
"APP_ENV"| "development"| Runtime environment
"REQUEST_TIMEOUT_SECONDS"| "8.0"| Outbound request timeout
"MAX_REDIRECTS"| "10"| Maximum redirect count
"MAX_QR_FILE_BYTES"| "5242880"| Maximum QR upload size
"SAFE_BROWSING_API_KEY"| Empty| Reserved configuration; integration not implemented
"URLHAUS_ENABLED"| "true"| Reserved configuration; integration not implemented

Never commit ".env" files or secrets to version control.

Run the Backend

uvicorn app.main:app --host 127.0.0.1 --port 8000

For deployment, configure the runtime environment appropriately, including:

APP_ENV=production

The frontend is hosted separately through GitHub Pages. Backend functionality requires a separately deployed API endpoint configured through the frontend's API Settings section.

---

Testing

Run the test suite:

python -m unittest discover -s tests -v

The test suite includes coverage for:

- Risk engine behavior.
- URL classification.
- SSRF destination validation.
- DNS rebinding scenarios.
- Mixed DNS records.
- IP normalization and URL edge cases.
- Pinned network connections.
- Redirect handling.
- API behavior.

---

Security Considerations and Limitations

SafeHop is a security research and portfolio prototype, not a guarantee that a URL is safe.

- Risk assessment is heuristic-based and cannot establish that a destination is harmless.
- Domain categories and brand detection rely on static knowledge and are not exhaustive.
- Google Safe Browsing and URLhaus integrations are not implemented.
- The API does not currently provide built-in authentication or rate limiting.
- The backend requires separate deployment and appropriate access controls.
- Server-side QR decoding requires optional dependencies.
- Camera scanning depends on browser capabilities and user permissions.
- Production use requires further security review, monitoring, and operational hardening.

A low risk score should never be treated as proof of trustworthiness.

---

Project Status

Status: Active Development

SafeHop is being developed with an emphasis on defensive network engineering, transparent heuristic analysis, redirect inspection, and practical security testing.

The project prioritizes security-oriented architecture, measurable testing, and clearly documented limitations.

---

Copyright and Licensing

Copyright © 2026 SafeHop. All rights reserved.

SafeHop is currently a proprietary software project under active development.

No license is granted to use, copy, modify, distribute, sublicense, or commercially exploit this software without prior written permission from the copyright holder.

Commercial licensing, partnership, and authorized usage arrangements may be considered separately.

The public repository serves as a project showcase and technical portfolio. Public visibility does not grant permission to reuse or commercially exploit the source code.

For licensing and commercial inquiries:

Contact: taymuryunus2@gmail.com
