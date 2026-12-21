const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rb.gy","rebrand.ly"]);
const RISKY_TLDS = [".tk",".ml",".ga",".cf",".gq",".zip",".mov",".top",".xyz",".click",".support"];
const BRAND_DOMAINS = {
  "edevlet": ["turkiye.gov.tr"],
  "e-devlet": ["turkiye.gov.tr"],
  "ziraat": ["ziraatbank.com.tr"],
  "garanti": ["garantibbva.com.tr"],
  "akbank": ["akbank.com"],
  "yapikredi": ["yapikredi.com.tr"],
  "isbank": ["isbank.com.tr"],
  "paypal": ["paypal.com"],
  "apple": ["apple.com"],
  "google": ["google.com"],
  "microsoft": ["microsoft.com"],
  "binance": ["binance.com"]
};
const HISTORY_KEY = "safehop_history_v3";
const API_KEY = "safehop_api_base";

let lastReport = null;
let qrStream = null;
let qrScanTimer = null;
let lastScannedPayload = "";
let lastScannedAt = 0;

function stopQrCamera() {
  if (qrScanTimer) {
    clearInterval(qrScanTimer);
    qrScanTimer = null;
  }
  if (qrStream) {
    qrStream.getTracks().forEach(t => t.stop());
    qrStream = null;
  }
  const video = document.getElementById("qrVideo");
  if (video) video.srcObject = null;
  const stage = document.getElementById("cameraStage");
  if (stage) stage.classList.add("hidden");
  const startBtn = document.getElementById("startCamBtn");
  const stopBtn = document.getElementById("stopCamBtn");
  if (startBtn) startBtn.classList.remove("hidden");
  if (stopBtn) stopBtn.classList.add("hidden");
}

function setActiveTab(tabId) {
  if (tabId !== "qrTab") stopQrCamera();
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tabId));
  ["urlTab","bulkTab","qrTab","historyTab","settingsTab"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", id !== tabId);
  });
}

document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
});

document.addEventListener("keydown", e => {
  if (e.key === "/" && document.activeElement && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "TEXTAREA") {
    e.preventDefault();
    document.getElementById("urlInput").focus();
  }
});

document.querySelectorAll("[data-sample]").forEach(btn => {
  btn.addEventListener("click", () => {
    document.getElementById("urlInput").value = btn.dataset.sample;
    analyzeUrl(btn.dataset.sample);
  });
});

function getApiBase() { return (localStorage.getItem(API_KEY) || "").trim().replace(/\/+$/, ""); }

function updateApiPill(online, label) {
  document.getElementById("apiDot").classList.toggle("online", online);
  document.getElementById("apiText").textContent = label;
}

async function checkApiHealth(base) {
  if (!base) { updateApiPill(false, "Yerel Heuristik Mod"); return false; }
  try {
    const res = await fetch(`${base}/health`);
    if (!res.ok) throw new Error();
    const reqId = res.headers.get("x-request-id");
    updateApiPill(true, reqId ? `Canlı API (${reqId.slice(0, 8)})` : "Canlı API Bağlı");
    return true;
  } catch {
    updateApiPill(false, "API Erişilemedi");
    return false;
  }
}

document.getElementById("apiInput").value = getApiBase();
if (getApiBase()) checkApiHealth(getApiBase());

document.getElementById("saveApiBtn").addEventListener("click", async () => {
  const val = document.getElementById("apiInput").value.trim().replace(/\/+$/, "");
  localStorage.setItem(API_KEY, val);
  await checkApiHealth(val);
});

document.getElementById("clearApiBtn").addEventListener("click", () => {
  localStorage.removeItem(API_KEY);
  document.getElementById("apiInput").value = "";
  updateApiPill(false, "Yerel Heuristik Mod");
});

function setGauge(score, level) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const arc = document.getElementById("gaugeArc");
  const totalLen = 220;
  arc.style.strokeDashoffset = String(totalLen - (totalLen * clamped) / 100);
  arc.style.stroke = level === "high" ? "var(--high)" : level === "medium" ? "var(--med)" : "var(--low)";
  document.getElementById("gaugeVal").textContent = `${clamped}`;
}

function renderAnatomy(rawUrl) {
  const el = document.getElementById("anatomyBox");
  try {
    const u = new URL(rawUrl);
    const parts = [
      ["scheme", u.protocol.replace(":", "")],
      ["host", u.hostname],
      ["port", u.port || (u.protocol === "https:" ? "443" : "80")],
      ["path", u.pathname || "/"],
      ["query", u.search ? `${u.searchParams.size} param` : "yok"]
    ];
    el.innerHTML = parts.map(([k, v]) => `<span class="chip"><b>${k}</b>${v}</span>`).join("");
  } catch {
    el.innerHTML = `<span class="chip"><b>parse</b>geçersiz URL</span>`;
  }
}

function detectBrandImpersonation(host) {
  const normalizedHost = host.toLowerCase().replace(/^\.+|\.+$/g, "");
  const labels = normalizedHost.split(".");

  for (const [brand, officialDomains] of Object.entries(BRAND_DOMAINS)) {
    if (!labels.some(label => label === brand || label.startsWith(brand + "-"))) {
      continue;
    }

    const isOfficial = officialDomains.some(domain =>
      normalizedHost === domain || normalizedHost.endsWith("." + domain)
    );

    if (!isOfficial) return brand;
  }

  return null;
}

function heuristicScan(rawUrl) {
  const signals = [];
  let score = 0;
  const add = (code, label, points, detail) => { score += points; signals.push({ code, label, points, detail }); };

  let parsed;
  try { parsed = new URL(rawUrl); } catch {
    return {
      input_url: rawUrl, final_url: rawUrl, redirect_count: 0, hops: [],
      risk_score: 90, risk_level: "high",
      signals: [{ code: "INVALID_URL", label: "Geçersiz URL", points: 90, detail: "Standart URL formatında değil." }]
    };
  }

  const host = (parsed.hostname || "").toLowerCase();
  if (parsed.protocol !== "https:") add("NO_HTTPS", "HTTPS Yok", 20, "Bağlantı şifrelenmemiş.");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("IP_HOST", "IP Adresi", 30, "Alan adı yerine IP kullanılmış.");
  if (SHORTENERS.has(host)) add("SHORTENER", "Kısaltıcı", 15, "Hedef adres gizlenmiş olabilir.");
  if (RISKY_TLDS.some(t => host.endsWith(t))) add("RISKY_TLD", "Riskli TLD", 18, "Yüksek riskli üst alan adı.");
  if (host.includes("xn--")) add("PUNYCODE", "Punycode Alan Adı", 22, "Homograf saldırısı ihtimali.");
  if (rawUrl.includes("@")) add("AT_SYMBOL", "@ İşareti", 30, "Kullanıcı bilgisi maskelemesi.");
  const impersonatedBrand = detectBrandImpersonation(host);
  if (impersonatedBrand) {
    add("BRAND_SPOOF", "Marka Taklidi", 20, `Şüpheli alan adında ${impersonatedBrand} markası kullanılıyor.`);
  }

  score = Math.min(score, 100);
  const level = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
  return { input_url: rawUrl, final_url: rawUrl, redirect_count: 0, hops: [], risk_score: score, risk_level: level, signals };
}

function loadHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); } catch { return []; }
}

function updateKpis() {
  const list = loadHistory();
  document.getElementById("kpiTotal").textContent = String(list.length);
  document.getElementById("kpiHigh").textContent = String(list.filter(x => x.level === "high").length);
  const avg = list.length ? Math.round(list.reduce((a, b) => a + (Number(b.score) || 0), 0) / list.length) : 0;
  document.getElementById("kpiAvg").textContent = String(avg);
}

function saveHistory(url, score, level) {
  const next = [
    { url, score, level, ts: new Date().toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) },
    ...loadHistory().filter(x => x.url !== url)
  ].slice(0, 20);
  localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
  renderHistory();
}

function renderHistory() {
  const list = loadHistory();
  document.getElementById("histCount").textContent = String(list.length);
  updateKpis();
  const el = document.getElementById("historyList");
  if (!list.length) { el.innerHTML = "Henüz kayıt yok."; return; }
  el.innerHTML = list.map(i => `
    <div class="history-item">
      <div><div class="mono">${i.url}</div><div class="muted">${i.ts}</div></div>
      <div style="display:flex;gap:8px;align-items:center;">
        <span class="badge ${i.level}">${i.score}</span>
        <button class="secondary" type="button" data-rescan="${i.url}">Tara</button>
      </div>
    </div>
  `).join("");
  el.querySelectorAll("[data-rescan]").forEach(b => b.addEventListener("click", () => {
    document.getElementById("urlInput").value = b.dataset.rescan;
    setActiveTab("urlTab");
    analyzeUrl(b.dataset.rescan);
  }));
}

document.getElementById("clearHistoryBtn").addEventListener("click", () => {
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
});

function renderReport(report, mode, reqId = "") {
  lastReport = { ...report, mode, request_id: reqId || null, scanned_at: new Date().toISOString() };
  document.getElementById("resultCard").classList.remove("hidden");

  const badge = document.getElementById("riskBadge");
  badge.className = `badge ${report.risk_level}`;
  badge.textContent = report.risk_level === "high" ? "Yüksek Risk" : report.risk_level === "medium" ? "Orta Risk" : "Düşük Risk";

  setGauge(report.risk_score, report.risk_level);
  const target = report.final_url || report.input_url;
  document.getElementById("resultUrl").textContent = target;
  document.getElementById("resultMode").textContent = reqId ? `${mode} · req:${reqId.slice(0, 8)}` : mode;
  renderAnatomy(target);

  const topSignal = report.signals && report.signals[0] ? report.signals[0].label : "belirgin anomali yok";
  document.getElementById("summaryBox").textContent =
    `SafeHop Özeti: ${target} için risk puanı ${report.risk_score}/100 (${report.risk_level.toUpperCase()}), yönlendirme sayısı ${report.redirect_count || 0}, öne çıkan bulgu: ${topSignal}.`;

  const sigEl = document.getElementById("signalsList");
  if (!report.signals || !report.signals.length) {
    sigEl.innerHTML = `<div class="signal-item"><div><strong>Temiz</strong><div class="muted">Risk sinyali bulunmadı.</div></div><span class="signal-pts">0</span></div>`;
  } else {
    sigEl.innerHTML = report.signals.map(s => `
      <div class="signal-item">
        <div>
          <strong>${s.label}</strong>
          <div class="muted">${s.detail}</div>
          <div class="signal-bar"><i style="width:${Math.min(100, s.points * 3)}%"></i></div>
        </div>
        <span class="signal-pts ${s.points >= 25 ? "high" : ""}">+${s.points}</span>
      </div>
    `).join("");
  }

  const hopsSec = document.getElementById("hopsSection");
  if (report.hops && report.hops.length) {
    hopsSec.classList.remove("hidden");
    document.getElementById("hopsList").innerHTML = report.hops.map(h => `
      <div class="hop-step"><span class="badge low">#${h.step}</span><span>${h.url}</span><span class="muted">${h.status_code || ""}</span></div>
    `).join("");
  } else {
    hopsSec.classList.add("hidden");
  }

  saveHistory(report.input_url, report.risk_score, report.risk_level);
}

async function analyzeUrl(rawUrl) {
  const url = (rawUrl || "").trim();
  if (!url) return;
  const apiBase = getApiBase();
  if (apiBase) {
    try {
      const res = await fetch(`${apiBase}/scan/url`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      renderReport(json, `Canlı API (${apiBase})`, res.headers.get("x-request-id") || "");
      return;
    } catch (err) {
      renderReport(heuristicScan(url), `API hatası (${err.message}) — yerel mod`);
      return;
    }
  }
  renderReport(heuristicScan(url), "Yerel Heuristik Mod");
}

document.getElementById("analyzeBtn").addEventListener("click", () => analyzeUrl(document.getElementById("urlInput").value));
document.getElementById("urlInput").addEventListener("keydown", e => {
  if (e.key === "Enter") analyzeUrl(document.getElementById("urlInput").value);
});

document.getElementById("bulkSampleBtn").addEventListener("click", () => {
  document.getElementById("bulkInput").value = [
    "https://example.com",
    "https://bit.ly/turkiye-giris",
    "http://xn--e-devlt-6qb.tk/login@192.0.2.1/verify",
    "https://docs.github.com/pages"
  ].join("\n");
});

document.getElementById("bulkAnalyzeBtn").addEventListener("click", () => {
  const lines = document.getElementById("bulkInput").value
    .split(/\r?\n/).map(s => s.trim()).filter(Boolean).slice(0, 25);
  if (!lines.length) return;
  const rows = lines.map(url => {
    const r = heuristicScan(url);
    const top = r.signals && r.signals[0] ? r.signals[0].label : "Temiz";
    saveHistory(r.input_url, r.risk_score, r.risk_level);
    return `<tr>
      <td class="mono">${url}</td>
      <td><strong>${r.risk_score}</strong></td>
      <td><span class="badge ${r.risk_level}">${r.risk_level}</span></td>
      <td>${top}</td>
    </tr>`;
  });
  document.getElementById("bulkTableBody").innerHTML = rows.join("");
  document.getElementById("bulkTableWrap").classList.remove("hidden");
});

const dropzone = document.getElementById("dropzone");
const qrFileInput = document.getElementById("qrFileInput");
dropzone.addEventListener("click", () => qrFileInput.click());
qrFileInput.addEventListener("change", async () => {
  const file = qrFileInput.files[0];
  if (!file) return;
  const fb = document.getElementById("qrFeedback");
  fb.textContent = `"${file.name}" analiz ediliyor...`;
  const apiBase = getApiBase();
  if (apiBase) {
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch(`${apiBase}/scan/qr`, { method: "POST", body: fd });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      fb.textContent = `QR çözüldü: ${json.input_url}`;
      renderReport(json, "Canlı API QR", res.headers.get("x-request-id") || "");
      return;
    } catch (err) {
      fb.textContent = `API QR başarısız (${err.message}).`;
    }
  }
  if ("BarcodeDetector" in window) {
    const bmp = await createImageBitmap(file);
    const det = new BarcodeDetector({ formats: ["qr_code"] });
    const res = await det.detect(bmp);
    if (res.length) {
      fb.textContent = `Yerel QR: ${res[0].rawValue}`;
      renderReport(heuristicScan(res[0].rawValue), "Yerel QR + Heuristik");
      return;
    }
  }
  fb.textContent = "QR okunamadı; canlı API bağlamayı deneyin.";
});

async function handleDecodedQr(rawValue) {
  const value = (rawValue || "").trim();
  if (!value) return;
  const now = Date.now();
  if (value === lastScannedPayload && now - lastScannedAt < 3500) return;
  lastScannedPayload = value;
  lastScannedAt = now;

  const fb = document.getElementById("qrFeedback");
  fb.textContent = `Kamera QR okudu: ${value}`;
  stopQrCamera();

  if (/^https?:\/\//i.test(value)) {
    document.getElementById("urlInput").value = value;
    await analyzeUrl(value);
  } else {
    renderReport(heuristicScan(value), "Kamera QR + Yerel Heuristik");
  }
}

document.getElementById("startCamBtn").addEventListener("click", async () => {
  const fb = document.getElementById("qrFeedback");
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    fb.textContent = "Bu tarayıcı kamera API'sini desteklemiyor.";
    return;
  }
  if (!("BarcodeDetector" in window)) {
    fb.textContent = "Bu tarayıcıda BarcodeDetector yok; QR görseli yükleyin veya canlı API kullanın.";
    return;
  }

  try {
    stopQrCamera();
    qrStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false
    });
    const video = document.getElementById("qrVideo");
    video.srcObject = qrStream;
    await video.play();

    document.getElementById("cameraStage").classList.remove("hidden");
    document.getElementById("startCamBtn").classList.add("hidden");
    document.getElementById("stopCamBtn").classList.remove("hidden");
    fb.textContent = "Kamera aktif — QR kodu çerçeveye getirin.";

    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    qrScanTimer = setInterval(async () => {
      if (!qrStream || video.readyState < 2) return;
      try {
        const codes = await detector.detect(video);
        if (codes && codes.length && codes[0].rawValue) {
          await handleDecodedQr(codes[0].rawValue);
        }
      } catch {
        // Kare okunamazsa bir sonraki tikte dene
      }
    }, 350);
  } catch (err) {
    fb.textContent = `Kamera açılamadı (${err.message || "izin reddedildi"}).`;
    stopQrCamera();
  }
});

document.getElementById("stopCamBtn").addEventListener("click", stopQrCamera);
window.addEventListener("pagehide", stopQrCamera);

document.getElementById("copySummaryBtn").addEventListener("click", async () => {
  if (!lastReport) return;
  await navigator.clipboard.writeText(document.getElementById("summaryBox").textContent);
  alert("Özet kopyalandı.");
});

document.getElementById("downloadJsonBtn").addEventListener("click", () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "safehop-report.json";
  a.click();
});

renderHistory();
