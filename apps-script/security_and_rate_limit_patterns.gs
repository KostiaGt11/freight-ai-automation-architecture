/**
 * Extracted Security & Rate-Limit Utility Patterns for Google Apps Script Web Apps.
 *
 * Domain-agnostic building blocks extracted from a production Make.com + Gemini
 * automation backend (turnkey business spreadsheet builders intentionally omitted):
 *   1. Constant-time shared-secret webhook verification (verifyAppSecret_)
 *   2. SSRF-safe public HTTP(S) URL validator (isSafePublicHttpUrl_)
 *   3. Spreadsheet formula-injection sanitizer (sanitizeCellText_)
 *   4. Magic-byte image MIME validator (detectSafeImageMime_)
 *   5. Chunked rate-limit pacing with 429/5xx retry & deadline guard (fetchBatchWithRateLimit_)
 *   6. Gemini Vision structured-JSON compliance filter pattern (runVisionComplianceFilter_)
 */

/**
 * Verifies a request payload against APPS_SCRIPT_SECRET stored in Script Properties.
 * Uses constant-time comparison to reduce timing side-channel risk.
 */
function verifyAppSecret_(payload) {
  let expected = "";
  try {
    expected = String(PropertiesService.getScriptProperties().getProperty("APPS_SCRIPT_SECRET") || "").trim();
  } catch (e) {
    Logger.log("Failed to read APPS_SCRIPT_SECRET: " + e);
    return false;
  }
  if (!expected) return false; // Fail closed in production
  const provided = payload && payload.app_secret ? String(payload.app_secret).trim() : "";
  if (!provided || provided.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ provided.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Neutralizes spreadsheet formula injection (CSV/XLSX injection) when writing
 * untrusted LLM or user text into Google Sheets / Excel cells.
 */
function sanitizeCellText_(val) {
  if (val === null || val === undefined) return "";
  const s = String(val);
  if (!s) return "";
  const first = s.charAt(0);
  const trimmed = s.replace(/^[\s]+/, "");
  const trimmedFirst = trimmed ? trimmed.charAt(0) : "";
  if (
    first === "=" || first === "+" || first === "-" || first === "@" ||
    first === "\t" || first === "\r" || first === "\n" ||
    trimmedFirst === "=" || trimmedFirst === "+" || trimmedFirst === "-" || trimmedFirst === "@"
  ) {
    return "'" + s;
  }
  return s;
}

/**
 * SSRF guard for server-side URL fetches.
 * Allows only public HTTP/HTTPS hostnames on ports 80/443 and blocks localhost,
 * RFC1918 private networks, link-local metadata IPs, CGNAT, and raw IPv6/hex/octal IPs.
 */
function isSafePublicHttpUrl_(urlStr) {
  const s = String(urlStr || "").trim();
  const m = /^https?:\/\/([^\/?#]+)(?:[\/?#]|$)/i.exec(s);
  if (!m) return false;
  let host = m[1].toLowerCase();
  if (host.indexOf("@") !== -1) return false;
  if (host.charAt(0) === "[") return false; // Block raw IPv6 literals

  const portM = /:(\d+)$/.exec(host);
  if (portM) {
    const port = portM[1];
    if (port !== "80" && port !== "443") return false;
    host = host.replace(/:\d+$/, "");
  }
  if (!host || host === "localhost" || host === "metadata.google.internal" || /\.(?:local|internal|localhost)$/i.test(host)) {
    return false;
  }
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) return false;

  const labels = host.split(".");
  if (labels.every(lbl => /^(?:0x[0-9a-f]+|\d+)$/i.test(lbl))) {
    if (labels.length !== 4) return false;
    if (labels.some(lbl => /^0x/i.test(lbl) || /^0\d+/.test(lbl))) return false;
  }

  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const a = Number(ipv4[1]), b = Number(ipv4[2]), c = Number(ipv4[3]), d = Number(ipv4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a >= 224) return false;
  }
  return host.indexOf(".") !== -1;
}

/**
 * Validates downloaded image bytes by magic header instead of trusting Content-Type.
 */
function detectSafeImageMime_(bytes, maxBytes) {
  const limit = (maxBytes && maxBytes > 0) ? maxBytes : (2 * 1024 * 1024);
  if (!bytes || bytes.length <= 100 || bytes.length > limit) return null;
  const b0 = bytes[0] & 0xFF, b1 = bytes[1] & 0xFF, b2 = bytes[2] & 0xFF, b3 = bytes[3] & 0xFF;
  if (b0 === 0xFF && b1 === 0xD8) return "image/jpeg";
  if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4E && b3 === 0x47) return "image/png";
  if (b0 === 0x47 && b1 === 0x49 && b2 === 0x46) return "image/gif";
  if (b0 === 0x42 && b1 === 0x4D) return "image/bmp";
  return null;
}

/**
 * Paced batch fetcher using UrlFetchApp.fetchAll with chunking, 429/5xx retry rounds,
 * and an explicit execution deadline guard (Apps Script has a 6-minute hard limit).
 */
function fetchBatchWithRateLimit_(requests, options) {
  const chunkSize = (options && options.chunkSize) || 20;
  const sleepMs = (options && options.sleepMs) || 1150;
  const maxRetries = (options && options.maxRetries) || 2;
  const deadlineMs = (options && options.deadlineMs) || (Date.now() + 145000);

  const results = new Array(requests.length).fill(null);
  let pending = requests.map((req, idx) => ({ req: req, idx: idx }));

  for (let round = 0; round <= maxRetries && pending.length > 0; round++) {
    if (Date.now() > deadlineMs) break;
    const nextPending = [];

    for (let i = 0; i < pending.length; i += chunkSize) {
      if (Date.now() > deadlineMs) break;
      const chunk = pending.slice(i, i + chunkSize);
      const responses = UrlFetchApp.fetchAll(chunk.map(item => item.req));

      for (let j = 0; j < responses.length; j++) {
        const res = responses[j];
        const code = res.getResponseCode();
        if (code === 429 || code >= 500) {
          nextPending.push(chunk[j]);
        } else {
          results[chunk[j].idx] = res;
        }
      }
      if (i + chunkSize < pending.length) {
        Utilities.sleep(sleepMs);
      }
    }

    pending = nextPending;
    if (pending.length > 0 && round < maxRetries) {
      Utilities.sleep(sleepMs * (round + 1));
    }
  }
  return results;
}

/**
 * Pattern for running a Gemini Vision structured-JSON compliance check on candidate images.
 * Enforces responseMimeType="application/json" and an explicit output schema.
 */
function runVisionComplianceFilter_(imageDataUrl, instructionPrompt, geminiApiKey, modelName) {
  if (!geminiApiKey || !imageDataUrl) return null;
  const match = /^data:(image\/[a-z]+);base64,(.+)$/i.exec(imageDataUrl);
  if (!match) return null;

  const model = modelName || "gemini-flash-latest";
  const url = "https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent";
  const body = {
    contents: [{
      parts: [
        { text: instructionPrompt },
        { inlineData: { mimeType: match[1], data: match[2] } }
      ]
    }],
    generationConfig: {
      responseMimeType: "application/json",
      responseSchema: {
        type: "OBJECT",
        required: ["approved", "category", "reason"],
        properties: {
          approved: { type: "BOOLEAN" },
          category: { type: "STRING", enum: ["product_clean", "product_branded", "document_screenshot", "noise"] },
          reason: { type: "STRING" }
        }
      }
    }
  };

  const res = UrlFetchApp.fetch(url, {
    method: "post",
    contentType: "application/json",
    headers: { "x-goog-api-key": geminiApiKey },
    payload: JSON.stringify(body),
    muteHttpExceptions: true
  });
  if (res.getResponseCode() !== 200) return null;
  const parsed = JSON.parse(res.getContentText());
  const text = parsed && parsed.candidates && parsed.candidates[0] &&
    parsed.candidates[0].content && parsed.candidates[0].content.parts &&
    parsed.candidates[0].content.parts[0] && parsed.candidates[0].content.parts[0].text;
  return text ? JSON.parse(text) : null;
}
