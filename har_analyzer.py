#!/usr/bin/env python3
"""
har_analyzer.py: privacy and security analysis of browser HAR captures.

Built for the INSE 6120 age-verification project. Point it at a HAR export
and it reports:
  - where traffic went (first, third and fourth parties, plus CDN/edge)
  - who loaded whom (load chain from the browser's initiator data)
  - what data left the browser (bodies and query strings, tagged by type)
  - which vendor SDKs and ML models were loaded
  - how identifiers flow (cookie values in bodies, IDs reaching third parties,
    Referer leaks)
  - cookies, security headers, JWTs, failures, polling and duplicate downloads

Standard library only (Python 3.8+). Optional: `pip install tldextract`
for exact registrable-domain matching (otherwise a built-in heuristic is used).

USAGE
  python3 har_analyzer.py capture.har
  python3 har_analyzer.py capture.har --first-party go.cam
  python3 har_analyzer.py capture.har -f withpersona.com -f persona-cdn.example
  python3 har_analyzer.py a.har b.har --md report.md --csv requests.csv --json summary.json
  python3 har_analyzer.py capture.har --timeline --redact

HOW TO CAPTURE A GOOD HAR (Chrome)
  1. DevTools > Network. Tick "Preserve log" (and "Disable cache" for a clean run).
  2. Run the whole verification flow, then right-click the request list >
     "Save all as HAR (with content)".
  3. Recent Chrome versions strip cookies and auth headers from HAR exports by
     default. To keep them, enable "Allow to generate HAR with sensitive data"
     in DevTools Settings > Preferences > Network, then use the "with
     sensitive data" export. The script warns you when cookies look stripped.
  Firefox: Network panel > gear icon > "Save All As HAR".

NOTES
  - Vendor labels come from a built-in lookup table (KNOWN_DOMAINS). Unknown
    third-party hosts are listed as "unknown" so you can check them by hand.
  - Party "order": 1st = the site/provider you pass with --first-party,
    3rd = loaded by a 1st-party page, 4th = loaded by a 3rd party.
  - Sizes are network transfer sizes where the HAR provides them (Chrome),
    otherwise body sizes.
"""

import argparse
import base64
import csv
import json
import re
import sys
import textwrap
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timezone
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

VERSION = "1.0"

try:  # optional, more exact eTLD+1
    import tldextract  # type: ignore

    _TLD = tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # pragma: no cover
    _TLD = None

# --------------------------------------------------------------------------
# Lookup tables
# --------------------------------------------------------------------------

# (domain suffix, label, organisation, category). Most specific suffix wins.
KNOWN_DOMAINS = [
    # Google
    ("google-analytics.com", "Google Analytics", "Google", "analytics"),
    ("analytics.google.com", "Google Analytics", "Google", "analytics"),
    ("googletagmanager.com", "Google Tag Manager", "Google", "tag manager"),
    ("doubleclick.net", "Google Ads (DoubleClick)", "Google", "advertising"),
    ("googlesyndication.com", "Google AdSense", "Google", "advertising"),
    ("googleadservices.com", "Google Ads", "Google", "advertising"),
    ("fonts.googleapis.com", "Google Fonts", "Google", "fonts"),
    ("fonts.gstatic.com", "Google Fonts", "Google", "fonts"),
    ("maps.googleapis.com", "Google Maps API", "Google", "maps"),
    ("maps.gstatic.com", "Google Maps", "Google", "maps"),
    ("storage.googleapis.com", "Google Cloud Storage", "Google", "cloud storage"),
    ("recaptcha.net", "Google reCAPTCHA", "Google", "bot check"),
    ("googleapis.com", "Google APIs", "Google", "api"),
    ("gstatic.com", "Google static content", "Google", "cdn"),
    ("google.com", "Google", "Google", "google services"),
    ("youtube.com", "YouTube", "Google", "media"),
    # Meta, Microsoft, X, ByteDance
    ("facebook.net", "Meta Pixel / SDK", "Meta", "advertising"),
    ("facebook.com", "Facebook", "Meta", "social/advertising"),
    ("instagram.com", "Instagram", "Meta", "social"),
    ("clarity.ms", "Microsoft Clarity", "Microsoft", "session replay"),
    ("bing.com", "Microsoft Bing / UET", "Microsoft", "advertising"),
    ("licdn.com", "LinkedIn", "Microsoft", "social/advertising"),
    ("linkedin.com", "LinkedIn", "Microsoft", "social/advertising"),
    ("azureedge.net", "Azure CDN", "Microsoft", "cdn"),
    ("azurefd.net", "Azure Front Door", "Microsoft", "cdn"),
    ("windows.net", "Microsoft Azure", "Microsoft", "cloud"),
    ("ads-twitter.com", "X (Twitter) Ads", "X", "advertising"),
    ("twitter.com", "X (Twitter)", "X", "social"),
    ("tiktok.com", "TikTok", "ByteDance", "advertising"),
    # Analytics, replay, monitoring
    ("hotjar.com", "Hotjar", "Hotjar", "session replay"),
    ("hotjar.io", "Hotjar", "Hotjar", "session replay"),
    ("segment.io", "Segment", "Twilio", "analytics"),
    ("segment.com", "Segment", "Twilio", "analytics"),
    ("mixpanel.com", "Mixpanel", "Mixpanel", "analytics"),
    ("amplitude.com", "Amplitude", "Amplitude", "analytics"),
    ("heapanalytics.com", "Heap", "Heap", "analytics"),
    ("fullstory.com", "FullStory", "FullStory", "session replay"),
    ("logrocket.io", "LogRocket", "LogRocket", "session replay"),
    ("lr-ingest.io", "LogRocket", "LogRocket", "session replay"),
    ("intercom.io", "Intercom", "Intercom", "support chat"),
    ("intercomcdn.com", "Intercom", "Intercom", "support chat"),
    ("nr-data.net", "New Relic", "New Relic", "monitoring"),
    ("newrelic.com", "New Relic", "New Relic", "monitoring"),
    ("sentry.io", "Sentry", "Sentry", "error monitoring"),
    ("sentry-cdn.com", "Sentry", "Sentry", "error monitoring"),
    ("browser-intake-datadoghq.com", "Datadog", "Datadog", "monitoring"),
    ("datadoghq.com", "Datadog", "Datadog", "monitoring"),
    ("datadoghq.eu", "Datadog", "Datadog", "monitoring"),
    ("bugsnag.com", "Bugsnag", "SmartBear", "error monitoring"),
    # Fingerprinting, bot and fraud detection
    ("openfpcdn.io", "FingerprintJS (open-source CDN)", "Fingerprint", "device fingerprinting"),
    ("fpjs.io", "Fingerprint Pro", "Fingerprint", "device fingerprinting"),
    ("fpcdn.io", "Fingerprint Pro", "Fingerprint", "device fingerprinting"),
    ("fptls.com", "Fingerprint Pro", "Fingerprint", "device fingerprinting"),
    ("challenges.cloudflare.com", "Cloudflare Turnstile", "Cloudflare", "bot check"),
    ("hcaptcha.com", "hCaptcha", "Intuition Machines", "bot check"),
    ("arkoselabs.com", "Arkose Labs", "Arkose Labs", "bot check"),
    ("datadome.co", "DataDome", "DataDome", "bot detection"),
    ("px-cdn.net", "HUMAN (PerimeterX)", "HUMAN", "bot detection"),
    ("perimeterx.net", "HUMAN (PerimeterX)", "HUMAN", "bot detection"),
    ("online-metrix.net", "ThreatMetrix", "LexisNexis", "device fingerprinting"),
    ("sardine.ai", "Sardine", "Sardine", "fraud / device intelligence"),
    ("seon.io", "SEON", "SEON", "fraud"),
    # Infrastructure / CDN
    ("nel.cloudflare.com", "Cloudflare Network Error Logging", "Cloudflare", "error reporting"),
    ("cloudflareinsights.com", "Cloudflare Web Analytics", "Cloudflare", "analytics"),
    ("cdnjs.cloudflare.com", "cdnjs", "Cloudflare", "cdn"),
    ("cloudflare.com", "Cloudflare", "Cloudflare", "infrastructure"),
    ("jsdelivr.net", "jsDelivr", "jsDelivr", "cdn"),
    ("unpkg.com", "unpkg", "unpkg", "cdn"),
    ("cloudfront.net", "Amazon CloudFront", "Amazon", "cdn"),
    ("amazonaws.com", "Amazon Web Services", "Amazon", "cloud"),
    ("akamaihd.net", "Akamai", "Akamai", "cdn"),
    ("akamaized.net", "Akamai", "Akamai", "cdn"),
    ("fastly.net", "Fastly", "Fastly", "cdn"),
    ("stripe.com", "Stripe", "Stripe", "payments"),
    ("stripe.network", "Stripe", "Stripe", "payments"),
    # Identity / age-verification vendors (useful when a provider embeds another)
    ("yoti.com", "Yoti", "Yoti", "age / identity verification"),
    ("withpersona.com", "Persona", "Persona", "identity verification"),
    ("onfido.com", "Onfido", "Entrust", "identity verification"),
    ("veriff.com", "Veriff", "Veriff", "identity verification"),
    ("veriff.me", "Veriff", "Veriff", "identity verification"),
    ("jumio.com", "Jumio", "Jumio", "identity verification"),
    ("incodesmile.com", "Incode", "Incode", "identity verification"),
    ("incode.com", "Incode", "Incode", "identity verification"),
    ("sumsub.com", "Sumsub", "Sumsub", "identity verification"),
    ("au10tix.com", "AU10TIX", "AU10TIX", "identity verification"),
    ("idnow.io", "IDnow", "IDnow", "identity verification"),
    ("ondato.com", "Ondato", "Ondato", "identity verification"),
    ("privately.eu", "Privately", "Privately", "age estimation"),
    ("verifymy.io", "VerifyMy", "VerifyMy", "age verification"),
    ("ageverif.com", "AgeVerif", "AgeVerif", "age verification"),
    ("k-id.com", "k-ID", "k-ID", "age assurance"),
    ("go.cam", "GoCam", "GoCam", "age verification"),
    ("microblink.com", "Microblink", "Microblink", "document capture"),
    ("regulaforensics.com", "Regula", "Regula", "document capture"),
    ("facetec.com", "FaceTec", "FaceTec", "liveness"),
    ("iproov.com", "iProov", "iProov", "liveness"),
]
KNOWN_DOMAINS.sort(key=lambda t: -len(t[0]))

# SDKs / libraries recognised from the URL path (works when self-hosted too).
SDK_PATTERNS = [
    (r"fingerprintjs|/fpjs|fp\.min\.js", "FingerprintJS", "device fingerprinting"),
    (r"sentry", "Sentry SDK", "error monitoring"),
    (r"datadog-rum|datadog-logs|dd-rum", "Datadog RUM", "session analytics"),
    (r"microblink|blinkid", "Microblink BlinkID", "document capture"),
    (r"face-api", "face-api.js", "face detection / age estimation"),
    (r"tesseract|traineddata", "Tesseract.js", "OCR"),
    (r"onnxruntime|ort\.min\.js|\.onnx(\?|$)", "ONNX Runtime", "ML inference"),
    (r"tfjs|tensorflow", "TensorFlow.js", "ML inference"),
    (r"mediapipe", "MediaPipe", "ML / face tracking"),
    (r"opencv", "OpenCV.js", "computer vision"),
    (r"weights_manifest|(model|weights|net)[^/]*\.(json|bin)(\?|$)", "ML model file", "ML model"),
    (r"gtag/js|/analytics\.js|/ga\.js", "Google Analytics tag", "analytics"),
    (r"gtm\.js", "Google Tag Manager", "tag manager"),
    (r"recaptcha", "reCAPTCHA", "bot check"),
    (r"turnstile", "Cloudflare Turnstile", "bot check"),
    (r"hcaptcha", "hCaptcha", "bot check"),
    (r"hotjar", "Hotjar", "session replay"),
    (r"clarity\.js", "Microsoft Clarity", "session replay"),
    (r"amplitude", "Amplitude", "analytics"),
    (r"mixpanel", "Mixpanel", "analytics"),
    (r"fullstory", "FullStory", "session replay"),
    (r"logrocket", "LogRocket", "session replay"),
    (r"newrelic|nr-loader", "New Relic", "monitoring"),
    (r"intercom", "Intercom", "support chat"),
    (r"jquery", "jQuery", "JS library"),
]
SDK_PATTERNS = [(re.compile(p, re.I), n, c) for p, n, c in SDK_PATTERNS]

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
    ("cross-origin-opener-policy", "COOP"),
]

# Tags for keys of data leaving the browser.
TAG_WORDS = {
    "ID": {"id", "ids", "uid", "uuid", "guid", "sid", "session", "sess", "token", "jwt", "auth",
           "key", "apikey", "client", "visitor", "user", "device", "fingerprint", "fp", "cid",
           "gclid", "fbclid", "nonce", "account", "customer", "inquiry", "ref", "reference"},
    "PII": {"email", "mail", "phone", "mobile", "name", "firstname", "lastname", "surname", "dob",
            "birth", "birthday", "birthdate", "age", "gender", "sex", "address", "street", "zip",
            "postal", "postcode", "nationality", "ssn"},
    "LOC": {"country", "state", "region", "city", "province", "lat", "lng", "lon", "latitude",
            "longitude", "geo", "location", "ip", "timezone", "tz", "locale", "lang", "language"},
    "BIO": {"selfie", "face", "photo", "image", "img", "picture", "frame", "video", "document",
            "doc", "passport", "license", "licence", "ocr", "liveness", "biometric", "mrz",
            "portrait", "scan", "camera"},
    "CTX": {"website", "site", "domain", "url", "uri", "page", "referrer", "referer", "campaign",
            "ab", "utm", "source", "medium", "origin", "host", "path", "environment", "env",
            "partner", "merchant", "app"},
    "TEL": {"step", "error", "code", "elapsed", "duration", "time", "timestamp", "ts", "event",
            "action", "metric", "perf", "log", "level", "status", "attempt", "retry", "count",
            "stage"},
}
TAG_SUBSTRINGS = {
    "ID": ("sess", "token", "uuid", "guid", "fingerprint", "visitor", "deviceid", "userid", "clientid"),
    "PII": ("email", "phone", "birth", "firstname", "lastname", "surname"),
    "LOC": ("country", "latitude", "longitude", "location", "timezone"),
    "BIO": ("selfie", "passport", "liveness", "biometric", "licen", "portrait"),
    "CTX": ("referr", "referer", "website", "campaign", "utm_"),
}
TAG_ORDER = ["ID", "COOKIE", "PII", "LOC", "BIO", "CTX", "TEL", "MEDIA", "JWT", "BLOB"]
TAG_LEGEND = ("ID=identifier  COOKIE=same value as a cookie  PII=personal data  LOC=location/locale  "
              "BIO=biometric/document  CTX=site/context  TEL=telemetry  MEDIA=encoded image/video  "
              "JWT=token  BLOB=opaque encoded value")

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
MEDIA_SIGS = [("/9j/", "JPEG"), ("iVBORw0KGgo", "PNG"), ("UklGR", "WebP/RIFF"),
              ("R0lGOD", "GIF"), ("AAAAIGZ0eXA", "MP4/HEIC"), ("AAAAHGZ0eXA", "MP4/HEIC"),
              ("GkXfo", "WebM")]

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "com.br", "com.cn", "co.in", "co.za", "com.mx", "com.tr", "com.sg", "com.hk", "co.kr",
    "com.ar", "com.co", "gc.ca", "qc.ca", "gouv.fr", "europa.eu",
}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def trunc(s, n):
    s = "" if s is None else str(s)
    s = s.replace("\n", " ").replace("\r", " ")
    if n and len(s) > n:
        return s[: max(1, n - 3)] + "..."
    return s


def fmt_bytes(n):
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024.0
    return str(n)


def is_ip(host):
    return bool(re.fullmatch(r"[\d.]+", host or "")) or ":" in (host or "")


def reg_domain(host):
    """Registrable domain (eTLD+1), e.g. a.b.example.co.uk -> example.co.uk."""
    if not host:
        return ""
    host = host.lower().rstrip(".")
    if is_ip(host):
        return host
    if _TLD is not None:
        try:
            r = _TLD(host)
            if r.domain and r.suffix:
                return r.domain + "." + r.suffix
        except Exception:
            pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def vendor_for_host(host):
    host = (host or "").lower()
    for suffix, label, org, cat in KNOWN_DOMAINS:
        if host == suffix or host.endswith("." + suffix):
            return {"label": label, "org": org, "category": cat}
    return None


def headers_multi(hlist):
    out = defaultdict(list)
    for h in hlist or []:
        name = (h.get("name") or "").lower()
        if not name or name.startswith(":"):
            continue
        out[name].append(h.get("value") or "")
    return out


def headers_flat(multi):
    return {k: ", ".join(v) for k, v in multi.items()}


def parse_time(s):
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    m = re.match(r"^(.*?\d{2}:\d{2}:\d{2})(\.\d+)?(.*)$", s)
    if m:
        s = m.group(1) + (m.group(2) or "")[:7] + m.group(3)
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def key_words(key):
    k = re.sub(r"\[\d+\]", "", key or "")
    words = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", k)
    return {w.lower() for w in words}


def detect_media(value):
    v = (value or "").strip()
    m = re.match(r"data:((?:image|video|audio)/[\w.+-]+);base64,", v)
    if m:
        return "%s data URI (~%s)" % (m.group(1), fmt_bytes(len(v) * 3 // 4))
    if len(v) > 200:
        for sig, label in MEDIA_SIGS:
            if v.startswith(sig):
                return "%s, base64 (~%s)" % (label, fmt_bytes(len(v) * 3 // 4))
    return None


def tags_for(key, value):
    tags = set()
    words = key_words(key)
    low = (key or "").lower()
    for tag, wordset in TAG_WORDS.items():
        if words & wordset:
            tags.add(tag)
    for tag, subs in TAG_SUBSTRINGS.items():
        if any(s in low for s in subs):
            tags.add(tag)
    v = value or ""
    if EMAIL_RE.search(v[:500]):
        tags.add("PII")
    if UUID_RE.search(v[:500]):
        tags.add("ID")
    if JWT_RE.search(v):
        tags.add("JWT")
    if detect_media(v):
        tags.add("MEDIA")
    elif len(v) >= 200 and B64_RE.match(v[:4000]):
        tags.add("BLOB")
    return [t for t in TAG_ORDER if t in tags]


def mask(v):
    v = v or ""
    if len(v) <= 10:
        return "***"
    return "%s...%s (%d chars)" % (v[:4], v[-2:], len(v))


def flatten_json(obj, prefix="", out=None, limit=300):
    if out is None:
        out = []
    if len(out) >= limit:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten_json(v, "%s.%s" % (prefix, k) if prefix else str(k), out, limit)
    elif isinstance(obj, list):
        if not obj:
            out.append((prefix, "[]"))
        for i, v in enumerate(obj[:50]):
            flatten_json(v, "%s[%d]" % (prefix, i), out, limit)
    else:
        out.append((prefix or "<value>", "" if obj is None else str(obj)))
    return out


def parse_body(post):
    """Return (kind, [(key, value), ...]) for a HAR postData object."""
    if not post:
        return None, []
    mime = (post.get("mimeType") or "").lower()
    text = post.get("text")
    params = post.get("params") or []
    if text and ("json" in mime or text.lstrip()[:1] in ("{", "[")):
        try:
            return "json", flatten_json(json.loads(text))
        except ValueError:
            pass
    if "multipart" in mime:
        if params:
            return "multipart", [
                (p.get("name") or "?",
                 p.get("value") if p.get("value") is not None
                 else "<file %s %s>" % (p.get("fileName") or "", p.get("contentType") or ""))
                for p in params]
        if text:
            parts = re.findall(r'name="([^"]+)"(?:; filename="([^"]*)")?\r?\n(?:Content-Type: ([^\r\n]+))?',
                               text)
            return "multipart", [(n, "<file %s %s>" % (f, c) if f or c else "<part>") for n, f, c in parts]
        return "multipart", []
    if text is not None and ("x-www-form-urlencoded" in mime or re.fullmatch(r"[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*", text or "")):
        return "form", parse_qsl(text, keep_blank_values=True)
    if params:
        return "form", [(p.get("name") or "?", unquote_plus(p.get("value") or "")) for p in params]
    if text:
        return "raw", [("<body>", text)]
    return "binary/empty", []


def decode_jwt(tok):
    def b64(seg):
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg.encode()).decode("utf-8", "replace"))

    try:
        h, p = tok.split(".")[:2]
        return b64(h), b64(p)
    except Exception:
        return None, None


def initiator_url(entry):
    init = entry.get("_initiator") or {}
    if init.get("url"):
        return init["url"]
    stack = init.get("stack")
    depth = 0
    while stack and depth < 20:
        for f in stack.get("callFrames") or []:
            if f.get("url"):
                return f["url"]
        stack = stack.get("parent")
        depth += 1
    return None


def guess_rtype(entry, mime):
    rt = entry.get("_resourceType")
    if rt:
        return rt
    if "html" in mime:
        return "document"
    if "javascript" in mime or "ecmascript" in mime:
        return "script"
    if "css" in mime:
        return "stylesheet"
    if mime.startswith("image/"):
        return "image"
    if "font" in mime or "woff" in mime:
        return "font"
    if "json" in mime:
        return "fetch"
    return "other"


def edge_from_headers(h):
    server = h.get("server", "").lower()
    via = h.get("via", "").lower()
    found = []
    if "cf-ray" in h or "cloudflare" in server:
        found.append("Cloudflare")
    if "x-amz-cf-id" in h or "cloudfront" in via:
        found.append("Amazon CloudFront")
    elif server == "amazons3" or "x-amz-request-id" in h:
        found.append("AWS")
    if "x-fastly-request-id" in h or ("cache-" in h.get("x-served-by", "").lower()):
        found.append("Fastly")
    if "akamai" in server or any(k.startswith("x-akamai") for k in h):
        found.append("Akamai")
    if server in ("gws", "esf", "sffe", "google frontend", "gse") or any(k.startswith("x-goog-") for k in h):
        found.append("Google")
    if "x-azure-ref" in h or "x-msedge-ref" in h:
        found.append("Azure")
    if "x-vercel-id" in h:
        found.append("Vercel")
    if "x-nf-request-id" in h:
        found.append("Netlify")
    return found


def reporting_hosts(h):
    hosts = set()
    for name in ("report-to", "reporting-endpoints", "nel"):
        for url in re.findall(r"https?://[^\s\"',;}]+", h.get(name, "")):
            hosts.add(urlsplit(url).hostname)
    for name in ("content-security-policy", "content-security-policy-report-only"):
        m = re.search(r"report-uri\s+([^;]+)", h.get(name, ""))
        if m:
            for url in m.group(1).split():
                if url.startswith("http"):
                    hosts.add(urlsplit(url).hostname)
    hosts.discard(None)
    return hosts


def parse_set_cookie(v):
    parts = [p.strip() for p in v.split(";")]
    name, _, val = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, a = p.partition("=")
        attrs[k.strip().lower()] = a.strip() if a else True
    return name.strip(), val.strip(), attrs


def order_label(n):
    return {1: "1st", 2: "2nd", 3: "3rd"}.get(n, "%dth" % n)


# --------------------------------------------------------------------------
# Report model: sections of tables / bullet lines / preformatted blocks
# --------------------------------------------------------------------------


class Report:
    def __init__(self, title):
        self.title = title
        self.sections = []

    def section(self, title, note=None):
        sec = {"title": title, "blocks": []}
        if note:
            sec["blocks"].append(("note", note))
        self.sections.append(sec)
        return sec

    @staticmethod
    def table(sec, headers, rows):
        sec["blocks"].append(("table", headers, rows))

    @staticmethod
    def lines(sec, lines):
        sec["blocks"].append(("lines", lines))

    @staticmethod
    def pre(sec, text):
        sec["blocks"].append(("pre", text))


def render_text(rep, width):
    out = ["", "=" * 78, rep.title, "=" * 78]
    for i, sec in enumerate(rep.sections, 1):
        out += ["", "[%d] %s" % (i, sec["title"]), "-" * min(78, len(sec["title"]) + 4)]
        for b in sec["blocks"]:
            if b[0] == "note":
                out.append("  " + b[1])
            elif b[0] == "lines":
                if not b[1]:
                    out.append("  (none)")
                for l in b[1]:
                    out += textwrap.wrap(l, width=110, initial_indent="  - ", subsequent_indent="    ",
                                         break_long_words=True, break_on_hyphens=False) or ["  - "]
            elif b[0] == "pre":
                out += ["  " + l for l in b[1].splitlines()] if b[1].strip() else ["  (none)"]
            elif b[0] == "table":
                headers, rows = b[1], b[2]
                if not rows:
                    out.append("  (none)")
                    continue
                rows = [[trunc(c, width) for c in r] for r in rows]
                w = [max([len(h)] + [len(r[j]) for r in rows]) for j, h in enumerate(headers)]
                out.append("  " + "  ".join(h.ljust(w[j]) for j, h in enumerate(headers)).rstrip())
                out.append("  " + "  ".join("-" * w[j] for j in range(len(headers))))
                for r in rows:
                    out.append("  " + "  ".join(c.ljust(w[j]) for j, c in enumerate(r)).rstrip())
    return "\n".join(out) + "\n"


def render_md(rep, width):
    def esc(s):
        return trunc(s, width).replace("|", "\\|")

    out = ["# " + rep.title, ""]
    for i, sec in enumerate(rep.sections, 1):
        out += ["## %d. %s" % (i, sec["title"]), ""]
        for b in sec["blocks"]:
            if b[0] == "note":
                out += ["*" + b[1] + "*", ""]
            elif b[0] == "lines":
                out += (["- " + l.replace("|", "\\|") for l in b[1]] if b[1] else ["(none)"]) + [""]
            elif b[0] == "pre":
                out += (["```", b[1], "```"] if b[1].strip() else ["(none)"]) + [""]
            elif b[0] == "table":
                headers, rows = b[1], b[2]
                if not rows:
                    out += ["(none)", ""]
                    continue
                out.append("| " + " | ".join(headers) + " |")
                out.append("|" + "|".join(" --- " for _ in headers) + "|")
                for r in rows:
                    out.append("| " + " | ".join(esc(c) for c in r) + " |")
                out.append("")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------


def load_har(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    log = data.get("log", data)
    return log, log.get("entries") or []


def guess_first_party(log, recs):
    for p in log.get("pages") or []:
        t = p.get("title") or ""
        if t.startswith("http"):
            h = urlsplit(t).hostname
            if h:
                return [reg_domain(h)]
    for r in recs:
        if r["rtype"] == "document":
            return [reg_domain(r["host"])]
    counts = Counter(r["rd"] for r in recs)
    return [counts.most_common(1)[0][0]] if counts else []


def build_records(entries, fp_domains_arg, log):
    recs, skipped = [], 0
    for i, e in enumerate(entries):
        req, resp = e.get("request") or {}, e.get("response") or {}
        url = req.get("url") or ""
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https", "ws", "wss") or not sp.hostname:
            skipped += 1
            continue
        mime = ((resp.get("content") or {}).get("mimeType") or "").lower()
        rq_multi, rs_multi = headers_multi(req.get("headers")), headers_multi(resp.get("headers"))
        if "_transferSize" in resp and isinstance(resp.get("_transferSize"), (int, float)):
            down = max(0, int(resp["_transferSize"]))
        else:
            down = 0
            for v in (resp.get("bodySize"), (resp.get("content") or {}).get("size")):
                if isinstance(v, (int, float)) and v > 0:
                    down = int(v)
                    break
        post = req.get("postData")
        up = req.get("bodySize") if isinstance(req.get("bodySize"), (int, float)) and req.get("bodySize") > 0 else 0
        if not up and post and post.get("text"):
            up = len(post["text"].encode("utf-8", "ignore"))
        recs.append({
            "idx": i, "e": e, "url": url, "host": sp.hostname.lower(), "path": sp.path or "/",
            "query": sp.query, "method": (req.get("method") or "GET").upper(),
            "status": resp.get("status") or 0, "error": resp.get("_error") or "",
            "mime": mime, "rtype": guess_rtype(e, mime), "t": parse_time(e.get("startedDateTime")),
            "time_ms": e.get("time") or 0, "down": down, "up": int(up or 0), "post": post,
            "req_h": headers_flat(rq_multi), "resp_h": headers_flat(rs_multi), "resp_hm": rs_multi,
            "rd": reg_domain(sp.hostname), "ip": e.get("serverIPAddress") or "",
            "redirect": resp.get("redirectURL") or "",
        })
    recs.sort(key=lambda r: (r["t"] or datetime.min.replace(tzinfo=timezone.utc), r["idx"]))
    t0 = next((r["t"] for r in recs if r["t"]), None)
    for r in recs:
        r["offset"] = (r["t"] - t0).total_seconds() if (r["t"] and t0) else 0.0

    guessed = False
    fp = []
    for item in fp_domains_arg or []:
        fp += [d.strip().lower() for d in item.split(",") if d.strip()]
    if not fp:
        fp, guessed = guess_first_party(log, recs), True
    fp_rd = {reg_domain(d) for d in fp}
    for r in recs:
        r["first"] = r["rd"] in fp_rd or any(r["host"] == d or r["host"].endswith("." + d) for d in fp)
        r["vendor"] = vendor_for_host(r["host"])
        iu = initiator_url(r["e"])
        src = "initiator"
        if not iu:
            iu, src = r["req_h"].get("referer"), "referer"
        r["init_url"], r["init_src"] = iu, src if iu else ""
        r["init_host"] = (urlsplit(iu).hostname or "").lower() if iu else ""
    return recs, skipped, fp, guessed


def load_tree(recs):
    """Who loaded whom, by host. Returns (rendered text, {host: order})."""
    hosts = OrderedDict()
    for r in recs:
        h = hosts.setdefault(r["host"], {"req": 0, "down": 0, "first": r["first"], "rd": r["rd"],
                                          "vendor": r["vendor"], "inits": Counter()})
        h["req"] += 1
        h["down"] += r["down"]
        if r["init_host"] and r["init_host"] != r["host"]:
            h["inits"][r["init_host"]] += 1
    parent = {}
    for host, h in hosts.items():
        for cand, _ in h["inits"].most_common():
            if cand in hosts:
                parent[host] = cand
                break
    children = defaultdict(list)
    for c, p in parent.items():
        children[p].append(c)
    order, lines, seen = {}, [], set()

    def label(host, n, par):
        h = hosts[host]
        bits = [order_label(n)]
        if h["vendor"]:
            bits.append("%s (%s)" % (h["vendor"]["label"], h["vendor"]["org"]))
        elif not h["first"]:
            bits.append("unknown vendor")
        if par and n >= 4 and h["vendor"] and hosts[par]["vendor"] and h["vendor"]["org"] == hosts[par]["vendor"]["org"]:
            bits.append("same org as loader")
        return "%s  [%s]  %d req, %s" % (host, " | ".join(bits), h["req"], fmt_bytes(h["down"]))

    def walk(host, n, prefix, is_last, par):
        seen.add(host)
        order[host] = n
        conn = "" if par is None else ("`-- " if is_last else "|-- ")
        lines.append(prefix + conn + label(host, n, par))
        kids = [k for k in children.get(host, []) if k not in seen]
        kids.sort(key=lambda k: (not hosts[k]["first"], k))
        for j, k in enumerate(kids):
            kh = hosts[k]
            if kh["first"]:
                kn = 1
            elif hosts[host]["first"]:
                kn = 3
            elif kh["rd"] == hosts[host]["rd"]:
                kn = n
            else:
                kn = n + 1
            ext = "" if par is None else ("    " if is_last else "|   ")
            walk(k, kn, prefix + ext, j == len(kids) - 1, host)

    roots = [h for h in hosts if h not in parent]
    roots.sort(key=lambda h: (not hosts[h]["first"], h))
    unknown = []
    for root in roots:
        if hosts[root]["first"]:
            walk(root, 1, "", True, None)
        else:
            unknown.append(root)
    leftovers = [h for h in hosts if h not in seen and h not in unknown]
    if unknown or leftovers:
        lines.append("")
        lines.append("(loader not recorded in HAR; assumed 3rd party unless 1st-party domain)")
        for root in unknown + leftovers:
            if root not in seen:
                walk(root, 1 if hosts[root]["first"] else 3, "", True, None)
    return "\n".join(lines), order


def analyze(path, args):
    log, entries = load_har(path)
    recs, skipped, fp, guessed = build_records(entries, args.first_party, log)
    W = args.width
    red = args.redact
    rep = Report("HAR analysis: %s" % path)
    findings = []  # key-finding bullets (filled at the end, shown first)
    sec_find = rep.section("Key findings", "Auto-generated; verify each against the detail sections below.")

    tree_text, order = load_tree(recs) if recs else ("", {})
    for r in recs:
        r["order"] = order.get(r["host"], 1 if r["first"] else 3)

    # ---- Overview -------------------------------------------------------
    creator = log.get("creator") or {}
    browser = log.get("browser") or {}
    times = [r["t"] for r in recs if r["t"]]
    span = (max(times) - min(times)).total_seconds() if len(times) > 1 else 0
    total_down = sum(r["down"] for r in recs)
    total_up = sum(r["up"] for r in recs)
    s = rep.section("Capture overview")
    Report.table(s, ["Item", "Value"], [
        ["File", path],
        ["Exported by", "%s %s %s" % (creator.get("name", "?"), creator.get("version", ""),
                                      ("/ " + browser.get("name", "")) if browser else "")],
        ["Requests analysed", "%d (%d non-HTTP entries skipped)" % (len(recs), skipped)],
        ["Time span", "%.1f s (from %s)" % (span, min(times).isoformat() if times else "?")],
        ["Downloaded / uploaded", "%s / %s" % (fmt_bytes(total_down), fmt_bytes(total_up))],
        ["First-party domains", ", ".join(fp) + ("  (guessed; override with --first-party)" if guessed else "")],
    ])
    if not recs:
        Report.lines(sec_find, ["No HTTP entries found in this HAR."])
        return rep, {"file": path, "entries": 0}, []

    # ---- Hosts ----------------------------------------------------------
    hosts = OrderedDict()
    for r in recs:
        h = hosts.setdefault(r["host"], {"req": 0, "down": 0, "up": 0, "methods": Counter(),
                                          "status": Counter(), "edge": set(), "ips": set(), "r": r})
        h["req"] += 1
        h["down"] += r["down"]
        h["up"] += r["up"]
        h["methods"][r["method"]] += 1
        h["status"][str(r["status"]) if r["status"] else (r["error"] or "0")[:24]] += 1
        h["edge"].update(edge_from_headers(r["resp_h"]))
        if r["ip"]:
            h["ips"].add(r["ip"].strip("[]"))
    rows = []
    for host, h in sorted(hosts.items(), key=lambda kv: (order.get(kv[0], 3), -kv[1]["req"])):
        r = h["r"]
        v = r["vendor"]
        rows.append([host, order_label(order.get(host, 3)),
                     ("%s (%s; %s)" % (v["label"], v["org"], v["category"])) if v else ("-" if r["first"] else "unknown"),
                     str(h["req"]), fmt_bytes(h["down"]), fmt_bytes(h["up"]),
                     " ".join("%s:%d" % kv for kv in h["methods"].most_common()),
                     " ".join("%s:%d" % kv for kv in h["status"].most_common(4)),
                     ", ".join(sorted(h["edge"])) or "-", ", ".join(sorted(h["ips"])[:2]) or "-"])
    s = rep.section("Hosts contacted", "Party order comes from the load chain (next section).")
    Report.table(s, ["Host", "Party", "Vendor (org; category)", "Req", "Down", "Up", "Methods",
                     "Status", "Edge/CDN", "IP"], rows)

    # ---- Load chain -----------------------------------------------------
    has_init = any(r["e"].get("_initiator") for r in recs)
    s = rep.section("Load chain (who loaded whom)",
                    "Built from Chrome's initiator data, falling back to the Referer header." if has_init else
                    "No initiator data in this HAR (not exported by Chrome?). Chain uses Referer headers only, "
                    "so hosts loaded by a third-party script may show as 3rd instead of 4th party.")
    Report.pre(s, tree_text)

    # ---- SDKs -----------------------------------------------------------
    sdks = OrderedDict()
    for r in recs:
        for rx, name, cat in SDK_PATTERNS:
            if rx.search(r["path"]) or (name == "FingerprintJS" and rx.search(r["url"])):
                k = (name, r["host"])
                d = sdks.setdefault(k, {"cat": cat, "n": 0, "bytes": 0, "url": r["url"], "ver": set(),
                                        "order": r["order"]})
                d["n"] += 1
                d["bytes"] += r["down"]
                m = re.search(r"(\d+\.\d+\.\d+)", r["url"])
                if m and name != "ML model file":
                    d["ver"].add(m.group(1))
                break
    s = rep.section("Vendor SDKs, libraries and ML models (matched by URL)",
                    "A vendor SDK served from a 1st-party host is still third-party code.")
    Report.table(s, ["SDK / library", "Version", "Category", "Served from", "Party", "Files", "Size", "Example URL"],
                 [[n, ", ".join(sorted(d["ver"])) or "-", d["cat"], host, order_label(d["order"]),
                   str(d["n"]), fmt_bytes(d["bytes"]), d["url"]] for (n, host), d in sdks.items()])

    # ---- Cookies --------------------------------------------------------
    cookie_vals = {}  # value -> (name, httpOnly or None, set_by_host, first)
    set_rows, seen_set = [], set()
    any_cookie = False
    for r in recs:
        e = r["e"]
        resp = e.get("response") or {}
        set_items = []
        for c in resp.get("cookies") or []:
            set_items.append((c.get("name"), c.get("value") or "", {
                "httponly": c.get("httpOnly"), "secure": c.get("secure"), "samesite": c.get("sameSite"),
                "domain": c.get("domain"), "expires": c.get("expires")}))
        if not set_items:
            for v in r["resp_hm"].get("set-cookie", []):
                for line in v.split("\n"):
                    if line.strip():
                        n, val, a = parse_set_cookie(line)
                        set_items.append((n, val, {"httponly": bool(a.get("httponly")), "secure": bool(a.get("secure")),
                                                   "samesite": a.get("samesite"), "domain": a.get("domain"),
                                                   "expires": a.get("expires") or (("max-age=" + a["max-age"]) if a.get("max-age") else None)}))
        for n, val, a in set_items:
            any_cookie = True
            if len(val) >= 8:
                cookie_vals.setdefault(val, (n, a.get("httponly"), r["host"], r["first"]))
            k = (n, r["host"])
            if k in seen_set:
                continue
            seen_set.add(k)
            set_rows.append([n, r["host"], order_label(r["order"]), a.get("domain") or "(host-only)",
                             "yes" if a.get("secure") else "NO", "yes" if a.get("httponly") else "NO",
                             str(a.get("samesite") or "unset"), str(a.get("expires") or "session"),
                             mask(val) if red else trunc(val, 24)])
        req = e.get("request") or {}
        for c in req.get("cookies") or []:
            any_cookie = True
            val = c.get("value") or ""
            if len(val) >= 8:
                prev = cookie_vals.get(val)
                ho = c.get("httpOnly") if c.get("httpOnly") is not None else (prev[1] if prev else None)
                cookie_vals[val] = (c.get("name"), ho, prev[2] if prev else r["host"], r["first"])
        ch = r["req_h"].get("cookie")
        if ch:
            any_cookie = True
            for part in ch.split(";"):
                n, _, val = part.strip().partition("=")
                if len(val) >= 8 and val not in cookie_vals:
                    cookie_vals[val] = (n, None, r["host"], r["first"])
    # ---- Outbound data --------------------------------------------------
    groups = OrderedDict()
    for r in recs:
        kind, fields = parse_body(r["post"])
        q = parse_qsl(r["query"], keep_blank_values=True)
        has_body = r["method"] not in ("GET", "HEAD", "OPTIONS") and (fields or r["up"] > 0)
        if not (has_body or (not r["first"] and q)):
            continue
        allf = [("?" + k, v) for k, v in q] + list(fields)
        key = (r["method"], r["host"], r["path"], tuple(sorted({k for k, _ in allf})), kind or "query")
        g = groups.setdefault(key, {"r": r, "n": 0, "vals": OrderedDict(), "up": [], "media": set(),
                                    "kind": kind or "query", "mime": (r["post"] or {}).get("mimeType", "")})
        g["n"] += 1
        g["up"].append(r["up"])
        for k, v in allf:
            lst = g["vals"].setdefault(k, [])
            if v not in lst and len(lst) < 6:
                lst.append(v)
            md = detect_media(v)
            if md:
                g["media"].add("%s in '%s'" % (md, k))
        pm = g["mime"].lower()
        if (pm.startswith(("image/", "video/")) or "octet-stream" in pm) and r["up"] > 0:
            g["media"].add("binary %s body (%s)" % (pm, fmt_bytes(r["up"])))
        elif r["up"] >= args.large and not fields:
            g["media"].add("large opaque body (%s)" % fmt_bytes(r["up"]))

    def render_groups(items):
        blocks = []
        for (method, host, path, _keys, kind), g in items:
            r = g["r"]
            ups = g["up"]
            size = fmt_bytes(max(ups)) + ("" if len(set(ups)) <= 1 else " max")
            head = "[%dx] %s %s://%s%s   %s | %s | %s | first at +%.1fs" % (
                g["n"], method, urlsplit(r["url"]).scheme, host, path, order_label(r["order"]),
                kind, size, r["offset"])
            lines = [head]
            vals = list(g["vals"].items())
            kw = min(30, max([len(k) for k, _ in vals] + [4]))
            for k, lst in vals[: args.max_fields]:
                tags = set()
                for v in lst:
                    tags.update(tags_for(k.lstrip("?"), v))
                    if v in cookie_vals:
                        tags.update(("ID", "COOKIE"))
                tags = [t for t in TAG_ORDER if t in tags]
                sens = red and bool(set(tags) & {"ID", "PII", "JWT", "BLOB", "MEDIA"})
                shown = [mask(v) if sens else trunc(v, min(W, 60)) for v in lst]
                if len(lst) == 1:
                    val = shown[0] if shown[0] != "" else "(empty)"
                else:
                    val = "%d%s distinct: %s" % (len(lst), "+" if len(lst) >= 6 else "", ", ".join(shown[:3]) + (", ..." if len(lst) > 3 else ""))
                lines.append("     %s = %s%s" % (k.ljust(kw), trunc(val, W + 20), ("   [" + " ".join(tags) + "]") if tags else ""))
            if len(vals) > args.max_fields:
                lines.append("     ... %d more fields (raise --max-fields)" % (len(vals) - args.max_fields))
            if not vals:
                lines.append("     (body not captured in HAR: %s, %s)" % (g["mime"] or "unknown type", size))
            for m in sorted(g["media"]):
                lines.append("     !! POSSIBLE MEDIA / BIOMETRIC UPLOAD: " + m)
            blocks.append("\n".join(lines))
        return "\n\n".join(blocks)

    third_g = [(k, g) for k, g in groups.items() if not g["r"]["first"]]
    first_g = [(k, g) for k, g in groups.items() if g["r"]["first"]]
    s = rep.section("Data sent to THIRD parties (bodies + query strings)",
                    "Grouped by endpoint and field set. '?' = query parameter. " + TAG_LEGEND)
    Report.pre(s, render_groups(third_g))
    s = rep.section("Data sent to the FIRST party (request bodies)",
                    "Grouped by endpoint and field set. '?' = query parameter.")
    Report.pre(s, render_groups(first_g))

    ws_lines = []
    for r in recs:
        msgs = r["e"].get("_webSocketMessages") or []
        if msgs:
            sent = [m for m in msgs if m.get("type") == "send"]
            recv = [m for m in msgs if m.get("type") == "receive"]
            ws_lines.append("%s  sent %d msgs (%s), received %d msgs (%s)" % (
                r["url"], len(sent), fmt_bytes(sum(len(m.get("data") or "") for m in sent)),
                len(recv), fmt_bytes(sum(len(m.get("data") or "") for m in recv))))
    if ws_lines:
        Report.lines(rep.section("WebSocket connections"), ws_lines)

    s = rep.section("Cookies set by responses",
                    "Cookies written by JavaScript (document.cookie) do not appear in HAR files.")
    Report.table(s, ["Name", "Set by", "Party", "Domain", "Secure", "HttpOnly", "SameSite", "Expires", "Value"], set_rows)
    sent3 = Counter()
    for r in recs:
        if not r["first"]:
            names = [c.get("name") for c in ((r["e"].get("request") or {}).get("cookies") or [])]
            if not names and r["req_h"].get("cookie"):
                names = [p.strip().partition("=")[0] for p in r["req_h"]["cookie"].split(";")]
            for n in names:
                sent3[(r["host"], n)] += 1
    if sent3:
        Report.table(s, ["Third-party host", "Cookie sent", "Requests"],
                     [[h, n, str(c)] for (h, n), c in sent3.most_common(40)])
    if not any_cookie:
        Report.lines(s, ["WARNING: no cookies at all in this capture. The HAR was probably exported "
                         "without sensitive data (see the docstring for how to keep them)."])

    # ---- Identifier flows ----------------------------------------------
    echo_rows, echo_seen = [], set()
    for val, (name, ho, _src, _f) in cookie_vals.items():
        for r in recs:
            body = (r["post"] or {}).get("text") or ""
            where = []
            if val in r["url"] or val in unquote(r["url"]):
                where.append("URL")
            if body and val in body:
                where.append("body")
            if not where:
                continue
            k = (name, r["method"], r["host"], r["path"], tuple(where))
            if k in echo_seen:
                continue
            echo_seen.add(k)
            echo_rows.append([name, {True: "yes", False: "no"}.get(ho, "?"), "%s %s%s" % (r["method"], r["host"], r["path"]),
                              order_label(r["order"]), "+".join(where)])
    ids = {}
    for val, (name, _ho, _src, first) in cookie_vals.items():
        if first:
            ids.setdefault(val, "cookie '%s'" % name)
    for r in recs:
        if not r["first"]:
            continue
        kind, fields = parse_body(r["post"])
        for k, v in fields:
            if len(v) >= 8 and "ID" in tags_for(k, v):
                ids.setdefault(v, "1st-party field '%s'" % k)
        for k, v in parse_qsl(r["query"], keep_blank_values=True):
            if len(v) >= 12:
                ids.setdefault(v, "1st-party URL param '%s'" % k)
    share_rows, share_seen = [], set()
    id_items = list(ids.items())[:800]
    for r in recs:
        if r["first"]:
            continue
        hay = {"URL": r["url"] + " " + unquote(r["url"]),
               "body": (r["post"] or {}).get("text") or "",
               "Referer": r["req_h"].get("referer", "")}
        for val, origin in id_items:
            for where, text in hay.items():
                if text and val in text:
                    k = (origin, r["host"], where)
                    if k not in share_seen:
                        share_seen.add(k)
                        share_rows.append([origin, mask(val) if red else trunc(val, 30), r["host"],
                                           order_label(r["order"]), where])
    ref_leaks = Counter()
    ref_example = {}
    for r in recs:
        ref = r["req_h"].get("referer", "")
        if r["first"] or not ref:
            continue
        sp = urlsplit(ref)
        if sp.query or (sp.path and sp.path != "/"):
            k = (r["host"], "%s://%s%s" % (sp.scheme, sp.netloc, sp.path), bool(sp.query))
            ref_leaks[k] += 1
            ref_example[k] = ref
    s = rep.section("Identifier flows",
                    "(a) cookie values that reappear in URLs/bodies (script reading cookies, "
                    "including HttpOnly ones); (b) 1st-party identifiers that reach third parties; "
                    "(c) full-URL Referer headers sent to third parties.")
    Report.lines(s, ["(a) Cookie values echoed in requests:"])
    Report.table(s, ["Cookie", "HttpOnly", "Seen in request", "Party", "Where"], echo_rows)
    Report.lines(s, ["(b) 1st-party identifiers found in third-party requests:"])
    Report.table(s, ["Identifier origin", "Value", "Third-party host", "Party", "Where"], share_rows)
    Report.lines(s, ["(c) Referer headers leaking path/query to third parties:"])
    Report.table(s, ["Third-party host", "Referer (path)", "Has query", "Requests", "Example"],
                 [[h, p, "YES" if q else "no", str(c), mask(ref_example[(h, p, q)]) if red else ref_example[(h, p, q)]]
                  for (h, p, q), c in ref_leaks.most_common(30)])

    # ---- Security headers ----------------------------------------------
    sec_rows, report_by, cors_star = [], defaultdict(set), set()
    for r in recs:
        for rh in reporting_hosts(r["resp_h"]):
            report_by[rh].add(r["host"])
        if r["resp_h"].get("access-control-allow-origin") == "*":
            cors_star.add(r["host"])
    for host in [h for h in hosts if hosts[h]["r"]["first"]]:
        hr = [r for r in recs if r["host"] == host and r["status"]]
        docs = [r for r in hr if r["rtype"] == "document" or "html" in r["mime"]]
        basis = docs or hr
        if not basis:
            continue
        row = [host, "%d %s" % (len(basis), "documents" if docs else "responses")]
        for hname, _label in SECURITY_HEADERS:
            vals = {r["resp_h"].get(hname) for r in basis if r["resp_h"].get(hname)}
            if not vals:
                cell = "MISSING"
                if hname == "x-frame-options" and any("frame-ancestors" in (r["resp_h"].get("content-security-policy") or "") for r in basis):
                    cell = "via CSP frame-ancestors"
            else:
                cell = trunc(sorted(vals)[0], 40) + (" (+%d variants)" % (len(vals) - 1) if len(vals) > 1 else "")
            row.append(cell)
        sec_rows.append(row)
    s = rep.section("Security headers on first-party hosts",
                    "Checked on HTML documents when present, otherwise on all responses from that host.")
    Report.table(s, ["Host", "Basis"] + [l for _, l in SECURITY_HEADERS], sec_rows)
    extra = []
    report_desc = ["%s (declared by %s)" % (ep, ", ".join(sorted(by))) for ep, by in sorted(report_by.items())]
    if report_desc:
        extra.append("Reporting endpoints declared (Report-To / NEL / CSP report-uri). Browsers send "
                     "error reports here outside the HAR: " + "; ".join(report_desc))
    if cors_star:
        extra.append("Access-Control-Allow-Origin: * on: " + ", ".join(sorted(cors_star)))
    if extra:
        Report.lines(s, extra)

    # ---- JWTs -----------------------------------------------------------
    jwts = OrderedDict()
    for r in recs:
        places = [("request URL", r["url"])]
        places += [("request header " + k, v) for k, v in r["req_h"].items() if k != "cookie"]
        places += [("request body", (r["post"] or {}).get("text") or "")]
        content = (r["e"].get("response") or {}).get("content") or {}
        if content.get("encoding") != "base64" and content.get("text"):
            places.append(("response body", content["text"][:2000000]))
        for where, text in places:
            for tok in JWT_RE.findall(text or ""):
                if tok not in jwts:
                    jwts[tok] = (where, r)
    jwt_rows = []
    for tok, (where, r) in jwts.items():
        hdr, pl = decode_jwt(tok)
        if pl is None:
            continue
        claims = []
        for k in ("iss", "sub", "aud", "exp", "iat", "nbf", "jti"):
            if k in pl:
                v = pl[k]
                if k in ("exp", "iat", "nbf") and isinstance(v, (int, float)) and v > 0:
                    v = datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
                claims.append("%s=%s" % (k, trunc(v, 40)))
        others = [k for k in pl if k not in ("iss", "sub", "aud", "exp", "iat", "nbf", "jti")]
        if others:
            claims.append("other: " + ", ".join(
                "%s=%s" % (k, trunc(pl[k], 30)) if not red else k for k in others[:8]))
        flags = []
        if (hdr or {}).get("alg", "").lower() == "none":
            flags.append("alg=none!")
        if "exp" not in pl:
            flags.append("no exp")
        jwt_rows.append([where, "%s%s" % (r["host"], trunc(r["path"], 40)), order_label(r["order"]),
                         "%s %s" % ((hdr or {}).get("alg", "?"), (hdr or {}).get("typ", "")),
                         "; ".join(claims), ", ".join(flags) or "-"])
    s = rep.section("JWTs found (decoded, signature not verified)")
    Report.table(s, ["Found in", "Request", "Party", "Alg/typ", "Claims", "Flags"], jwt_rows)

    # ---- Failures -------------------------------------------------------
    fails = OrderedDict()
    for r in recs:
        if r["status"] == 0 or r["error"]:
            why = r["error"] or "status 0 (blocked, cancelled or offline)"
        elif r["status"] >= 400:
            why = "HTTP %d" % r["status"]
        else:
            continue
        f = fails.setdefault((why, r["host"]), {"n": 0, "paths": []})
        f["n"] += 1
        p = "%s %s" % (r["method"], r["path"])
        if p not in f["paths"] and len(f["paths"]) < 4:
            f["paths"].append(p)
    s = rep.section("Failed or blocked requests")
    Report.table(s, ["Error", "Host", "Count", "Examples"],
                 [[w, h, str(f["n"]), "; ".join(f["paths"])] for (w, h), f in fails.items()])

    # ---- Repeated calls -------------------------------------------------
    rep_groups = OrderedDict()
    for r in recs:
        if r["method"] == "GET" and r["rtype"] in ("image", "font", "stylesheet", "script", "document", "media"):
            continue
        if r["method"] == "OPTIONS":
            continue
        rep_groups.setdefault((r["method"], r["host"], r["path"]), []).append(r)
    rep_rows = []
    for (m, h, p), lst in rep_groups.items():
        if len(lst) < args.repeat_min:
            continue
        offs = [x["offset"] for x in lst]
        gaps = [b - a for a, b in zip(offs, offs[1:])]
        rep_rows.append([m, h + trunc(p, 50), order_label(lst[0]["order"]), str(len(lst)),
                         "%.1f s" % (sum(gaps) / len(gaps)) if gaps else "-",
                         fmt_bytes(sum(x["up"] for x in lst)), fmt_bytes(sum(x["down"] for x in lst))])
    rep_rows.sort(key=lambda row: -int(row[3]))
    s = rep.section("Repeated calls (polling, beacons, telemetry)",
                    "Same method + path called >= %d times (static assets excluded)." % args.repeat_min)
    Report.table(s, ["Method", "Endpoint", "Party", "Calls", "Avg gap", "Sent", "Received"], rep_rows)

    # ---- Duplicates / largest / redirects ------------------------------
    dup = OrderedDict()
    for r in recs:
        if r["method"] == "GET" and 200 <= (r["status"] or 0) < 300:
            dup.setdefault(r["url"], []).append(r)
    dup_rows, wasted_total = [], 0
    for url, lst in dup.items():
        if len(lst) < 2:
            continue
        sizes = [x["down"] for x in lst]
        wasted = sum(sizes) - sizes[0]
        wasted_total += wasted
        dup_rows.append([url, str(len(lst)), fmt_bytes(sum(sizes)), fmt_bytes(wasted), wasted])
    dup_rows.sort(key=lambda row: -row[4])
    s = rep.section("Duplicate downloads (same URL fetched more than once)",
                    "Cached responses have 0 transfer bytes, so only real network re-downloads add to 'Re-downloaded'.")
    Report.table(s, ["URL", "Times", "Total", "Re-downloaded"], [row[:4] for row in dup_rows[:30]])

    big = sorted(recs, key=lambda r: -r["down"])[: args.top]
    s = rep.section("Largest responses")
    Report.table(s, ["URL", "Type", "Size", "Party"],
                 [[r["url"], r["rtype"], fmt_bytes(r["down"]), order_label(r["order"])] for r in big if r["down"] > 0])

    redirs = [[str(r["status"]), r["url"], r["redirect"] or r["resp_h"].get("location", "")]
              for r in recs if 300 <= (r["status"] or 0) < 400]
    s = rep.section("Redirects")
    Report.table(s, ["Status", "From", "To"], redirs[:40])

    # ---- Timeline -------------------------------------------------------
    if args.timeline:
        s = rep.section("Timeline (all requests)")
        Report.table(s, ["+s", "Method", "Status", "Party", "Type", "Size", "URL"],
                     [["%.2f" % r["offset"], r["method"], str(r["status"] or r["error"][:20] or 0),
                       order_label(r["order"]), r["rtype"], fmt_bytes(r["down"]), r["url"]] for r in recs])

    # ---- Key findings ---------------------------------------------------
    orders = Counter(order.get(h, 3) for h in hosts)
    third_orgs = sorted({r["vendor"]["org"] if r["vendor"] else r["rd"] for r in recs if not r["first"]})
    fourth = sorted({h for h in hosts if order.get(h, 3) >= 4})
    findings.append("%d requests to %d hosts: %d first-party, %d third-party, %d fourth-party or deeper."
                    % (len(recs), len(hosts), orders.get(1, 0), orders.get(3, 0),
                       sum(c for o, c in orders.items() if o >= 4)))
    findings.append("Third-party organisations/domains: " + (", ".join(third_orgs) if third_orgs else "none"))
    if fourth:
        findings.append("Fourth-party hosts (loaded by a third party): " + ", ".join(fourth))
    edges = sorted({e for h in hosts.values() for e in h["edge"]})
    if edges:
        findings.append("Edge/CDN operators that terminate traffic: " + ", ".join(edges))
    if sdks:
        findings.append("SDKs/libraries detected: " + ", ".join(
            "%s%s" % (n, (" " + "/".join(sorted(d["ver"]))) if d["ver"] else "") for (n, _h), d in sdks.items()
            if n != "ML model file"))
    nmodels = sum(d["n"] for (n, _h), d in sdks.items() if n == "ML model file")
    if nmodels:
        findings.append("ML model files fetched: %d (%s); suggests on-device processing."
                        % (nmodels, fmt_bytes(sum(d["bytes"] for (n, _h), d in sdks.items() if n == "ML model file"))))
    n_up = sum(1 for r in recs if r["up"] > 0)
    max_up = max([r["up"] for r in recs] + [0])
    findings.append("Requests carrying a body: %d; largest body %s." % (n_up, fmt_bytes(max_up)))
    media = [m for g in groups.values() for m in g["media"]]
    findings.append("Possible media/biometric uploads: " + ("; ".join(sorted(set(media))[:5]) if media else
                                                             "none detected (no image-sized or image-encoded bodies)"))
    if third_g:
        findings.append("Endpoints receiving data at third parties: " + ", ".join(
            sorted({"%s%s" % (k[1], trunc(k[2], 30)) for k, _ in third_g})[:8]))
    if echo_rows:
        ho = [row[0] for row in echo_rows if row[1] == "yes"]
        findings.append("Cookie values echoed in request URLs/bodies: %s%s." % (
            ", ".join(sorted({row[0] for row in echo_rows})),
            ("; HttpOnly cookie(s) %s are read and sent by the page" % ", ".join(sorted(set(ho)))) if ho else ""))
    if share_rows:
        findings.append("First-party identifiers reaching third parties: %d flows (e.g. %s -> %s via %s)."
                        % (len(share_rows), share_rows[0][0], share_rows[0][2], share_rows[0][4]))
    if any(q for (_h, _p, q) in ref_leaks):
        findings.append("Full Referer URLs with query strings sent to: " +
                        ", ".join(sorted({h for (h, _p, q) in ref_leaks if q})))
    missing = defaultdict(list)
    for row in sec_rows:
        # CSP / X-Frame-Options only matter on HTML pages; HSTS / nosniff matter everywhere.
        wanted = ("strict-transport-security", "content-security-policy", "x-frame-options",
                  "x-content-type-options") if "documents" in row[1] else (
                  "strict-transport-security", "x-content-type-options")
        for (hname, label), cell in zip(SECURITY_HEADERS, row[2:]):
            if cell == "MISSING" and hname in wanted:
                missing[label].append(row[0])
    if missing:
        findings.append("Missing security headers on 1st-party hosts: " +
                        "; ".join("%s (%s)" % (l, ", ".join(hs[:3])) for l, hs in missing.items()))
    insecure = [row[0] for row in set_rows if row[2] == "1st" and (row[4] == "NO" or row[5] == "NO")]
    if insecure:
        findings.append("1st-party cookies missing Secure or HttpOnly: " + ", ".join(sorted(set(insecure))))
    if jwt_rows:
        findings.append("JWTs found: %d (%s)." % (len(jwt_rows), "; ".join(sorted({row[5] for row in jwt_rows if row[5] != "-"})) or "no flags"))
    if fails:
        findings.append("Failed/blocked requests: %d (%s)." % (
            sum(f["n"] for f in fails.values()), ", ".join(sorted({w for (w, _h) in fails})[:4])))
    if rep_rows:
        findings.append("Most repeated call: %s %s x%s (avg gap %s)." % (rep_rows[0][0], rep_rows[0][1], rep_rows[0][3], rep_rows[0][4]))
    if wasted_total:
        findings.append("Re-downloaded content: %s across %d URLs." % (fmt_bytes(wasted_total), len(dup_rows)))
    fp_reports = ["%s (declared by %s)" % (ep, ", ".join(sorted(h for h in by if hosts[h]["r"]["first"])))
                  for ep, by in sorted(report_by.items()) if any(hosts[h]["r"]["first"] for h in by)]
    if fp_reports:
        findings.append("Error-report endpoints declared by 1st-party hosts (traffic not visible in HAR): "
                        + "; ".join(fp_reports))
    if not any_cookie:
        findings.append("WARNING: capture contains no cookies; export may have stripped sensitive data.")
    if guessed:
        findings.append("First party was guessed as %s; pass --first-party to override." % ", ".join(fp))
    Report.lines(sec_find, findings)

    csv_rows = [{
        "har_file": path, "offset_s": "%.3f" % r["offset"], "method": r["method"],
        "status": r["status"], "error": r["error"], "party": order_label(r["order"]),
        "host": r["host"], "reg_domain": r["rd"], "vendor": r["vendor"]["label"] if r["vendor"] else "",
        "vendor_org": r["vendor"]["org"] if r["vendor"] else "", "resource_type": r["rtype"],
        "mime": r["mime"], "bytes_down": r["down"], "bytes_up": r["up"], "time_ms": round(r["time_ms"], 1),
        "initiator": r["init_url"] or "", "initiator_source": r["init_src"],
        "referer": r["req_h"].get("referer", ""), "server_ip": r["ip"], "url": r["url"],
    } for r in recs]
    summary = {
        "file": path, "first_party": fp, "first_party_guessed": guessed, "requests": len(recs),
        "bytes_down": total_down, "bytes_up": total_up, "time_span_s": span,
        "key_findings": findings,
        "hosts": [{"host": h, "party": order_label(order.get(h, 3)), "requests": d["req"],
                   "bytes_down": d["down"], "bytes_up": d["up"],
                   "vendor": d["r"]["vendor"], "edge": sorted(d["edge"]), "ips": sorted(d["ips"])}
                  for h, d in hosts.items()],
        "sdks": [{"name": n, "host": h, "versions": sorted(d["ver"]), "category": d["cat"], "files": d["n"],
                  "bytes": d["bytes"]} for (n, h), d in sdks.items()],
        "outbound": [{"method": k[0], "host": k[1], "path": k[2], "kind": k[4], "count": g["n"],
                      "party": order_label(g["r"]["order"]), "fields": list(g["vals"].keys()),
                      "media": sorted(g["media"])} for k, g in groups.items()],
        "cookie_echo": echo_rows, "id_sharing": [row for row in share_rows],
        "referer_leaks": [{"host": h, "referer_path": p, "has_query": q, "count": c} for (h, p, q), c in ref_leaks.items()],
        "security_headers": [dict(zip(["host", "basis"] + [l for _, l in SECURITY_HEADERS], row)) for row in sec_rows],
        "reporting_endpoints": {ep: sorted(by) for ep, by in report_by.items()},
        "jwts": jwt_rows, "failures": [{"error": w, "host": h, "count": f["n"], "examples": f["paths"]}
                                        for (w, h), f in fails.items()],
        "repeated_calls": rep_rows, "re_downloaded_bytes": wasted_total,
    }
    return rep, summary, csv_rows


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Privacy/security analysis of HAR files (parties, data flows, SDKs, cookies, headers).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python3 har_analyzer.py capture.har -f go.cam\n"
               "  python3 har_analyzer.py run1.har run2.har --md report.md --csv requests.csv\n")
    ap.add_argument("har", nargs="+", help="HAR file(s) to analyse")
    ap.add_argument("-f", "--first-party", action="append", metavar="DOMAIN",
                    help="first-party domain(s); repeat or comma-separate. Guessed if omitted.")
    ap.add_argument("--md", metavar="FILE", help="also write a Markdown report")
    ap.add_argument("--csv", metavar="FILE", help="also write one CSV row per request")
    ap.add_argument("--json", metavar="FILE", help="also write a JSON summary")
    ap.add_argument("--timeline", action="store_true", help="include a full request timeline section")
    ap.add_argument("--redact", action="store_true", help="mask identifiers, cookie values and tokens in output")
    ap.add_argument("--width", type=int, default=90, help="max characters per table cell (default 90)")
    ap.add_argument("--max-fields", type=int, default=30, help="max fields shown per outbound request group")
    ap.add_argument("--large", type=int, default=20000, help="flag opaque bodies at least this many bytes (default 20000)")
    ap.add_argument("--repeat-min", type=int, default=3, help="min calls to count as repeated (default 3)")
    ap.add_argument("--top", type=int, default=10, help="rows in 'Largest responses' (default 10)")
    ap.add_argument("-q", "--quiet", action="store_true", help="do not print the report to the terminal")
    ap.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass

    md_parts, all_rows, summaries = [], [], []
    for path in args.har:
        try:
            rep, summary, rows = analyze(path, args)
        except (OSError, ValueError) as exc:
            print("ERROR reading %s: %s" % (path, exc), file=sys.stderr)
            continue
        if not args.quiet:
            print(render_text(rep, args.width))
        md_parts.append(render_md(rep, max(args.width, 120)))
        all_rows += rows
        summaries.append(summary)

    if args.md and md_parts:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write("\n\n".join(md_parts))
        print("Markdown report written to %s" % args.md, file=sys.stderr)
    if args.csv and all_rows:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
            w.writeheader()
            w.writerows(all_rows)
        print("CSV (%d rows) written to %s" % (len(all_rows), args.csv), file=sys.stderr)
    if args.json and summaries:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(summaries if len(summaries) > 1 else summaries[0], f, indent=2, default=str)
        print("JSON summary written to %s" % args.json, file=sys.stderr)
    return 0 if summaries else 1


if __name__ == "__main__":
    sys.exit(main())
