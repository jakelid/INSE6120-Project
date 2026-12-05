# har_analyzer.py: Quick Start

A script that reads a browser HAR file and shows **where traffic went** (first, third and fourth parties), **what data left the browser**, and **basic security hygiene**. Built for the INSE 6120 age-verification project.

---

## 1. Requirements

- **Python 3.8+**. Nothing to install (standard library only).
- Optional: `pip install tldextract` for more exact domain matching.
- On Windows, use `python` instead of `python3` in the commands below.

---

## 2. Capture a HAR file

**Chrome (recommended: it records which script loaded each request)**

1. Open DevTools (`Cmd+Opt+I` on Mac, `F12` on Windows) and go to the **Network** tab.
2. Tick **Preserve log**. Tick **Disable cache** for a clean run.
3. **Keep cookies in the export:** DevTools Settings (gear icon) > Preferences > Network > enable **"Allow to generate HAR with sensitive data"**.
4. Run the full verification flow.
5. Right-click the request list > **Save all as HAR (with sensitive data)**.

**Firefox:** Network tab > gear icon > **Save All As HAR**. (Works, but fourth parties may show up as third parties.)

> **Heads up:** a HAR with sensitive data contains real session cookies and tokens. Do not share raw HAR files publicly.

---

## 3. Run it

**Basic run (prints the report to the terminal):**

```bash
python3 har_analyzer.py capture.har -f go.cam
```

**Save results for the report:**

```bash
python3 har_analyzer.py capture.har -f go.cam --md report.md --csv requests.csv --json summary.json
```

**Several captures at once (one combined Markdown/CSV/JSON):**

```bash
python3 har_analyzer.py homepage.har flow.har offline.har -f go.cam --md gocam_report.md
```

**Safe to paste into the paper (hides IDs, cookies, tokens):**

```bash
python3 har_analyzer.py capture.har -f withpersona.com --redact --md persona_report.md
```

---

## 4. Options

| Option | What it does |
| --- | --- |
| `-f DOMAIN` | **Provider's domain (the first party).** Repeat for more: `-f a.com -f b.com`. Guessed if omitted. |
| `--md FILE` | Also save a Markdown report |
| `--csv FILE` | Also save one row per request (good for Excel/Sheets) |
| `--json FILE` | Also save a JSON summary |
| `--redact` | Mask identifiers, cookie values and tokens |
| `--timeline` | Add a list of every request in time order |
| `-q` | Don't print to the terminal (only write files) |
| `--width N` | Max characters per table cell (default 90) |
| `--max-fields N` | Max fields shown per request group (default 30) |
| `--large N` | Flag opaque uploads of at least N bytes (default 20000) |
| `--repeat-min N` | Calls needed to count as "repeated" (default 3) |
| `--top N` | Rows in "Largest responses" (default 10) |

---

## 5. Reading the output

**Start with section 1, "Key findings".** It is a bullet summary written for the report's Page 1. Verify each bullet against the detail sections.

| Section | Answers |
| --- | --- |
| Hosts contacted | Every domain, its party, vendor, size, CDN (e.g. Cloudflare) |
| Load chain | Who loaded whom (how a fourth party got there) |
| Vendor SDKs | FingerprintJS, Sentry, Datadog, face-api.js, Tesseract, ML models... |
| Data sent to THIRD / FIRST parties | Every field sent, grouped by endpoint, with tags |
| Cookies | Flags (Secure, HttpOnly, SameSite) and cookies sent to third parties |
| Identifier flows | Cookie values reused in requests, IDs reaching third parties, Referer leaks |
| Security headers | HSTS, CSP, X-Frame-Options, etc. on the provider's hosts |
| JWTs | Tokens found and their decoded claims |
| Failed requests | Blocked, offline or 4xx/5xx requests |
| Repeated calls | Polling and telemetry beacons |
| Duplicate downloads | Files fetched more than once |

**Party labels**

- **1st** = the provider (what you pass with `-f`)
- **3rd** = loaded directly by a provider page
- **4th** = loaded by a third party (e.g. Google Tag Manager loading Google Analytics)

**Field tags**

| Tag | Meaning |
| --- | --- |
| `ID` | Identifier (session, token, user/device ID) |
| `COOKIE` | Same value as a cookie (e.g. a session cookie copied into a request body) |
| `PII` | Personal data (email, date of birth, name) |
| `LOC` | Location or locale |
| `BIO` | Biometric or document field (selfie, face, passport) |
| `CTX` | Site/context (website ID, page URL, campaign) |
| `TEL` | Telemetry (step, error code, timing) |
| `MEDIA` | Encoded image or video in the request |
| `JWT` | JSON Web Token |
| `BLOB` | Long opaque encoded value |

**`!! POSSIBLE MEDIA / BIOMETRIC UPLOAD`** means a request body looks like an image or is large enough to hold one. Always confirm by hand.

---

## 6. Tips for our project

- **Always pass `-f`** with every domain the provider owns (e.g. `-f withpersona.com`), or its own CDN gets counted as a third party.
- **Capture separate runs** (homepage, full verification, offline test) and pass them together so you can compare.
- **Use `--redact --md`** for anything going into the paper or appendix.
- **Open the CSV in a spreadsheet** if you need custom counts or charts.

---

## 7. Limitations

- Vendor names come from a **built-in list**. Hosts marked `unknown` need a manual check.
- **Cookies set by JavaScript** do not appear in HAR files.
- Browser **error reports** (Cloudflare NEL, CSP reports) are sent outside the HAR; the script lists the declared endpoints instead.
- Results are **heuristics**: treat each finding as a lead to verify, not proof.
