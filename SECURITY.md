# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos.el`, please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Please include:

- A clear description of the vulnerability and affected function(s)
- Minimal reproduction steps (with redacted credentials)
- GNU Emacs version and operating system details

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Security Safeguards in `paymos.el`

1. **Credential Hygiene & Secret Redaction:**
   - Credentials resolve via GNU Emacs `auth-source` (such as encrypted `~/.authinfo.gpg`) or user-supplied zero-argument functions.
   - Interactive secret prompts strictly use `read-passwd` and never echo or log secrets to `*Messages*` or the echo area.
   - `paymos--redact-secrets` scrubs configured secrets and Paymos secret tokens (`sk_live_*`, `sk_test_*`, `rs_live_*`, `rs_test_*`, `whsec_*`) from API error messages and `*Paymos*` buffer output, and strips ANSI terminal escapes and control characters before rendering.

2. **Strict HTTPS Transport & Anti-Redirect Controls:**
   - `paymos-base-url` enforces `https://` on public DNS hosts, rejecting `http://`, embedded credentials (`@`), query strings, fragments, non-root paths, IP literals, loopback/local hosts, and non-API `*.paymos.io` subdomains.
   - Every HTTP request binds `auth-sources nil`, `url-request-noninteractive t`, `url-http-real-basic-auth-storage nil`, `gnutls-verify-error t`, `url-max-redirections 0`, `url-automatic-caching nil`, and passes `INHIBIT-COOKIES t` to `url-retrieve-synchronously` so `Authorization` headers are never forwarded across HTTP redirects, cached on disk, or leaked via `url-auth` Basic-auth retries on HTTP 401.
   - All HTTP methods, URLs, headers, and bodies are converted to unibyte UTF-8 byte strings before entering `url-http`.
   - Any HTTP 3xx response is refused fail-closed, and temporary HTTP retrieval buffers are unconditionally killed inside `unwind-protect`.

3. **Constant-Time Webhook Verification & Fail-Closed Parsing:**
   - `paymos-verify-webhook` strictly parses `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>[,v1=...]`) with `case-fold-search nil`, rejecting duplicate `t=`, non-digit or leading-zero timestamps, uppercase hex or wrong-length signatures, unknown keys, whitespace inside fields, control characters, oversized headers (> 4096 bytes), more than 16 `v1=` candidates, empty secrets, and negative tolerances.
   - Verification checks `|now - t| <= tolerance` and compares every `v1=` signature in constant time using a byte-by-byte XOR loop without early exit.

4. **Strict Input & Identifier Validation:**
   - HTTP methods, paths, queries, timestamps, API keys (also rejecting `:`), extra headers (strict RFC 9110 `tchar+` with reserved security headers blocked), and invoice/project IDs reject CRLF, NUL, control characters, and raw or percent-encoded path traversal (`..`, `%2e%2e`, `.%2e`, `%2e.`).
   - `paymos-checkout-url` strictly allowlists `^[A-Za-z0-9_-]{1,128}$` before constructing `https://checkout.paymos.io/invoice/{id}`.
