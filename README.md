# paymos.el

Zero-dependency GNU Emacs 28.1+ client and offline webhook verifier for the [Paymos](https://paymos.io) custodial crypto payment gateway.

Paymos accepts **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet networks** for deposits (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 networks** for withdrawals (`NEAR` and `SUI` are deposit-only), with invoices denominated in **45 ISO 4217 fiat currencies** or crypto.

- **Zero external Emacs packages:** Built solely on standard GNU Emacs 28.1+ libraries (`auth-source`, `cl-lib`, `gnutls`, `json`, `subr-x`, `url`, `url-auth`, `url-http`, `url-parse`).
- **Pure Emacs Lisp RFC 2104 HMAC-SHA256:** Canonical request signing (`Authorization: HMAC-SHA256 <key>:<base64>` and `X-Request-Timestamp`) over built-in `secure-hash`, with RFC 3986 sorted query encoding and empty-body hashing as `""`.
- **Offline Constant-Time Webhook Verification:** Verifies `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>[,v1=...]`) with dual-secret rotation support, replay tolerance checking, and non-short-circuiting constant-time byte comparison.
- **Hardened HTTPS Transport:** Targets the single shared host `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) keys, enforces `gnutls-verify-error t`, disables cookies and HTTP redirects (`url-max-redirections 0`), and redacts secrets from errors and `*Paymos*` output.
- **Self-Serve Onboarding & Transparent Pricing:** No KYC/KYB gating Sandbox or Production at sign-up, standard **1.0%** incoming processing fee (down to **0.3%** on request for high-volume merchants), and no Paymos withdrawal commission (disclosed subsidised network fee only) — see [Paymos Pricing](https://paymos.io/pricing).

## Requirements

- GNU Emacs 28.1 or later (tested on Emacs 28.2, 29.4, and 30.1).

## Installation

### From NonGNU ELPA or MELPA

Once listed on NonGNU ELPA or MELPA:

```elisp
;; Built-in package.el / use-package (Emacs 29+):
(use-package paymos
  :ensure t
  :custom
  (paymos-request-timeout 30)
  (paymos-webhook-tolerance 300))
```

### From Source (`package-vc-install` on Emacs 29+)

```elisp
(package-vc-install "https://github.com/Paymos-labs/paymos.el")
```

Or add the cloned directory to `load-path`:

```elisp
(add-to-list 'load-path "/path/to/paymos.el")
(require 'paymos)
```

## Configuration & Credentials

Store your Paymos Merchant API credentials encrypted via Emacs `auth-source` (for example in `~/.authinfo.gpg`):

```text
machine api.paymos.io port https login pk_test_your_payment_key password sk_test_your_payment_secret
machine api.paymos.io port https login webhook password whsec_your_webhook_secret
```

Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) keys authenticate against the same host `https://api.paymos.io`.

Alternatively, customize `paymos-api-key`, `paymos-api-secret`, and `paymos-webhook-secret` as strings or zero-argument functions:

```elisp
(setq paymos-api-key (lambda () (getenv "PAYMOS_API_KEY"))
      paymos-api-secret (lambda () (getenv "PAYMOS_API_SECRET"))
      paymos-webhook-secret (lambda () (getenv "PAYMOS_WEBHOOK_SECRET")))
```

## Interactive Commands

All interactive commands render sanitized summaries into a read-only `*Paymos*` buffer (`paymos-view-mode`, derived from `special-mode`) without logging or displaying secrets:

| Command | Endpoint / Action |
| --- | --- |
| `M-x paymos-system-time` | `GET /v1/time` — fetch Paymos UTC server time (unauthenticated) |
| `M-x paymos-create-invoice` | `POST /v1/invoices` — create a fiat or crypto invoice (Payment `pk_*` key) |
| `M-x paymos-get-invoice` | `GET /v1/invoices/{id}` — retrieve invoice status and checkout URL |
| `M-x paymos-list-invoices` | `GET /v1/invoices` — list invoices with cursor and status filters |
| `M-x paymos-cancel-invoice` | `POST /v1/invoices/{id}/cancel` — cancel an awaiting invoice |
| `M-x paymos-get-balances` | `GET /v1/balances` — retrieve unified merchant asset balances (Payout `rk_*` key) |
| `M-x paymos-verify-webhook-signature` | Offline constant-time verification of active region or current buffer |
| `M-x paymos-checkout-url` | Build and copy `https://checkout.paymos.io/invoice/{invoice_id}` |

## Emacs Lisp API Examples

### Sign a Canonical Request

```elisp
(paymos-sign-request
 "POST"
 "/v1/invoices"
 ""
 "{\"amount\":\"10.00\"}"
 1700000000
 "pk_test_key"
 "sk_test_secret")
;; => (("Authorization" . "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
;;     ("X-Request-Timestamp" . "1700000000"))
```

### Verify and Parse a Webhook Payload Offline

```elisp
(let ((payload "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}")
      (header "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"))
  (paymos-verify-webhook payload header "whsec_test_secret" 300 1700000000)
  ;; => t
  (paymos-parse-verified-webhook payload header "whsec_test_secret" 300 1700000000))
```

### Supported Assets, Networks, and Fiat Currencies

- `paymos-supported-assets`: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) and 1 gold-backed asset (`XAUT`, 6 decimals).
- `paymos-deposit-networks`: 13 mainnet networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`).
- `paymos-withdrawal-networks`: 11 mainnet networks (excludes deposit-only `NEAR` and `SUI`).
- `paymos-fiat-currencies`: 45 ISO 4217 currencies with exact minor units (`0`: `JPY`, `KRW`, `VND`, `CLP`; `3`: `BHD`, `KWD`; `2`: remaining 39).

## Running Tests

```sh
# Byte-compile strictly
emacs -Q --batch -L . -L test --eval "(setq byte-compile-error-on-warn t)" -f batch-byte-compile paymos.el test/paymos-test.el

# Run ERT conformance and unit tests
emacs -Q --batch -L . -L test -l paymos-test -f ert-run-tests-batch-and-exit

# Run Python conformance cross-verification
python3 -B -m unittest discover -s tests -v
```

## Documentation & Links

- [Paymos Website](https://paymos.io)
- [Server SDKs & API Documentation](https://paymos.io/docs/server-sdks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`).  See [COPYING](COPYING).
