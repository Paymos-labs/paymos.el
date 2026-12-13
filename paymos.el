;;; paymos.el --- Paymos crypto payment gateway client and webhook verifier -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Paymos Labs

;; Author: Alex Volkov <alex@paymos.io>
;; Maintainer: Alex Volkov <alex@paymos.io>
;; Version: 1.0.0
;; Package-Requires: ((emacs "28.1"))
;; Keywords: comm, tools
;; URL: https://paymos.io/docs/server-sdks
;; SPDX-License-Identifier: GPL-3.0-or-later

;; This file is not part of GNU Emacs.

;; This program is free software: you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.
;;
;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.
;;
;; You should have received a copy of the GNU General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; Zero-dependency GNU Emacs client and offline webhook verifier for the
;; Paymos custodial crypto payment gateway.  Built solely on standard
;; Emacs 28.1+ libraries (`auth-source', `cl-lib', `gnutls', `json',
;; `subr-x', `url', `url-auth', `url-http', and `url-parse').
;;
;; Features:
;; - Pure Emacs Lisp RFC 2104 HMAC-SHA256 request signing over built-in
;;   `secure-hash' with canonical RFC 3986 query encoding.
;; - Constant-time offline X-Webhook-Signature verification supporting
;;   multiple v1 rotation signatures and replay timestamp tolerance.
;; - HTTPS-only Merchant API client targeting https://api.paymos.io for
;;   both Production (pk_live_ / rk_live_) and Sandbox (pk_test_ /
;;   rk_test_) keys, with TLS certificate verification enforced, HTTP
;;   redirection disabled, and url-auth Basic-auth fallback blocked.
;; - Interactive commands for server time, invoices, balances, checkout
;;   URLs, and webhook signature verification, displaying sanitized
;;   summaries in a read-only "*Paymos*" buffer.
;;
;; Configure credentials via `auth-source' (for example in
;; "~/.authinfo.gpg" with machine "api.paymos.io") or customize
;; `paymos-api-key', `paymos-api-secret', and `paymos-webhook-secret'.

;;; Code:

(require 'auth-source)
(require 'cl-lib)
(require 'gnutls)
(require 'json)
(require 'subr-x)
(require 'url)
(require 'url-auth)
(require 'url-http)
(require 'url-parse)

;;; Constants and Metadata

(defconst paymos-version "1.0.0"
  "Version string of the Paymos Emacs package.")

(defconst paymos--buffer-name "*Paymos*"
  "Name of the read-only buffer used for interactive Paymos output.")

(defconst paymos--max-webhook-header-bytes 4096
  "Maximum accepted byte length of an X-Webhook-Signature header.")

(defconst paymos--max-webhook-signatures 16
  "Maximum number of v1 signatures accepted in one webhook header.")

(defconst paymos--reserved-headers
  '("host" "content-length" "transfer-encoding" "authorization"
    "x-request-timestamp" "accept" "user-agent" "content-type")
  "Lowercase HTTP header names disallowed in caller extra headers.")

(defconst paymos-supported-assets
  '(("USDT" . ((kind . stablecoin) (decimals . 2)))
    ("USDC" . ((kind . stablecoin) (decimals . 2)))
    ("USD1" . ((kind . stablecoin) (decimals . 2)))
    ("DAI"  . ((kind . stablecoin) (decimals . 2)))
    ("XAUT" . ((kind . gold-backed) (decimals . 6))))
  "Alist of the 5 crypto assets supported by Paymos.
Each entry is a cons of ticker and an alist with `kind' (4
stablecoins and 1 gold-backed asset) and invoice `decimals'.")

(defconst paymos-deposit-networks
  '("TRC20" "ERC20" "BEP20" "POLYGON" "ARBITRUM" "OPTIMISM"
    "BASE" "TON" "AVAX" "SOL" "NEAR" "SUI" "PLASMA")
  "List of the 13 mainnet networks supported for Paymos deposits.")

(defconst paymos-withdrawal-networks
  '("TRC20" "ERC20" "BEP20" "POLYGON" "ARBITRUM" "OPTIMISM"
    "BASE" "TON" "AVAX" "SOL" "PLASMA")
  "List of the 11 mainnet networks supported for Paymos withdrawals.
NEAR and SUI are deposit-only networks.")

(defconst paymos-fiat-currencies
  '(("JPY" . 0) ("KRW" . 0) ("VND" . 0) ("CLP" . 0)
    ("BHD" . 3) ("KWD" . 3)
    ("USD" . 2) ("EUR" . 2) ("GBP" . 2) ("CHF" . 2) ("CAD" . 2)
    ("AUD" . 2) ("NZD" . 2) ("PLN" . 2) ("CZK" . 2) ("DKK" . 2)
    ("SEK" . 2) ("NOK" . 2) ("HUF" . 2) ("RUB" . 2) ("UAH" . 2)
    ("GEL" . 2) ("CNY" . 2) ("HKD" . 2) ("INR" . 2) ("IDR" . 2)
    ("MYR" . 2) ("PHP" . 2) ("THB" . 2) ("PKR" . 2) ("SGD" . 2)
    ("BRL" . 2) ("MXN" . 2) ("ARS" . 2) ("TRY" . 2) ("AED" . 2)
    ("ILS" . 2) ("NGN" . 2) ("ZAR" . 2) ("BDT" . 2) ("BMD" . 2)
    ("LKR" . 2) ("MMK" . 2) ("SAR" . 2) ("TWD" . 2))
  "Alist of the 45 ISO 4217 fiat currencies and minor units in Paymos.
Zero-decimal currencies are JPY, KRW, VND, and CLP.  Three-decimal
currencies are BHD and KWD.  The remaining 39 currencies use 2.")

;;; Customization

(defgroup paymos nil
  "Client and webhook verifier for the Paymos crypto payment gateway."
  :group 'comm
  :group 'tools
  :prefix "paymos-"
  :link '(url-link :tag "Paymos Server SDKs"
                   "https://paymos.io/docs/server-sdks"))

(defcustom paymos-base-url "https://api.paymos.io"
  "Base HTTPS origin URL for the Paymos Merchant API.
Both Production and Sandbox traffic use the same shared host
\"https://api.paymos.io\"; environment selection is controlled by
the API key prefix."
  :type 'string
  :group 'paymos)

(defcustom paymos-api-key nil
  "Paymos API key for Merchant API authentication.
Use a Payment key (\"pk_live_*\" or \"pk_test_*\") for invoices or
a Payout key (\"rk_live_*\" or \"rk_test_*\") for balances.  Value
may be a string, a zero-argument function returning a string, or
nil to look up the login via `auth-source' for the host in
`paymos-base-url'."
  :type '(choice (const :tag "Use auth-source" nil)
                 (string :tag "API key")
                 (function :tag "Function returning API key"))
  :group 'paymos)

(defcustom paymos-api-secret nil
  "Paymos HMAC-SHA256 API secret paired with `paymos-api-key'.
Value may be a string, a zero-argument function returning a string,
or nil to look up the secret via `auth-source' for the host in
`paymos-base-url'."
  :type '(choice (const :tag "Use auth-source" nil)
                 (string :tag "API secret")
                 (function :tag "Function returning API secret"))
  :group 'paymos)

(defcustom paymos-webhook-secret nil
  "Paymos webhook signing secret for offline verification.
Value may be a string, a zero-argument function returning a string,
or nil to look up user \"webhook\" via `auth-source' or prompt via
`read-passwd' when called interactively."
  :type '(choice (const :tag "Use auth-source or prompt" nil)
                 (string :tag "Webhook secret")
                 (function :tag "Function returning webhook secret"))
  :group 'paymos)

(defcustom paymos-request-timeout 30
  "HTTP request timeout in seconds for Paymos API calls."
  :type 'integer
  :group 'paymos)

(defcustom paymos-webhook-tolerance 300
  "Maximum allowed webhook timestamp skew in seconds."
  :type 'integer
  :group 'paymos)

;;; Byte-Level and Cryptographic Primitives

(defun paymos--utf8-bytes (input)
  "Encode INPUT into an exact unibyte UTF-8 byte string."
  (unless (stringp input)
    (error "Expected a string input"))
  (if (multibyte-string-p input)
      (encode-coding-string input 'utf-8-unix)
    input))

(defun paymos--bytes-to-hex (bytes)
  "Encode unibyte BYTES as a lowercase hexadecimal string."
  (let* ((raw (paymos--utf8-bytes bytes))
         (len (length raw))
         (hex (make-string (* 2 len) ?0))
         (digits "0123456789abcdef"))
    (dotimes (i len)
      (let ((b (aref raw i)))
        (aset hex (* 2 i) (aref digits (ash b -4)))
        (aset hex (1+ (* 2 i)) (aref digits (logand b #x0f)))))
    hex))

(defun paymos--sha256-hex (data)
  "Compute the lowercase hexadecimal SHA-256 digest of DATA."
  (secure-hash 'sha256 (paymos--utf8-bytes data)))

(defun paymos--hmac-sha256 (key message)
  "Compute raw 32-byte RFC 2104 HMAC-SHA256 with KEY over MESSAGE."
  (let* ((block-size 64)
         (key-bytes (paymos--utf8-bytes key))
         (msg-bytes (paymos--utf8-bytes message))
         (norm-key (if (> (length key-bytes) block-size)
                       (secure-hash 'sha256 key-bytes nil nil t)
                     key-bytes))
         (key-len (length norm-key))
         (ipad (make-string block-size #x36))
         (opad (make-string block-size #x5c)))
    (dotimes (i key-len)
      (let ((b (aref norm-key i)))
        (aset ipad i (logxor b #x36))
        (aset opad i (logxor b #x5c))))
    (let ((inner (secure-hash 'sha256 (concat ipad msg-bytes) nil nil t)))
      (secure-hash 'sha256 (concat opad inner) nil nil t))))

(defun paymos--hmac-sha256-hex (key message)
  "Compute lowercase hex RFC 2104 HMAC-SHA256 with KEY over MESSAGE."
  (paymos--bytes-to-hex (paymos--hmac-sha256 key message)))

(defun paymos--constant-time-equal (left right)
  "Compare unibyte byte strings LEFT and RIGHT in constant time."
  (if (not (and (stringp left) (stringp right)))
      nil
    (let* ((a (paymos--utf8-bytes left))
           (b (paymos--utf8-bytes right))
           (len-a (length a))
           (len-b (length b))
           (diff (logxor len-a len-b))
           (limit (min len-a len-b)))
      (dotimes (i limit)
        (setq diff (logior diff (logxor (aref a i) (aref b i)))))
      (= diff 0))))

;;; Input Validation and URL Helpers

(defun paymos--has-control-chars-p (text)
  "Return non-nil when TEXT has ASCII control characters or DEL."
  (let ((found nil)
        (len (length text))
        (i 0))
    (while (and (not found) (< i len))
      (let ((ch (aref text i)))
        (when (or (< ch #x20) (= ch #x7f))
          (setq found t)))
      (setq i (1+ i)))
    found))

(defun paymos--printable-ascii-token-p (text)
  "Return non-nil when TEXT is non-empty printable ASCII without space."
  (and (stringp text)
       (> (length text) 0)
       (let ((ok t)
             (len (length text))
             (i 0))
         (while (and ok (< i len))
           (let ((ch (aref text i)))
             (unless (and (>= ch #x21) (<= ch #x7e))
               (setq ok nil)))
           (setq i (1+ i)))
         ok)))

(defun paymos--validate-base-url (url)
  "Validate and normalize HTTPS base URL for Paymos API requests."
  (let ((case-fold-search nil))
    (unless (and (stringp url)
                 (> (length url) 0)
                 (<= (length url) 2048)
                 (paymos--printable-ascii-token-p url))
      (error "Invalid Paymos base URL"))
    (when (or (string-search "?" url)
              (string-search "#" url)
              (string-search "\\" url))
      (error "Paymos base URL must not contain query, fragment, or backslash"))
    (unless (string-match "\\`https://\\([^/?#\\]+\\)\\(?:/\\)?\\'" url)
      (error "Paymos base URL must be an https:// origin without path"))
    (let* ((authority (match-string 1 url))
           (parts nil)
           (host nil)
           (port nil))
      (when (or (string-search "@" authority)
                (string-search "[" authority)
                (string-search "]" authority))
        (error "Paymos base URL must not contain userinfo or IPv6 literals"))
      (setq parts (split-string authority ":"))
      (when (> (length parts) 2)
        (error "Malformed authority in Paymos base URL"))
      (setq host (downcase (car parts)))
      (when (= (length parts) 2)
        (let ((port-str (cadr parts)))
          (unless (string-match-p "\\`[1-9][0-9]*\\'" port-str)
            (error "Invalid port in Paymos base URL"))
          (setq port (string-to-number port-str))
          (when (> port 65535)
            (error "Port out of range in Paymos base URL"))))
      (when (or (string-empty-p host)
                (> (length host) 253)
                (string-prefix-p "." host)
                (string-suffix-p "." host)
                (string-search ".." host)
                (not (string-search "." host))
                (string= host "localhost")
                (string-suffix-p ".localhost" host)
                (string-suffix-p ".local" host)
                (string-suffix-p ".internal" host))
        (error "Paymos base URL host must be a public DNS name"))
      (let ((labels (split-string host "\\."))
            (all-numeric t))
        (dolist (label labels)
          (unless (and (>= (length label) 1)
                       (<= (length label) 63)
                       (string-match-p
                        "\\`[a-z0-9]\\(?:[a-z0-9-]*[a-z0-9]\\)?\\'"
                        label))
            (error "Invalid DNS label in Paymos base URL"))
          (unless (string-match-p "\\`[0-9]+\\'" label)
            (setq all-numeric nil)))
        (when (or all-numeric
                  (string-match-p "\\`[0-9]+\\'" (car (last labels))))
          (error "Paymos base URL must not use an IP address")))
      (when (and (or (string= host "paymos.io")
                     (string-suffix-p ".paymos.io" host))
                 (not (string= host "api.paymos.io")))
        (error "Paymos API host on paymos.io must be https://api.paymos.io"))
      (if (and port (/= port 443))
          (format "https://%s:%d" host port)
        (format "https://%s" host)))))

(defun paymos--validate-method (method)
  "Validate HTTP METHOD token and return it in uppercase."
  (let ((case-fold-search nil))
    (unless (and (stringp method)
                 (string-match-p "\\`[A-Za-z]+\\'" method))
      (error "Invalid HTTP method"))
    (upcase method)))

(defun paymos--validate-path (path)
  "Validate API request PATH against injection and path traversal."
  (unless (and (stringp path)
               (string-prefix-p "/" path)
               (paymos--printable-ascii-token-p path)
               (not (string-search "?" path))
               (not (string-search "#" path))
               (not (string-search "\\" path)))
    (error "Invalid Paymos request path"))
  (let ((case-fold-search t))
    (dolist (seg (split-string path "/"))
      (when (string-match-p "\\`\\(?:\\.\\|%2e\\)\\{2\\}\\'" seg)
        (error "Unsafe path segment in Paymos request path")))
    (when (string-match-p "%0[0-9a-f]\\|%1[0-9a-f]\\|%7f" path)
      (error "Unsafe percent-encoded control byte in Paymos request path")))
  path)

(defun paymos--validate-timestamp (timestamp)
  "Validate Unix TIMESTAMP and return it as a canonical digit string."
  (let ((case-fold-search nil))
    (cond
     ((null timestamp)
      (number-to-string (floor (float-time))))
     ((integerp timestamp)
      (unless (>= timestamp 0)
        (error "Request timestamp must be non-negative"))
      (number-to-string timestamp))
     ((stringp timestamp)
      (unless (string-match-p "\\`\\(?:0\\|[1-9][0-9]*\\)\\'" timestamp)
        (error "Invalid request timestamp string"))
      timestamp)
     (t
      (error "Request timestamp must be an integer or digit string")))))

(defun paymos--validate-identifier (value label)
  "Validate Paymos identifier VALUE and report LABEL on failure."
  (let ((case-fold-search nil))
    (unless (and (stringp value)
                 (string-match-p "\\`[A-Za-z0-9_-]\\{1,128\\}\\'" value))
      (error "Invalid %s" label))
    value))

(defun paymos--rfc3986-encode (text)
  "Percent-encode TEXT per RFC 3986 using uppercase hexadecimal escapes."
  (let ((bytes (paymos--utf8-bytes text))
        (out nil))
    (dotimes (i (length bytes))
      (let ((b (aref bytes i)))
        (push (if (or (and (>= b ?A) (<= b ?Z))
                      (and (>= b ?a) (<= b ?z))
                      (and (>= b ?0) (<= b ?9))
                      (= b ?-) (= b ?.) (= b ?_) (= b ?~))
                  (char-to-string b)
                (format "%%%02X" b))
              out)))
    (apply #'concat (nreverse out))))

(defun paymos-canonicalize-query (params)
  "Format query alist PARAMS per Paymos RFC 3986 canonical rules.
Keys and repeated values are sorted lexicographically and prefixed
with a leading question mark when non-empty."
  (if (null params)
      ""
    (unless (listp params)
      (error "Query parameters must be an alist"))
    (let ((pairs nil))
      (dolist (pair params)
        (unless (consp pair)
          (error "Query parameter entry must be a cons cell"))
        (let* ((raw-key (car pair))
               (raw-val (cdr pair))
               (key (cond ((stringp raw-key) raw-key)
                          ((symbolp raw-key) (symbol-name raw-key))
                          (t (error "Query parameter key must be string or symbol")))))
          (when (or (string-empty-p key) (paymos--has-control-chars-p key))
            (error "Invalid query parameter key"))
          (when (not (null raw-val))
            (let ((vals (if (listp raw-val) raw-val (list raw-val))))
              (dolist (v vals)
                (let ((sv (cond ((stringp v) v)
                                ((integerp v) (number-to-string v))
                                (t (error "Invalid query parameter value")))))
                  (when (or (string-empty-p sv) (paymos--has-control-chars-p sv))
                    (error "Invalid query parameter value"))
                  (push (cons key sv) pairs)))))))
      (setq pairs
            (sort pairs
                  (lambda (a b)
                    (if (string= (car a) (car b))
                        (string< (cdr a) (cdr b))
                      (string< (car a) (car b))))))
      (if (null pairs)
          ""
        (concat "?"
                (mapconcat (lambda (kv)
                             (concat (paymos--rfc3986-encode (car kv))
                                     "="
                                     (paymos--rfc3986-encode (cdr kv))))
                           pairs "&"))))))

(defun paymos--validate-query (query)
  "Validate or canonicalize request QUERY into a canonical query string."
  (cond
   ((or (null query) (and (stringp query) (string-empty-p query)))
    "")
   ((listp query)
    (paymos-canonicalize-query query))
   ((stringp query)
    (unless (and (paymos--printable-ascii-token-p query)
                 (not (string-search "#" query)))
      (error "Invalid Paymos query string"))
    (let ((normalized (if (string-prefix-p "?" query)
                          query
                        (concat "?" query))))
      (when (string= normalized "?")
        (error "Empty query string after leading question mark"))
      normalized))
   (t
    (error "Query must be nil, a string, or an alist"))))

;;; Credential Resolution and Redaction

(defun paymos--eval-credential (value)
  "Resolve credential VALUE, invoking it when it is a function."
  (if (functionp value)
      (funcall value)
    value))

(defun paymos--auth-source-entries (&optional user)
  "Return `auth-source' entries for `paymos-base-url' and optional USER."
  (let* ((base (paymos--validate-base-url paymos-base-url))
         (host (url-host (url-generic-parse-url base)))
         (spec (list :host host :port '("https" "443") :max (if user 1 16))))
    (when user
      (setq spec (plist-put spec :user user)))
    (apply #'auth-source-search spec)))

(defun paymos--resolve-api-key (&optional explicit-key)
  "Resolve Paymos API key from EXPLICIT-KEY, `paymos-api-key', or auth."
  (let ((candidate (or explicit-key
                       (paymos--eval-credential paymos-api-key))))
    (unless candidate
      (let ((entries (paymos--auth-source-entries)))
        (while (and entries (null candidate))
          (let ((user (plist-get (car entries) :user)))
            (when (and (stringp user) (not (string= user "webhook")))
              (setq candidate user)))
          (setq entries (cdr entries)))))
    (unless (and (paymos--printable-ascii-token-p candidate)
                 (not (string-search ":" candidate)))
      (error "Missing or invalid Paymos API key"))
    candidate))

(defun paymos--resolve-api-secret (&optional explicit-secret api-key)
  "Resolve Paymos API secret from EXPLICIT-SECRET, config, or API-KEY auth."
  (let* ((candidate (or explicit-secret
                        (paymos--eval-credential paymos-api-secret)
                        (let ((entry (car (paymos--auth-source-entries api-key))))
                          (when entry
                            (paymos--eval-credential
                             (plist-get entry :secret)))))))
    (unless (and (stringp candidate)
                 (> (length candidate) 0)
                 (not (string-match-p "\\`[ \t\r\n]+\\'" candidate))
                 (not (paymos--has-control-chars-p candidate)))
      (error "Missing or invalid Paymos API secret"))
    candidate))

(defun paymos--resolve-webhook-secret (&optional explicit-secret)
  "Resolve webhook secret from EXPLICIT-SECRET, config, or `auth-source'."
  (or explicit-secret
      (paymos--eval-credential paymos-webhook-secret)
      (let ((entry (car (paymos--auth-source-entries "webhook"))))
        (when entry
          (paymos--eval-credential (plist-get entry :secret))))))

(defun paymos--redact-secrets (text &optional extra-secret)
  "Redact configured secrets from TEXT, plus optional EXTRA-SECRET."
  (let ((out (or text "")))
    (dolist (secret (list extra-secret
                          (and (stringp paymos-api-secret) paymos-api-secret)
                          (and (stringp paymos-webhook-secret)
                               paymos-webhook-secret)))
      (when (and (stringp secret) (> (length secret) 0))
        (setq out (replace-regexp-in-string
                   (regexp-quote secret) "[REDACTED]" out t t))))
    (let ((case-fold-search t))
      (setq out (replace-regexp-in-string
                 "\\b\\(?:sk_live\\|sk_test\\|rs_live\\|rs_test\\|whsec\\)_[A-Za-z0-9_-]+"
                 "[REDACTED]" out t t)))
    out))

(defun paymos--sanitize-display-text (text &optional extra-secret)
  "Sanitize TEXT for display, removing escapes and optional EXTRA-SECRET."
  (let* ((clean (replace-regexp-in-string "\e\\[[0-9;?]*[ -/]*[@-~]" ""
                                          (or text "")))
         (clean (replace-regexp-in-string "[\000-\010\013-\037\177]"
                                          "" clean)))
    (paymos--redact-secrets clean extra-secret)))

;;; Canonical Request Signing

(defun paymos-canonical-request (timestamp method path &optional query body)
  "Build the Paymos canonical signing string for TIMESTAMP, METHOD, PATH.
Optional QUERY is normalized with a leading question mark when
non-empty.  Optional BODY is hashed with lowercase hex SHA-256, or
left as an empty string when absent."
  (let* ((ts-str (paymos--validate-timestamp timestamp))
         (norm-method (paymos--validate-method method))
         (norm-path (paymos--validate-path path))
         (norm-query (paymos--validate-query query))
         (body-hash (cond
                     ((or (null body)
                          (and (stringp body) (= (length body) 0)))
                      "")
                     ((stringp body)
                      (paymos--sha256-hex body))
                     (t
                      (error "Request body must be nil or a string")))))
    (concat ts-str "\n" norm-method "\n" norm-path "\n"
            norm-query "\n" body-hash)))

(defun paymos-sign-request (method path &optional query body timestamp api-key api-secret)
  "Return signed Paymos HTTP headers for METHOD, PATH, QUERY, and BODY.
When TIMESTAMP is nil, use current Unix seconds.  When API-KEY or
API-SECRET is non-nil, override `paymos-api-key', `paymos-api-secret',
and `auth-source'."
  (let* ((ts-str (paymos--validate-timestamp timestamp))
         (canonical (paymos-canonical-request ts-str method path query body))
         (key (paymos--resolve-api-key api-key))
         (secret (paymos--resolve-api-secret api-secret key))
         (sig (base64-encode-string (paymos--hmac-sha256 secret canonical) t)))
    `(("Authorization" . ,(format "HMAC-SHA256 %s:%s" key sig))
      ("X-Request-Timestamp" . ,ts-str))))

;;; Offline Webhook Signing and Verification

(defun paymos-sign-webhook (payload secret &optional timestamp)
  "Create a Paymos X-Webhook-Signature header for PAYLOAD and SECRET.
When TIMESTAMP is nil, use current Unix seconds."
  (unless (stringp payload)
    (error "Webhook payload must be a string"))
  (unless (and (stringp secret)
               (> (length secret) 0)
               (not (string-match-p "\\`[ \t\r\n]+\\'" secret)))
    (error "Webhook secret must be a non-empty string"))
  (let* ((ts-str (paymos--validate-timestamp timestamp))
         (signed (concat (paymos--utf8-bytes ts-str)
                         "."
                         (paymos--utf8-bytes payload)))
         (sig (paymos--hmac-sha256-hex secret signed)))
    (format "t=%s,v1=%s" ts-str sig)))

(defun paymos--parse-webhook-header (header)
  "Parse X-Webhook-Signature HEADER into a (timestamp . signatures) cons.
Return nil when HEADER is malformed or oversized, or has unknown keys,
duplicate timestamps, whitespace inside fields, or invalid signatures."
  (let ((case-fold-search nil))
    (when (and (stringp header)
               (> (string-bytes header) 0)
               (<= (string-bytes header) paymos--max-webhook-header-bytes)
               (not (paymos--has-control-chars-p header))
               (not (string-prefix-p " " header))
               (not (string-suffix-p " " header)))
      (let ((parts (split-string header ","))
            (timestamp nil)
            (timestamp-count 0)
            (signatures nil)
            (valid t)
            (first t))
        (dolist (raw-part parts)
          (when valid
            (let ((part (if (and (not first) (string-prefix-p " " raw-part))
                            (substring raw-part 1)
                          raw-part)))
              (setq first nil)
              (cond
               ((string-match "\\`t=\\(0\\|[1-9][0-9]*\\)\\'" part)
                (setq timestamp-count (1+ timestamp-count))
                (if (> timestamp-count 1)
                    (setq valid nil)
                  (setq timestamp (string-to-number (match-string 1 part)))))
               ((string-match "\\`v1=\\([0-9a-f]\\{64\\}\\)\\'" part)
                (push (match-string 1 part) signatures)
                (when (> (length signatures) paymos--max-webhook-signatures)
                  (setq valid nil)))
               (t
                (setq valid nil))))))
        (when (and valid
                   (= timestamp-count 1)
                   (integerp timestamp)
                   (>= timestamp 0)
                   signatures)
          (cons timestamp (nreverse signatures)))))))

(defun paymos-verify-webhook (payload signature-header &optional secret tolerance now)
  "Verify Paymos webhook PAYLOAD against SIGNATURE-HEADER.
Use optional SECRET instead of `paymos-webhook-secret' and
`auth-source'.  Use optional TOLERANCE instead of
`paymos-webhook-tolerance', and optional NOW instead of current Unix
seconds.  Return t when valid, or nil on any failure."
  (let* ((resolved-secret (condition-case nil
                              (paymos--resolve-webhook-secret secret)
                            (error nil)))
         (tol (if (null tolerance) paymos-webhook-tolerance tolerance))
         (current (if (null now) (floor (float-time)) now))
         (parsed (paymos--parse-webhook-header signature-header)))
    (if (not (and (stringp payload)
                  (stringp resolved-secret)
                  (> (length resolved-secret) 0)
                  (not (string-match-p "\\`[ \t\r\n]+\\'" resolved-secret))
                  (integerp tol)
                  (>= tol 0)
                  (integerp current)
                  parsed))
        nil
      (let* ((ts (car parsed))
             (candidates (cdr parsed)))
        (if (> (abs (- current ts)) tol)
            nil
          (let* ((signed (concat (paymos--utf8-bytes (number-to-string ts))
                                 "."
                                 (paymos--utf8-bytes payload)))
                 (expected (paymos--hmac-sha256-hex resolved-secret signed))
                 (matched nil))
            (dolist (candidate candidates)
              (when (paymos--constant-time-equal candidate expected)
                (setq matched t)))
            matched))))))

(defun paymos-parse-verified-webhook (payload signature-header &optional secret tolerance now)
  "Verify webhook PAYLOAD with SIGNATURE-HEADER and decode its JSON.
Pass optional SECRET, TOLERANCE, and NOW to `paymos-verify-webhook'.
Signal an error on invalid signature or non-object JSON."
  (unless (paymos-verify-webhook payload signature-header secret tolerance now)
    (error "Invalid Paymos webhook signature"))
  (let* ((text (if (multibyte-string-p payload)
                   payload
                 (decode-coding-string payload 'utf-8-unix t)))
         (parsed (condition-case nil
                     (paymos--json-parse text)
                   (error
                    (error "Invalid Paymos webhook JSON payload")))))
    (unless (and (consp parsed)
                 (null (cdr (last parsed)))
                 (cl-every (lambda (entry)
                             (and (consp entry) (symbolp (car entry))))
                           parsed))
      (error "Paymos webhook payload must be a JSON object"))
    parsed))

;;; JSON Helpers

(defun paymos--normalize-json-object (obj)
  "Normalize Lisp OBJ into a form suitable for `json-serialize'."
  (cond
   ((null obj) nil)
   ((vectorp obj)
    (vconcat (mapcar #'paymos--normalize-json-object (append obj nil))))
   ((and (consp obj)
         (null (cdr (last obj)))
         (cl-every (lambda (pair)
                     (and (consp pair)
                          (or (symbolp (car pair))
                              (stringp (car pair)))))
                   obj))
    (mapcar (lambda (pair)
              (let ((k (car pair))
                    (v (cdr pair)))
                (cons (if (stringp k) (intern k) k)
                      (paymos--normalize-json-object v))))
            obj))
   ((listp obj)
    (vconcat (mapcar #'paymos--normalize-json-object obj)))
   (t obj)))

(defun paymos--json-encode (obj)
  "Serialize Lisp OBJ into a UTF-8 JSON string."
  (let ((normalized (paymos--normalize-json-object obj)))
    (if (fboundp 'json-serialize)
        (json-serialize normalized :null-object :null :false-object :false)
      (let ((json-null :null)
            (json-false :false))
        (json-encode normalized)))))

(defun paymos--json-parse (text)
  "Parse JSON string TEXT into Lisp objects.
Decode each object as a symbol-keyed alist, each array as a list,
null as nil, and false as `:false'."
  (if (fboundp 'json-parse-string)
      (json-parse-string text
                         :object-type 'alist
                         :array-type 'list
                         :null-object nil
                         :false-object :false)
    (let ((json-object-type 'alist)
          (json-array-type 'list)
          (json-key-type 'symbol)
          (json-null nil)
          (json-false :false))
      (with-temp-buffer
        (insert text)
        (goto-char (point-min))
        (let ((val (json-read)))
          (skip-chars-forward " \t\r\n")
          (unless (eobp)
            (error "Trailing data after JSON document"))
          val)))))

(defun paymos--field (obj key)
  "Return the value in parsed JSON alist OBJ for symbol KEY."
  (when (listp obj)
    (let ((cell (or (assq key obj)
                    (and (symbolp key)
                         (assoc (symbol-name key) obj)))))
      (cdr cell))))

;;; HTTPS Client

(defun paymos--validate-extra-headers (headers)
  "Validate optional HTTP HEADERS alist against injection and reserved names."
  (unless (listp headers)
    (error "Extra HTTP headers must be an alist"))
  (let ((case-fold-search nil)
        (out nil))
    (dolist (pair headers)
      (unless (and (consp pair)
                   (stringp (car pair))
                   (stringp (cdr pair))
                   (string-match-p
                    "\\`[!#$%&'*+.^_`|~0-9A-Za-z-]+\\'"
                    (car pair))
                   (not (paymos--has-control-chars-p (cdr pair))))
        (error "Invalid HTTP header entry"))
      (when (member (downcase (car pair)) paymos--reserved-headers)
        (error "Reserved HTTP header not allowed: %s" (car pair)))
      (push pair out))
    (nreverse out)))

(defun paymos--parse-http-response (buf &optional active-secret)
  "Parse HTTP status and JSON body from retrieval buffer BUF.
Optional ACTIVE-SECRET is redacted from any reported error detail."
  (with-current-buffer buf
    (let ((case-fold-search nil)
          (status (and (boundp 'url-http-response-status)
                       url-http-response-status))
          (body-start nil))
      (goto-char (point-min))
      (unless (integerp status)
        (when (looking-at "HTTP/[0-9.]+ \\([0-9]\\{3\\}\\)")
          (setq status (string-to-number (match-string 1)))))
      (cond
       ((and (boundp 'url-http-end-of-headers)
             (or (integerp url-http-end-of-headers)
                 (markerp url-http-end-of-headers)))
        (setq body-start url-http-end-of-headers))
       ((re-search-forward "\r?\n\r?\n" nil t)
        (setq body-start (point)))
       (t
        (error "Paymos API returned malformed HTTP response")))
      (unless (integerp status)
        (error "Paymos API returned malformed HTTP status"))
      (when (and (>= status 300) (< status 400))
        (error "Paymos API redirect refused (HTTP %d)" status))
      (let* ((raw-body (buffer-substring-no-properties body-start (point-max)))
             (body-text (if (multibyte-string-p raw-body)
                            raw-body
                          (decode-coding-string raw-body 'utf-8-unix t)))
             (trimmed (string-trim body-text)))
        (if (and (>= status 200) (< status 300))
            (if (string-empty-p trimmed)
                nil
              (condition-case nil
                  (paymos--json-parse trimmed)
                (error
                 (error "Paymos API returned invalid JSON (HTTP %d)" status))))
          (let* ((problem (condition-case nil
                              (and (not (string-empty-p trimmed))
                                   (paymos--json-parse trimmed))
                            (error nil)))
                 (code (paymos--field problem 'code))
                 (detail (or (paymos--field problem 'detail)
                             (paymos--field problem 'title)
                             "Request failed"))
                 (safe-code (if (and (stringp code) (not (string-empty-p code)))
                                (format " %s"
                                        (paymos--sanitize-display-text
                                         code active-secret))
                              ""))
                 (safe-detail (paymos--sanitize-display-text
                               (format "%s" detail) active-secret)))
            (error "Paymos API error (HTTP %d%s): %s"
                   status safe-code safe-detail)))))))

(defun paymos-request (method path &optional query body unauthenticated extra-headers)
  "Send an HTTPS request to the Paymos API for METHOD and PATH.
Optional QUERY may be a query string or parameter alist.  Optional
BODY may be a JSON string or Lisp object to serialize.  When
UNAUTHENTICATED is non-nil, omit HMAC signing headers.  Optional
EXTRA-HEADERS is an alist of additional HTTP headers."
  (unless (and (integerp paymos-request-timeout) (> paymos-request-timeout 0))
    (error "Paymos request timeout must be a positive integer"))
  (let* ((base-url (paymos--validate-base-url paymos-base-url))
         (norm-method (paymos--validate-method method))
         (norm-path (paymos--validate-path path))
         (norm-query (paymos--validate-query query))
         (body-bytes (cond
                      ((or (null body)
                           (and (stringp body) (= (length body) 0)))
                       nil)
                      ((stringp body)
                       (paymos--utf8-bytes body))
                      (t
                       (paymos--utf8-bytes (paymos--json-encode body)))))
         (body-for-sign (or body-bytes ""))
         (active-key (unless unauthenticated
                       (paymos--resolve-api-key)))
         (active-secret (unless unauthenticated
                          (paymos--resolve-api-secret nil active-key)))
         (auth-headers (unless unauthenticated
                         (paymos-sign-request norm-method norm-path
                                              norm-query body-for-sign
                                              nil active-key active-secret)))
         (validated-extra (paymos--validate-extra-headers extra-headers))
         (raw-headers (append
                       (when body-bytes
                         '(("Content-Type" . "application/json; charset=utf-8")))
                       auth-headers
                       validated-extra))
         (headers (mapcar (lambda (pair)
                            (cons (paymos--utf8-bytes (car pair))
                                  (paymos--utf8-bytes (cdr pair))))
                          raw-headers))
         (req-method (paymos--utf8-bytes norm-method))
         (full-url (paymos--utf8-bytes (concat base-url norm-path norm-query)))
         (accept-str (paymos--utf8-bytes "application/json"))
         (user-agent-str (paymos--utf8-bytes
                          (format "paymos-emacs/%s" paymos-version)))
         (auth-sources nil)
         (url-request-noninteractive t)
         (url-http-real-basic-auth-storage nil)
         (url-mime-accept-string accept-str)
         (url-user-agent user-agent-str)
         (url-request-method req-method)
         (url-request-extra-headers headers)
         (url-request-data body-bytes)
         (url-max-redirections 0)
         (url-automatic-caching nil)
         (url-show-status nil)
         (gnutls-verify-error t)
         (buf (url-retrieve-synchronously full-url t t paymos-request-timeout)))
    (unless (buffer-live-p buf)
      (error "Paymos API request failed with no response"))
    (unwind-protect
        (paymos--parse-http-response buf active-secret)
      (when (buffer-live-p buf)
        (kill-buffer buf)))))

;;; Interactive Output Buffer

(define-derived-mode paymos-view-mode special-mode "Paymos"
  "Major mode for viewing sanitized Paymos API responses."
  :group 'paymos)

(defun paymos--display-lines (title lines)
  "Display TITLE and formatted LINES in the read-only \"*Paymos*\" buffer."
  (let ((buf (get-buffer-create paymos--buffer-name)))
    (with-current-buffer buf
      (paymos-view-mode)
      (let ((inhibit-read-only t))
        (erase-buffer)
        (insert (paymos--sanitize-display-text title) "\n")
        (insert (make-string (min 72 (max 10 (length title))) ?=) "\n\n")
        (dolist (line lines)
          (insert (paymos--sanitize-display-text line) "\n"))
        (goto-char (point-min))))
    (display-buffer buf)))

(defun paymos--format-invoice-lines (invoice)
  "Format parsed INVOICE alist into human-readable summary lines."
  (let* ((case-fold-search nil)
         (inv-id (paymos--field invoice 'invoice_id))
         (status (paymos--field invoice 'status))
         (project (paymos--field invoice 'project_id))
         (pay-url (paymos--field invoice 'payment_url))
         (order (paymos--field invoice 'order))
         (amount (or (paymos--field order 'amount)
                     (paymos--field invoice 'amount)))
         (currency (or (paymos--field order 'currency)
                       (paymos--field invoice 'currency)))
         (ext-id (or (paymos--field order 'external_id)
                     (paymos--field invoice 'external_order_id)))
         (is-test (paymos--field invoice 'is_test))
         (lines nil))
    (when inv-id (push (format "Invoice ID:   %s" inv-id) lines))
    (when status (push (format "Status:       %s" status) lines))
    (when project (push (format "Project ID:   %s" project) lines))
    (when amount
      (push (format "Amount:       %s %s" amount (or currency "")) lines))
    (when ext-id (push (format "Order ID:     %s" ext-id) lines))
    (when (not (null is-test))
      (push (format "Environment:  %s"
                    (if (eq is-test :false) "Production" "Sandbox"))
            lines))
    (when pay-url (push (format "Payment URL:  %s" pay-url) lines))
    (when (and (stringp inv-id)
               (string-match-p "\\`[A-Za-z0-9_-]\\{1,128\\}\\'" inv-id))
      (push (format "Checkout URL: %s" (paymos-checkout-url inv-id)) lines))
    (nreverse lines)))

;;; Public Commands and API Functions

;;;###autoload
(defun paymos-checkout-url (invoice-id)
  "Return the hosted Paymos checkout URL for INVOICE-ID.
Validate INVOICE-ID against \"^[A-Za-z0-9_-]{1,128}$\" before forming
the URL.  When called interactively, display and copy the URL."
  (interactive (list (read-string "Invoice ID: ")))
  (let* ((safe-id (paymos--validate-identifier invoice-id "invoice ID"))
         (url (format "https://checkout.paymos.io/invoice/%s" safe-id)))
    (when (called-interactively-p 'interactive)
      (kill-new url)
      (message "Paymos checkout URL copied: %s" url))
    url))

;;;###autoload
(defun paymos-system-time ()
  "Fetch the current Paymos API server time via GET /v1/time.
Return the parsed JSON alist.  When called interactively, display
the UTC time in the \"*Paymos*\" buffer."
  (interactive)
  (let ((result (paymos-request "GET" "/v1/time" nil nil t)))
    (when (called-interactively-p 'interactive)
      (let* ((ts (or (paymos--field result 'server_time)
                     (paymos--field result 'unix_time)))
             (iso (if (integerp ts)
                      (format-time-string "%Y-%m-%dT%H:%M:%SZ"
                                          (seconds-to-time ts) t)
                    "unknown")))
        (paymos--display-lines
         "Paymos Server Time"
         (list (format "Unix seconds: %s" (or ts "unknown"))
               (format "UTC time:     %s" iso)))))
    result))

;;;###autoload
(defun paymos-create-invoice (project-id amount currency external-order-id &optional network customer-fee-percent client-id products)
  "Create a Paymos invoice via POST /v1/invoices.
Use PROJECT-ID for the merchant project (\"prj_*\"), AMOUNT as a
decimal string in CURRENCY (45 fiat codes or 5 crypto assets), and
EXTERNAL-ORDER-ID for idempotency.  Pass optional NETWORK from
`paymos-deposit-networks' to lock a crypto network.  Send optional
CUSTOMER-FEE-PERCENT (0 to 100), CLIENT-ID, and PRODUCTS when non-nil."
  (interactive
   (let* ((prj (read-string "Project ID (prj_...): "))
          (amt (read-string "Amount (e.g. 50.00): "))
          (cur (upcase (string-trim (read-string "Currency (e.g. USD or USDT): "))))
          (ext (read-string "External order ID: "))
          (net (upcase (string-trim (read-string "Network (optional, blank for fiat): ")))))
     (list prj amt cur ext (unless (string-empty-p net) net))))
  (let ((case-fold-search nil))
    (paymos--validate-identifier project-id "project ID")
    (unless (and (stringp amount)
                 (string-match-p "\\`[0-9]+\\(?:\\.[0-9]+\\)?\\'" amount))
      (error "Invalid invoice amount"))
    (unless (and (stringp currency)
                 (string-match-p "\\`[A-Z0-9]\\{3,8\\}\\'" currency))
      (error "Invalid invoice currency"))
    (unless (and (stringp external-order-id)
                 (> (length external-order-id) 0)
                 (<= (length external-order-id) 128)
                 (not (paymos--has-control-chars-p external-order-id)))
      (error "Invalid external order ID")))
  (let ((payload `((project_id . ,project-id)
                   (amount . ,amount)
                   (currency . ,currency)
                   (external_order_id . ,external-order-id))))
    (when (and network (not (equal network "")))
      (unless (and (stringp network)
                   (member network paymos-deposit-networks))
        (error "Unsupported Paymos deposit network: %s" network))
      (setq payload (append payload `((network . ,network)))))
    (when (not (null customer-fee-percent))
      (unless (and (integerp customer-fee-percent)
                   (>= customer-fee-percent 0)
                   (<= customer-fee-percent 100))
        (error "Customer fee percent must be an integer between 0 and 100"))
      (setq payload (append payload
                            `((customer_fee_percent . ,customer-fee-percent)))))
    (when (and client-id (not (equal client-id "")))
      (unless (and (stringp client-id)
                   (not (paymos--has-control-chars-p client-id)))
        (error "Invalid client ID"))
      (setq payload (append payload `((client_id . ,client-id)))))
    (when products
      (setq payload (append payload `((products . ,(vconcat products))))))
    (let ((result (paymos-request "POST" "/v1/invoices" nil payload)))
      (when (called-interactively-p 'interactive)
        (paymos--display-lines "Paymos Invoice Created"
                               (paymos--format-invoice-lines result)))
      result)))

;;;###autoload
(defun paymos-get-invoice (invoice-id)
  "Fetch Paymos invoice INVOICE-ID via GET /v1/invoices/{id}.
Return the parsed JSON alist.  When called interactively, display
the invoice summary in \"*Paymos*\"."
  (interactive (list (read-string "Invoice ID: ")))
  (let* ((safe-id (paymos--validate-identifier invoice-id "invoice ID"))
         (result (paymos-request "GET" (format "/v1/invoices/%s" safe-id))))
    (when (called-interactively-p 'interactive)
      (paymos--display-lines "Paymos Invoice"
                             (paymos--format-invoice-lines result)))
    result))

;;;###autoload
(defun paymos-list-invoices (&optional params)
  "List Paymos invoices via GET /v1/invoices with optional PARAMS.
PARAMS is an alist of query filters such as `limit', `cursor',
`project_id', and `status'.  Return the parsed JSON alist."
  (interactive
   (let* ((prj (string-trim (read-string "Project ID filter (optional): ")))
          (status (string-trim (read-string "Status filter (optional): ")))
          (lim-str (string-trim (read-string "Limit (default 20): ")))
          (lim (if (string-match-p "\\`[1-9][0-9]*\\'" lim-str)
                   (string-to-number lim-str)
                 20))
          (filters `((limit . ,lim))))
     (unless (string-empty-p prj)
       (push (cons 'project_id prj) filters))
     (unless (string-empty-p status)
       (push (cons 'status status) filters))
     (list filters)))
  (let ((result (paymos-request "GET" "/v1/invoices" params)))
    (when (called-interactively-p 'interactive)
      (let* ((items (paymos--field result 'items))
             (next-cursor (paymos--field result 'next_cursor))
             (lines (if (null items)
                        '("No invoices returned.")
                      (mapcar
                       (lambda (item)
                         (let* ((id (or (paymos--field item 'invoice_id) "?"))
                                (st (or (paymos--field item 'status) "?"))
                                (ord (paymos--field item 'order))
                                (amt (or (paymos--field ord 'amount)
                                         (paymos--field item 'amount) "?"))
                                (cur (or (paymos--field ord 'currency)
                                         (paymos--field item 'currency) "")))
                           (format "%-28s  %-16s  %s %s" id st amt cur)))
                       items))))
        (when next-cursor
          (setq lines (append lines
                              (list "" (format "Next cursor: %s" next-cursor)))))
        (paymos--display-lines "Paymos Invoices" lines)))
    result))

;;;###autoload
(defun paymos-cancel-invoice (invoice-id &optional reason)
  "Cancel Paymos invoice INVOICE-ID via POST /v1/invoices/{id}/cancel.
Send optional REASON as the JSON cancellation reason when non-nil;
omit the POST body when nil.  Return the parsed JSON alist."
  (interactive
   (list (read-string "Invoice ID to cancel: ")
         (read-string "Cancellation reason: ")))
  (let* ((safe-id (paymos--validate-identifier invoice-id "invoice ID"))
         (body (when (not (null reason))
                 (unless (and (stringp reason)
                              (> (length (string-trim reason)) 0)
                              (<= (length reason) 500)
                              (not (paymos--has-control-chars-p reason)))
                   (error "Cancellation reason must be 1 to 500 characters"))
                 `((reason . ,reason))))
         (result (paymos-request "POST"
                                 (format "/v1/invoices/%s/cancel" safe-id)
                                 nil body)))
    (when (called-interactively-p 'interactive)
      (paymos--display-lines "Paymos Invoice Cancelled"
                             (paymos--format-invoice-lines result)))
    result))

;;;###autoload
(defun paymos-get-balances ()
  "Fetch merchant balances via GET /v1/balances.
Use a Payout (\"rk_live_*\" or \"rk_test_*\") API key.  Return the
parsed JSON response."
  (interactive)
  (let ((result (paymos-request "GET" "/v1/balances")))
    (when (called-interactively-p 'interactive)
      (let* ((rows (or (paymos--field result 'balances)
                       (and (listp result) result)))
             (lines (if (null rows)
                        '("No balances available.")
                      (mapcar
                       (lambda (entry)
                         (format "%-6s  available: %s"
                                 (or (paymos--field entry 'currency) "?")
                                 (or (paymos--field entry 'available) "0")))
                       rows))))
        (paymos--display-lines "Paymos Balances" lines)))
    result))

;;;###autoload
(defun paymos-verify-webhook-signature (signature-header &optional secret tolerance)
  "Verify current region or buffer against SIGNATURE-HEADER.
Use optional SECRET instead of `paymos-webhook-secret' and
`auth-source', or prompt via `read-passwd' interactively.  Use
optional TOLERANCE instead of `paymos-webhook-tolerance'.  Return
non-nil when the signature is valid."
  (interactive
   (list (read-string "X-Webhook-Signature header: ")
         (or (paymos--resolve-webhook-secret)
             (read-passwd "Paymos webhook secret: "))
         paymos-webhook-tolerance))
  (let* ((payload (if (use-region-p)
                      (buffer-substring-no-properties
                       (region-beginning) (region-end))
                    (buffer-substring-no-properties
                     (point-min) (point-max))))
         (valid (paymos-verify-webhook payload signature-header
                                       secret tolerance)))
    (when (called-interactively-p 'interactive)
      (if valid
          (message "Paymos webhook signature is valid")
        (message "Paymos webhook signature verification failed")))
    valid))

(provide 'paymos)
;;; paymos.el ends here
