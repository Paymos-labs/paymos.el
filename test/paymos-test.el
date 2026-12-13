;;; paymos-test.el --- ERT test suite for paymos -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Paymos Labs

;; Author: Alex Volkov <alex@paymos.io>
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

;; Comprehensive ERT test suite for `paymos'.  Pins RFC 6234 SHA-256,
;; RFC 4231 HMAC-SHA256, all 20 canonical Paymos conformance vectors
;; (3 request signing, 1 canonical webhook, and 16 TON webhook vectors),
;; security fail-closed guards, metadata constants, and mocked HTTPS
;; client behavior.

;;; Code:

(require 'auth-source)
(require 'cl-lib)
(require 'ert)
(require 'gnutls)
(require 'paymos)
(require 'url)
(require 'url-auth)
(require 'url-http)

;;; Test Helpers

(defun paymos-test--make-http-buffer (status body &optional extra-headers)
  "Create a mock HTTP response buffer for STATUS, BODY, EXTRA-HEADERS."
  (let ((buf (generate-new-buffer " *paymos-test-http*")))
    (with-current-buffer buf
      (set-buffer-multibyte nil)
      (insert (format "HTTP/1.1 %d OK\r\n" status))
      (insert "Content-Type: application/json; charset=utf-8\r\n")
      (when extra-headers
        (insert extra-headers))
      (insert "\r\n")
      (setq-local url-http-end-of-headers (point-marker))
      (setq-local url-http-response-status status)
      (when body
        (insert (paymos--utf8-bytes body))))
    buf))

(defun paymos-test--deep-get (alist path)
  "Walk parsed JSON ALIST along symbol list PATH."
  (let ((cur alist))
    (dolist (key path cur)
      (setq cur (paymos--field cur key)))))

;;; 1. RFC 6234 SHA-256, RFC 4231 HMAC-SHA256, and Constant-Time Compare

(ert-deftest paymos-test-sha256-and-hmac-rfc4231 ()
  "Verify built-in SHA-256 and pure-Elisp RFC 2104 HMAC-SHA256 vectors."
  (should (equal (paymos--sha256-hex "")
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
  (should (equal (paymos--sha256-hex "abc")
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
  ;; RFC 4231 Case 1: 20 bytes of 0x0b, "Hi There"
  (should (equal (paymos--hmac-sha256-hex (make-string 20 #x0b) "Hi There")
                 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"))
  ;; RFC 4231 Case 2: "Jefe", "what do ya want for nothing?"
  (should (equal (paymos--hmac-sha256-hex "Jefe" "what do ya want for nothing?")
                 "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))
  ;; RFC 4231 Case 3: 20 bytes of 0xaa, 50 bytes of 0xdd (raw unibyte)
  (let ((key (unibyte-string #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa
                             #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa #xaa))
        (msg (apply #'unibyte-string (make-list 50 #xdd))))
    (should (equal (paymos--hmac-sha256-hex key msg)
                   "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")))
  ;; RFC 4231 Case 6: 131-byte key (> 64-byte block size -> hashed first)
  (let ((long-key (apply #'unibyte-string (make-list 131 #xaa))))
    (should (equal (paymos--hmac-sha256-hex
                    long-key
                    "Test Using Larger Than Block-Size Key - Hash Key First")
                   "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"))
    ;; RFC 4231 Case 7: 131-byte key and > 64-byte message
    (should (equal (paymos--hmac-sha256-hex
                    long-key
                    (concat "This is a test using a larger than block-size key "
                            "and a larger than block-size data. The key needs "
                            "to be hashed before being used by the HMAC "
                            "algorithm."))
                   "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"))))

(ert-deftest paymos-test-hmac-boundary-and-multibyte ()
  "Verify HMAC boundary keys and multibyte ASCII unibyte conversion."
  ;; Boundary HMAC keys: empty, 64-byte exact block, 65-byte > block, '<' char
  (should (equal (paymos--hmac-sha256-hex "" "abc")
                 "fd7adb152c05ef80dccf50a1fa4c05d5a3ec6da95575fc312ae7c5d091836351"))
  (should (equal (paymos--hmac-sha256-hex (make-string 64 ?k) "payload")
                 "825fe496b2f55f2c6a78d8e3f21cff15b59fc2bcd437be6f7bda2fb2c4d8a9f4"))
  (should (equal (paymos--hmac-sha256-hex (make-string 65 ?k) "payload")
                 "bd24b45a850e5df5a7f21642c7f47ace8444900a95d1eb8284553e273b262d22"))
  (should (equal (paymos--hmac-sha256-hex "key<with<angle" "message")
                 "1e0c19b07b549213ec454604b4fac8df909237a8f60a63570775ace23854f302"))
  ;; Multibyte ASCII inputs must convert to true unibyte byte strings
  (let ((mb-abc (string-to-multibyte "abc"))
        (mb-long-key (string-to-multibyte (make-string 80 ?a)))
        (mb-lt-key (string-to-multibyte "key<with<angle"))
        (mb-msg (string-to-multibyte "message"))
        (mb-ts (string-to-multibyte "1700000000"))
        (mb-body (string-to-multibyte "{\"amount\":\"10.00\"}")))
    (should-not (multibyte-string-p (paymos--utf8-bytes mb-abc)))
    (should (equal (paymos--hmac-sha256-hex mb-long-key mb-abc)
                   "7ffa335b0b130f3a611a47bda6dbe7aa82751ecdb4e8da0877bb88bf787005b4"))
    (should (equal (paymos--hmac-sha256-hex mb-lt-key mb-msg)
                   "1e0c19b07b549213ec454604b4fac8df909237a8f60a63570775ace23854f302"))
    (let ((hdrs (paymos-sign-request
                 (string-to-multibyte "POST")
                 (string-to-multibyte "/v1/invoices")
                 (string-to-multibyte "")
                 mb-body mb-ts
                 (string-to-multibyte "pk_test_key")
                 (string-to-multibyte "sk_test_secret"))))
      (should (equal (cdr (assoc "Authorization" hdrs))
                     "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")))
    (let* ((wh-hdr (paymos-sign-webhook mb-body mb-long-key mb-ts)))
      (should (paymos-verify-webhook mb-body wh-hdr mb-long-key 300 1700000000)))))

(ert-deftest paymos-test-constant-time-equal ()
  "Verify constant-time byte comparison handles all boundary cases."
  (should (paymos--constant-time-equal "abcdef" "abcdef"))
  (should (paymos--constant-time-equal "" ""))
  (should-not (paymos--constant-time-equal "abcdef" "abcdeg"))
  (should-not (paymos--constant-time-equal "abcdef" "bbcdef"))
  (should-not (paymos--constant-time-equal "abc" "abcd"))
  (should-not (paymos--constant-time-equal "abcd" "abc"))
  (should-not (paymos--constant-time-equal nil "abc")))

;;; 2. Official Paymos Conformance Vectors (ALL 20/20 Vectors)

(ert-deftest paymos-test-conformance-vector-01-post-signing ()
  "Pin Paymos conformance vector 1 of 20: post_signing."
  (let* ((body "{\"amount\":\"10.00\"}")
         (canonical (paymos-canonical-request
                     "1700000000" "POST" "/v1/invoices" "" body))
         (hdrs (paymos-sign-request
                "POST" "/v1/invoices" "" body "1700000000"
                "pk_test_key" "sk_test_secret")))
    (should (equal (paymos--sha256-hex body)
                   "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"))
    (should (equal canonical
                   (concat "1700000000\nPOST\n/v1/invoices\n\n"
                           "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53")))
    (should (equal (cdr (assoc "X-Request-Timestamp" hdrs)) "1700000000"))
    (should (equal (cdr (assoc "Authorization" hdrs))
                   "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="))))

(ert-deftest paymos-test-conformance-vector-02-post-empty-body ()
  "Pin Paymos conformance vector 2 of 20: post_empty_body_signing."
  (let* ((path "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel")
         (canonical (paymos-canonical-request "1700000000" "POST" path "" ""))
         (hdrs-empty (paymos-sign-request
                      "POST" path "" "" 1700000000
                      "pk_test_key" "sk_test_secret"))
         (hdrs-nil (paymos-sign-request
                    "POST" path nil nil 1700000000
                    "pk_test_key" "sk_test_secret")))
    (should (equal canonical (concat "1700000000\nPOST\n" path "\n\n")))
    (should-not (string-search "e3b0c442" canonical))
    (should (equal (cdr (assoc "Authorization" hdrs-empty))
                   "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="))
    (should (equal (cdr (assoc "Authorization" hdrs-nil))
                   "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="))))

(ert-deftest paymos-test-conformance-vector-03-get-query-signing ()
  "Pin Paymos conformance vector 3 of 20: get_query_signing."
  (let* ((query (paymos-canonicalize-query
                 '((status . ("paid_over" "paid"))
                   (project_id . "prj/a")
                   (limit . 50))))
         (query-repeated (paymos-canonicalize-query
                          '((status . "paid_over")
                            (project_id . "prj/a")
                            (limit . 50)
                            (status . "paid"))))
         (hdrs (paymos-sign-request
                "GET" "/v1/invoices" query "" 1700000000
                "pk_test_key" "sk_test_secret")))
    (should (equal query
                   "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"))
    (should (equal query-repeated query))
    (should (equal (cdr (assoc "X-Request-Timestamp" hdrs)) "1700000000"))
    (should (equal (cdr (assoc "Authorization" hdrs))
                   "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="))))

(ert-deftest paymos-test-conformance-vector-04-webhook-dual-v1 ()
  "Pin Paymos conformance vector 4 of 20: canonical webhook with dual v1."
  (let* ((secret "whsec_test_secret")
         (body (concat "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\","
                       "\"version\":1,\"occurred_at\":1700000000,"
                       "\"data\":{\"invoice_id\":\"inv_123\"}}"))
         (expected-sig
          "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")
         (header
          (concat
           "t=1700000000,"
           "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
           "v1=" expected-sig)))
    (should (equal (paymos-sign-webhook body secret 1700000000)
                   (concat "t=1700000000,v1=" expected-sig)))
    (should (paymos-verify-webhook body header secret 300 1700000000))
    (let ((ev (paymos-parse-verified-webhook body header secret 300 1700000000)))
      (should (equal (paymos--field ev 'event_id) "evt_123"))
      (should (equal (paymos--field ev 'event_type) "invoice.paid"))
      (should (equal (paymos-test--deep-get ev '(data invoice_id)) "inv_123")))))

(ert-deftest paymos-test-conformance-vectors-05-through-20-ton-webhooks ()
  "Pin Paymos conformance vectors 5 to 20: all 16 TON webhook vectors."
  (let* ((secret "whsec_sdk_fixture")
         (now 1700000000)
         (raw-addr
          "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e")
         (raw-contract
          "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe")
         (friendly-addr "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA")
         (friendly-contract "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs")
         (vectors
          (list
           (list "invoice_raw" "evt_invoice_raw" "invoice.paid" 1
                 "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c"
                 (concat "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\","
                         "\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"address\":\"" raw-addr "\","
                         "\"contract_address\":\"" raw-contract "\",\"expected\":\"10.50\"}}}")
                 (list (cons '(payment address) raw-addr)
                       (cons '(payment contract_address) raw-contract)
                       (cons '(payment expected) "10.50")
                       (cons '(payment network) "TON")
                       (cons '(is_test) :false)))
           (list "withdrawal_raw" "evt_withdrawal_raw" "withdrawal.completed" 1
                 "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26"
                 (concat "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\","
                         "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\""
                         raw-addr "\"}}")
                 (list (cons '(destination_address) raw-addr)
                       (cons '(amount) "10.50")
                       (cons '(network) "TON")
                       (cons '(is_test) :false)))
           (list "refund_raw" "evt_refund_raw" "withdrawal.completed" 1
                 "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649"
                 (concat "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\","
                         "\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\","
                         "\"external_order_id\":\"refund-order-1\",\"status\":\"completed\","
                         "\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\","
                         "\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\""
                         raw-addr "\",\"first_sender\":\"" raw-addr "\","
                         "\"created_at\":1700000000,\"completed_at\":1700000000}}")
                 (list (cons '(destination_address) raw-addr)
                       (cons '(first_sender) raw-addr)
                       (cons '(amount) "10.50")
                       (cons '(mode) "overpayment")
                       (cons '(is_final) t)
                       (cons '(is_test) :false)))
           (list "channel_deposit_raw" "evt_channel_deposit_raw"
                 "payment_channel.deposit.confirmed" 1
                 "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b"
                 (concat "{\"event_id\":\"evt_channel_deposit_raw\","
                         "\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
                         "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
                         "\"contract_address\":\"" raw-contract "\",\"source_address\":\""
                         raw-addr "\",\"destination_address\":\"" raw-addr "\"}}")
                 (list (cons '(contract_address) raw-contract)
                       (cons '(source_address) raw-addr)
                       (cons '(destination_address) raw-addr)
                       (cons '(gross) "10.50")
                       (cons '(is_test) :false)))
           (list "invoice_friendly" "evt_invoice_friendly" "invoice.paid" 1
                 "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3"
                 (concat "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\","
                         "\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"address\":\"" friendly-addr "\","
                         "\"contract_address\":\"" friendly-contract "\",\"expected\":\"10.50\"}}}")
                 (list (cons '(payment address) friendly-addr)
                       (cons '(payment contract_address) friendly-contract)
                       (cons '(payment expected) "10.50")
                       (cons '(is_test) :false)))
           (list "withdrawal_friendly" "evt_withdrawal_friendly" "withdrawal.completed" 1
                 "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e"
                 (concat "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\","
                         "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\""
                         friendly-addr "\"}}")
                 (list (cons '(destination_address) friendly-addr)
                       (cons '(amount) "10.50")
                       (cons '(is_test) :false)))
           (list "refund_friendly" "evt_refund_friendly" "withdrawal.completed" 1
                 "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b"
                 (concat "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\","
                         "\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\","
                         "\"external_order_id\":\"refund-order-1\",\"status\":\"completed\","
                         "\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\","
                         "\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\""
                         friendly-addr "\",\"first_sender\":\"" friendly-addr "\","
                         "\"created_at\":1700000000,\"completed_at\":1700000000,"
                         "\"type\":\"refund\",\"project_id\":\"prj_1\"}}")
                 (list (cons '(destination_address) friendly-addr)
                       (cons '(first_sender) friendly-addr)
                       (cons '(type) "refund")
                       (cons '(project_id) "prj_1")
                       (cons '(is_final) t)))
           (list "channel_deposit_friendly" "evt_channel_deposit_friendly"
                 "payment_channel.deposit.confirmed" 1
                 "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3"
                 (concat "{\"event_id\":\"evt_channel_deposit_friendly\","
                         "\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
                         "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
                         "\"contract_address\":\"" friendly-contract "\",\"source_address\":\""
                         friendly-addr "\",\"destination_address\":\"" friendly-addr "\"}}")
                 (list (cons '(contract_address) friendly-contract)
                       (cons '(source_address) friendly-addr)
                       (cons '(destination_address) friendly-addr)
                       (cons '(gross) "10.50")))
           (list "invoice_v1" "evt_invoice_v1" "invoice.paid" 1
                 "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196"
                 (concat "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\","
                         "\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"address\":\"" raw-addr "\","
                         "\"contract_address\":\"" raw-contract "\",\"expected\":\"10.50\"}}}")
                 (list (cons '(payment address) raw-addr)
                       (cons '(payment contract_address) raw-contract)))
           (list "withdrawal_v1" "evt_withdrawal_v1" "withdrawal.completed" 1
                 "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63"
                 (concat "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\","
                         "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\""
                         raw-addr "\"}}")
                 (list (cons '(destination_address) raw-addr)
                       (cons '(amount) "10.50")))
           (list "refund_v1" "evt_refund_v1" "withdrawal.completed" 1
                 "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba"
                 (concat "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\","
                         "\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\","
                         "\"amount\":\"10.50\",\"destination_address\":\"" raw-addr "\","
                         "\"first_sender\":\"" raw-addr "\"}}")
                 (list (cons '(type) "refund")
                       (cons '(invoice_id) "inv_1")
                       (cons '(first_sender) raw-addr)))
           (list "channel_deposit_v1" "evt_channel_deposit_v1"
                 "payment_channel.deposit.confirmed" 1
                 "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557"
                 (concat "{\"event_id\":\"evt_channel_deposit_v1\","
                         "\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
                         "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
                         "\"contract_address\":\"" raw-contract "\",\"source_address\":\""
                         raw-addr "\",\"destination_address\":\"" raw-addr "\"}}")
                 (list (cons '(contract_address) raw-contract)
                       (cons '(source_address) raw-addr)))
           (list "invoice_v2" "evt_invoice_v2" "invoice.paid" 2
                 "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea"
                 (concat "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\","
                         "\"version\":2,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\","
                         "\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"address\":\"" friendly-addr "\","
                         "\"contract_address\":\"" friendly-contract "\",\"expected\":\"10.50\"}}}")
                 (list (cons '(payment address) friendly-addr)
                       (cons '(payment contract_address) friendly-contract)))
           (list "withdrawal_v2" "evt_withdrawal_v2" "withdrawal.completed" 2
                 "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5"
                 (concat "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\","
                         "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\","
                         "\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\""
                         friendly-addr "\"}}")
                 (list (cons '(destination_address) friendly-addr)
                       (cons '(amount) "10.50")))
           (list "refund_v2" "evt_refund_v2" "withdrawal.completed" 2
                 "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276"
                 (concat "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\","
                         "\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\","
                         "\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\","
                         "\"amount\":\"10.50\",\"destination_address\":\"" friendly-addr "\","
                         "\"first_sender\":\"" friendly-addr "\"}}")
                 (list (cons '(type) "refund")
                       (cons '(invoice_id) "inv_1")
                       (cons '(first_sender) friendly-addr)))
           (list "channel_deposit_v2" "evt_channel_deposit_v2"
                 "payment_channel.deposit.confirmed" 2
                 "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f"
                 (concat "{\"event_id\":\"evt_channel_deposit_v2\","
                         "\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,"
                         "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
                         "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
                         "\"contract_address\":\"" friendly-contract "\",\"source_address\":\""
                         friendly-addr "\",\"destination_address\":\"" friendly-addr "\"}}")
                 (list (cons '(contract_address) friendly-contract)
                       (cons '(source_address) friendly-addr))))))
    (should (= (length vectors) 16))
    (dolist (vec vectors)
      (pcase-let ((`(,_name ,event-id ,event-type ,version ,hdr ,body ,expects) vec))
        (should (paymos-verify-webhook body hdr secret 300 now))
        (let* ((ev (paymos-parse-verified-webhook body hdr secret 300 now))
               (data (paymos--field ev 'data)))
          (should (equal (paymos--field ev 'event_id) event-id))
          (should (equal (paymos--field ev 'event_type) event-type))
          (should (equal (paymos--field ev 'version) version))
          (dolist (exp expects)
            (should (equal (paymos-test--deep-get data (car exp))
                           (cdr exp)))))))))

;;; 3. UTF-8 Bodies, Rotation, Replay Tolerance, and Fail-Closed Webhook Guards

(ert-deftest paymos-test-webhook-utf8-rotation-and-boundaries ()
  "Verify UTF-8 multibyte payloads, v1 rotation, and tolerance bounds."
  (let* ((secret "whsec_rotation_secret")
         (body (concat "{\"event_id\":\"evt_utf8\",\"event_type\":\"invoice.paid\","
                       "\"version\":1,\"occurred_at\":1700000000,"
                       "\"data\":{\"note\":\"Оплата €49.00 — 東京\"}}"))
         (hdr (paymos-sign-webhook body secret 1700000000))
         (sig (substring hdr (length "t=1700000000,v1=")))
         (dummy (make-string 64 ?0)))
    ;; UTF-8 multibyte body verifies and parses cleanly
    (should (paymos-verify-webhook body hdr secret 300 1700000000))
    (let ((ev (paymos-parse-verified-webhook body hdr secret 300 1700000000)))
      (should (equal (paymos-test--deep-get ev '(data note))
                     "Оплата €49.00 — 東京")))
    ;; Multiple v1 rotation: valid first, middle, or last (up to 16 entries)
    (should (paymos-verify-webhook
             body (format "t=1700000000,v1=%s,v1=%s,v1=%s" dummy sig dummy)
             secret 300 1700000000))
    (let ((sixteen (concat "t=1700000000,"
                           (mapconcat (lambda (_) (concat "v1=" dummy))
                                      (make-list 15 nil) ",")
                           ",v1=" sig))
          (seventeen (concat "t=1700000000,"
                             (mapconcat (lambda (_) (concat "v1=" dummy))
                                        (make-list 16 nil) ",")
                             ",v1=" sig)))
      (should (paymos-verify-webhook body sixteen secret 300 1700000000))
      (should-not (paymos-verify-webhook body seventeen secret 300 1700000000)))
    ;; Replay tolerance exact boundaries (|now - t| <= tolerance)
    (should (paymos-verify-webhook body hdr secret 300 1700000300))
    (should-not (paymos-verify-webhook body hdr secret 300 1700000301))
    (should (paymos-verify-webhook body hdr secret 300 1699999700))
    (should-not (paymos-verify-webhook body hdr secret 300 1699999699))
    (should (paymos-verify-webhook body hdr secret 0 1700000000))
    (should-not (paymos-verify-webhook body hdr secret 0 1700000001))
    ;; Negative tolerance fails closed
    (should-not (paymos-verify-webhook body hdr secret -1 1700000000))
    ;; Tampered payload fails
    (should-not (paymos-verify-webhook (concat body " ") hdr secret 300 1700000000))))

(ert-deftest paymos-test-webhook-fail-closed-malformed-headers ()
  "Reject malformed webhook headers, unknown keys, uppercase hex, whitespace."
  (let* ((secret "whsec_strict_test")
         (body "{\"event_id\":\"evt_1\"}")
         (hdr (paymos-sign-webhook body secret 1700000000))
         (sig (substring hdr (length "t=1700000000,v1=")))
         (bad-headers
          (list
           nil
           ""
           "   "
           ;; Duplicate t=
           (concat hdr ",t=1700000000")
           ;; Missing t= or missing v1=
           (concat "v1=" sig)
           "t=1700000000"
           ;; Non-digit, negative, plus-signed, or leading-zero t=
           (concat "t=1700000000abc,v1=" sig)
           (concat "t=-1700000000,v1=" sig)
           (concat "t=+1700000000,v1=" sig)
           (concat "t=01700000000,v1=" sig)
           ;; Uppercase hex or uppercase keys
           (concat "t=1700000000,v1=" (upcase sig))
           (concat "T=1700000000,v1=" sig)
           (concat "t=1700000000,V1=" sig)
           ;; Wrong length v1
           "t=1700000000,v1=abcd"
           (concat "t=1700000000,v1=" sig "0")
           ;; Unknown keys
           (concat hdr ",v2=" sig)
           (concat hdr ",foo=bar")
           ;; Whitespace inside fields or surrounding header or control chars
           (concat "t= 1700000000,v1=" sig)
           (concat "t =1700000000,v1=" sig)
           (concat "t=1700000000,v1= " sig)
           (concat "t=1700000000,v1 =" sig)
           (concat " " hdr)
           (concat hdr " ")
           (concat hdr "\r\n")
           (concat hdr "\0")
           (concat "t=1700000000,\u00a0v1=" sig)
           ;; Empty segments
           (concat hdr ",")
           (concat "," hdr)
           ;; Oversized header (> 4096 bytes)
           (concat hdr ",pad=" (make-string 4100 ?a)))))
    (dolist (bad bad-headers)
      (should-not (paymos-verify-webhook body bad secret 300 1700000000)))
    ;; Empty or whitespace-only secret rejected even when paymos-webhook-secret set
    (let ((paymos-webhook-secret secret))
      (should-not (paymos-verify-webhook body hdr "" 300 1700000000))
      (should-not (paymos-verify-webhook body hdr "   " 300 1700000000)))
    ;; Signed non-object JSON arrays/scalars must be rejected by parser
    (dolist (bad-json '("[{\"a\":1}]" "[[1,2]]" "[1,2]" "\"text\"" "123" "null"))
      (let ((signed-bad (paymos-sign-webhook bad-json secret 1700000000)))
        (should (paymos-verify-webhook bad-json signed-bad secret 300 1700000000))
        (should-error
         (paymos-parse-verified-webhook bad-json signed-bad secret 300 1700000000))))))

;;; 4. Injection Rejections, HTTPS Base URL Validation, and Checkout URLs

(ert-deftest paymos-test-signing-input-injection-rejections ()
  "Reject CRLF, NUL, control chars, bad paths, empty keys, bad timestamps."
  (should-error (paymos-sign-request "GET\r\n" "/v1/time" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time\r\nX-Evil: 1" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time\0" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "v1/time" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/../secret" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/%2e%2e/secret" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/.%2e/secret" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/%2E./secret" "" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "?a=1\r\n" "" 1700000000 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" -1 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1.5 "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" "01700000000" "pk_test_k" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1700000000 "" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1700000000 "pk_test:bad" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1700000000 "pk_test_k\r\n" "sk_test_s"))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1700000000 "pk_test_k" ""))
  (should-error (paymos-sign-request "GET" "/v1/time" "" "" 1700000000 "pk_test_k" "sk\r\n"))
  ;; Extra headers reject non-tchar names and reserved security headers
  (dolist (bad-hdr '(("Bad Header" . "v")
                     ("Bad:Header" . "v")
                     ("Host" . "evil.example")
                     ("Content-Length" . "0")
                     ("Transfer-Encoding" . "chunked")
                     ("Authorization" . "HMAC-SHA256 fake:sig")
                     ("X-Request-Timestamp" . "1")
                     ("Accept" . "text/plain")
                     ("User-Agent" . "evil")
                     ("Content-Type" . "text/plain")))
    (should-error (paymos--validate-extra-headers (list bad-hdr))))
  ;; Nested numeric lists must encode as JSON arrays, not alists
  (should (equal (paymos--json-encode '((1 2) (3 4))) "[[1,2],[3,4]]")))

(ert-deftest paymos-test-base-url-validation ()
  "Enforce HTTPS-only public DNS origin without userinfo, query, or fragment."
  (should (equal (paymos--validate-base-url "https://api.paymos.io")
                 "https://api.paymos.io"))
  (should (equal (paymos--validate-base-url "https://API.PAYMOS.IO/")
                 "https://api.paymos.io"))
  (should (equal (paymos--validate-base-url "https://api.paymos.io:443")
                 "https://api.paymos.io"))
  (should (equal (paymos--validate-base-url "https://api.paymos.io:8443")
                 "https://api.paymos.io:8443"))
  (dolist (bad '("http://api.paymos.io"
                 "ftp://api.paymos.io"
                 "https://user:pass@api.paymos.io"
                 "https://api.paymos.io/v1"
                 "https://api.paymos.io?foo=bar"
                 "https://api.paymos.io#frag"
                 "https://api.paymos.io\r\n"
                 "https://api.paymos.io\0"
                 "https://localhost"
                 "https://127.0.0.1"
                 "https://0x7f.0.0.1"
                 "https://[::1]"
                 "https://169.254.169.254"
                 "https://internal.local"
                 "https://checkout.paymos.io"
                 "https://paymos.io"))
    (should-error (paymos--validate-base-url bad))))

(ert-deftest paymos-test-checkout-url ()
  "Validate paymos-checkout-url strict identifier guard."
  (should (equal (paymos-checkout-url "inv_74BPZFhr9qy9Uz2fbRkdJX")
                 "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"))
  (let ((max-id (make-string 128 ?a)))
    (should (equal (paymos-checkout-url max-id)
                   (concat "https://checkout.paymos.io/invoice/" max-id))))
  (dolist (bad (list ""
                     (make-string 129 ?a)
                     "inv/123"
                     "inv..123"
                     "inv?x=1"
                     "inv#frag"
                     "inv 123"
                     "inv\r\n"
                     "inv%2f123"
                     "inv_€"))
    (should-error (paymos-checkout-url bad))))

;;; 5. Metadata Constants (5 Assets, 13 Deposit / 11 Withdrawal, 45 Fiat)

(ert-deftest paymos-test-metadata-constants ()
  "Verify exact 5 assets, 13 deposit / 11 withdrawal networks, 45 fiat."
  ;; 5 supported assets: 4 stablecoins (2 dec) + 1 gold-backed XAUT (6 dec)
  (should (= (length paymos-supported-assets) 5))
  (dolist (sym '("USDT" "USDC" "USD1" "DAI"))
    (let ((meta (cdr (assoc sym paymos-supported-assets))))
      (should (eq (alist-get 'kind meta) 'stablecoin))
      (should (= (alist-get 'decimals meta) 2))))
  (let ((xaut (cdr (assoc "XAUT" paymos-supported-assets))))
    (should (eq (alist-get 'kind xaut) 'gold-backed))
    (should (= (alist-get 'decimals xaut) 6)))
  ;; 13 deposit networks vs 11 withdrawal networks (NEAR & SUI deposit-only)
  (should (= (length paymos-deposit-networks) 13))
  (should (= (length paymos-withdrawal-networks) 11))
  (should (member "NEAR" paymos-deposit-networks))
  (should (member "SUI" paymos-deposit-networks))
  (should-not (member "NEAR" paymos-withdrawal-networks))
  (should-not (member "SUI" paymos-withdrawal-networks))
  (dolist (net paymos-withdrawal-networks)
    (should (member net paymos-deposit-networks)))
  ;; 45 ISO 4217 fiat currencies & exact minor units
  (should (= (length paymos-fiat-currencies) 45))
  (let ((zero-dec nil)
        (three-dec nil)
        (two-dec nil))
    (dolist (entry paymos-fiat-currencies)
      (pcase (cdr entry)
        (0 (push (car entry) zero-dec))
        (3 (push (car entry) three-dec))
        (2 (push (car entry) two-dec))
        (_ (ert-fail "Unexpected fiat decimal precision"))))
    (should (equal (sort zero-dec #'string<) '("CLP" "JPY" "KRW" "VND")))
    (should (equal (sort three-dec #'string<) '("BHD" "KWD")))
    (should (= (length two-dec) 39))))

;;; 6. Mocked HTTPS Client, Auth-Source, Security Bindings, and Errors

(ert-deftest paymos-test-mocked-http-security-bindings-and-endpoints ()
  "Verify redirect-disabled TLS bindings, buffer cleanup, and endpoints."
  (let ((captured-url nil)
        (captured-method nil)
        (captured-headers nil)
        (captured-data nil)
        (captured-max-redirs 'unset)
        (captured-caching 'unset)
        (captured-gnutls 'unset)
        (captured-inhibit-cookies nil)
        (captured-auth-sources 'unset)
        (captured-noninteractive 'unset)
        (captured-basic-auth 'unset)
        (captured-accept nil)
        (captured-ua nil)
        (created-bufs nil)
        (paymos-base-url "https://api.paymos.io")
        (paymos-api-key (string-to-multibyte "pk_test_key"))
        (paymos-api-secret (string-to-multibyte "sk_test_secret")))
    (cl-letf (((symbol-function 'float-time) (lambda (&rest _args) 1700000000.0))
              ((symbol-function 'url-retrieve-synchronously)
               (lambda (url _silent inhibit-cookies _timeout)
                 (setq captured-url url
                       captured-method url-request-method
                       captured-headers url-request-extra-headers
                       captured-data url-request-data
                       captured-max-redirs url-max-redirections
                       captured-caching url-automatic-caching
                       captured-gnutls gnutls-verify-error
                       captured-inhibit-cookies inhibit-cookies
                       captured-auth-sources auth-sources
                       captured-noninteractive url-request-noninteractive
                       captured-basic-auth url-http-real-basic-auth-storage
                       captured-accept url-mime-accept-string
                       captured-ua url-user-agent)
                 (let ((buf (cond
                             ((string-suffix-p "/v1/time" url)
                              (paymos-test--make-http-buffer
                               200 "{\"server_time\":1700000000}"))
                             ((string-search "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel" url)
                              (paymos-test--make-http-buffer
                               200 "{\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"status\":\"cancelled\"}"))
                             ((string-search "/v1/invoices/inv_1" url)
                              (paymos-test--make-http-buffer
                               200 "{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false}"))
                             ((and (string= url-request-method "POST")
                                   (string-suffix-p "/v1/invoices" url))
                              (paymos-test--make-http-buffer
                               201 "{\"invoice_id\":\"inv_new_1\",\"status\":\"awaiting_client\"}"))
                             ((string-search "/v1/invoices?" url)
                              (paymos-test--make-http-buffer
                               200 "{\"items\":[{\"invoice_id\":\"inv_1\"}],\"next_cursor\":null}"))
                             ((string-suffix-p "/v1/balances" url)
                              (paymos-test--make-http-buffer
                               200 "[{\"currency\":\"USDT\",\"available\":\"125.50\"}]"))
                             (t
                              (paymos-test--make-http-buffer 404 "{\"code\":\"not_found\"}")))))
                   (push buf created-bufs)
                   buf))))
      ;; GET /v1/time (unauthenticated)
      (let ((res (paymos-system-time)))
        (should (= (paymos--field res 'server_time) 1700000000))
        (should (equal captured-url "https://api.paymos.io/v1/time"))
        (should-not (multibyte-string-p captured-url))
        (should (equal captured-method "GET"))
        (should-not (multibyte-string-p captured-method))
        (should-not (assoc "Authorization" captured-headers))
        (should-not (assoc "Accept" captured-headers))
        (should-not (assoc "User-Agent" captured-headers))
        (should (equal captured-accept "application/json"))
        (should (equal captured-ua (format "paymos-emacs/%s" paymos-version)))
        (should-not (multibyte-string-p captured-accept))
        (should-not (multibyte-string-p captured-ua))
        (should (= captured-max-redirs 0))
        (should (null captured-caching))
        (should (eq captured-gnutls t))
        (should (eq captured-inhibit-cookies t))
        (should (null captured-auth-sources))
        (should (eq captured-noninteractive t))
        (should (null captured-basic-auth)))
      ;; POST /v1/invoices with multibyte API key and UTF-8 body (Bug#23750 guard)
      (let ((inv (paymos-create-invoice
                  "prj_1" "47.00" "USD" "order-1" nil 50 "Оплата €49.00"
                  '(((title . "Оплата €49.00") (quantity . 2) (unit_amount . "24.50"))))))
        (should (equal (paymos--field inv 'invoice_id) "inv_new_1"))
        (should (equal captured-method "POST"))
        (should-not (multibyte-string-p captured-method))
        (should-not (multibyte-string-p captured-data))
        (dolist (pair captured-headers)
          (should-not (multibyte-string-p (car pair)))
          (should-not (multibyte-string-p (cdr pair))))
        (should (string-prefix-p "HMAC-SHA256 pk_test_key:"
                                 (cdr (assoc "Authorization" captured-headers))))
        (should (string-search "\"products\":[{" captured-data)))
      ;; Type guards on non-string network / client-id and invoice_id formatting
      (should-error (paymos-create-invoice "prj_1" "10.00" "USD" "o-1" 123))
      (should-error (paymos-create-invoice "prj_1" "10.00" "USD" "o-1" nil nil 456))
      (should (listp (paymos--format-invoice-lines '((invoice_id . 123) (status . "paid")))))
      ;; GET /v1/invoices/{id}
      (let ((inv (paymos-get-invoice "inv_1")))
        (should (equal (paymos--field inv 'status) "paid"))
        (should (eq (paymos--field inv 'is_test) :false)))
      ;; GET /v1/invoices with sorted query matches conformance vector 3
      (let ((lst (paymos-list-invoices
                  '((status . ("paid_over" "paid"))
                    (project_id . "prj/a")
                    (limit . 50)))))
        (should (= (length (paymos--field lst 'items)) 1))
        (should (equal (cdr (assoc "Authorization" captured-headers))
                       "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")))
      ;; POST /v1/invoices/{id}/cancel with empty body matches conformance vector 2
      (let ((can (paymos-cancel-invoice "inv_74BPZFhr9qy9Uz2fbRkdJX")))
        (should (equal (paymos--field can 'status) "cancelled"))
        (should (null captured-data))
        (should (equal (cdr (assoc "Authorization" captured-headers))
                       "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")))
      ;; POST /v1/invoices/{id}/cancel with explicit reason sends JSON body
      (let ((can2 (paymos-cancel-invoice "inv_74BPZFhr9qy9Uz2fbRkdJX"
                                         "Customer requested")))
        (should (equal (paymos--field can2 'status) "cancelled"))
        (should (equal captured-data "{\"reason\":\"Customer requested\"}")))
      (should-error (paymos-cancel-invoice "inv_74BPZFhr9qy9Uz2fbRkdJX" "   "))
      ;; GET /v1/balances
      (let ((bals (paymos-get-balances)))
        (should (= (length bals) 1))
        (should (equal (paymos--field (car bals) 'currency) "USDT")))
      ;; Every temporary HTTP buffer was killed via unwind-protect
      (dolist (b created-bufs)
        (should-not (buffer-live-p b))))))

(ert-deftest paymos-test-http-error-statuses-and-secret-redaction ()
  "Verify 302/401/422/500 handling, buffer cleanup, and secret redaction."
  (let ((paymos-base-url "https://api.paymos.io")
        (paymos-api-key "pk_test_key")
        (paymos-api-secret "sk_test_top_secret_value"))
    (dolist (case '((302 "{\"detail\":\"Moved\"}" "redirect refused")
                    (401 "{\"code\":\"unauthorized\",\"detail\":\"Bad signature\"}" "HTTP 401 unauthorized")
                    (422 "{\"code\":\"validation_failed\",\"detail\":\"Invalid amount\"}" "HTTP 422 validation_failed")
                    (500 "{\"code\":\"internal\",\"detail\":\"Leaked sk_test_top_secret_value\"}" "HTTP 500 internal")))
      (pcase-let ((`(,status ,body ,expected-substr) case))
        (let ((mock-buf nil))
          (cl-letf (((symbol-function 'url-retrieve-synchronously)
                     (lambda (&rest _args)
                       (setq mock-buf (paymos-test--make-http-buffer status body))
                       mock-buf)))
            (let ((err (should-error (paymos-get-invoice "inv_err_1"))))
              (should (string-search expected-substr (error-message-string err)))
              (should-not (string-search "sk_test_top_secret_value"
                                         (error-message-string err))))
            (should-not (buffer-live-p mock-buf))))))))

(ert-deftest paymos-test-auth-source-and-interactive-webhook ()
  "Verify multi-entry `auth-source' lookup and interactive webhook verify."
  (let ((paymos-base-url "https://api.paymos.io")
        (paymos-api-key nil)
        (paymos-api-secret nil)
        (paymos-webhook-secret nil)
        (entries (list (list :user "webhook"
                             :secret (lambda () "whsec_auth_secret"))
                       (list :user "pk_test_key"
                             :secret (lambda () "sk_test_secret"))
                       (list :user "rk_test_key"
                             :secret (lambda () "rs_test_secret")))))
    (cl-letf (((symbol-function 'auth-source-search)
               (lambda (&rest spec)
                 (let ((wanted (plist-get spec :user)))
                   (if wanted
                       (cl-remove-if-not
                        (lambda (e) (equal (plist-get e :user) wanted))
                        entries)
                     entries)))))
      ;; Default API key skips "webhook" and picks pk_test_key + sk_test_secret
      (let ((hdrs (paymos-sign-request
                   "POST" "/v1/invoices" "" "{\"amount\":\"10.00\"}" 1700000000)))
        (should (equal (cdr (assoc "Authorization" hdrs))
                       "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")))
      ;; Explicit rk_test_key looks up its matching rs_test_secret via :user
      (let ((paymos-api-key "rk_test_key"))
        (should (equal (paymos--resolve-api-secret nil "rk_test_key")
                       "rs_test_secret")))
      ;; Webhook lookup resolves :user "webhook"
      (let* ((wh-body "{\"event_id\":\"evt_auth\"}")
             (wh-hdr (paymos-sign-webhook wh-body "whsec_auth_secret" 1700000000)))
        (should (paymos-verify-webhook wh-body wh-hdr nil 300 1700000000))))
    ;; auth-source failure in paymos-verify-webhook must fail closed (nil)
    (cl-letf (((symbol-function 'auth-source-search)
               (lambda (&rest _args) (error "GPG unavailable"))))
      (should-not (paymos-verify-webhook
                   "{\"event_id\":\"evt_1\"}"
                   "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
                   nil 300 1700000000)))
    (let* ((body "{\"event_id\":\"evt_buf\"}")
           (secret "whsec_buf_secret")
           (hdr (paymos-sign-webhook body secret (floor (float-time)))))
      (with-temp-buffer
        (insert body)
        (should (paymos-verify-webhook-signature hdr secret 300))
        (should-not (paymos-verify-webhook-signature hdr "whsec_wrong" 300))))
    ;; Read-only *Paymos* display buffer strips ANSI escapes and secrets
    (let ((paymos-api-secret "sk_test_never_render_this"))
      (cl-letf (((symbol-function 'display-buffer) (lambda (buf) buf)))
        (paymos--display-lines
         "Paymos Test"
         '("Line \e[31mred\e[0m with sk_test_never_render_this")))
      (let ((buf (get-buffer "*Paymos*")))
        (unwind-protect
            (with-current-buffer buf
              (should (derived-mode-p 'special-mode))
              (should buffer-read-only)
              (should (string-search "Line red with [REDACTED]" (buffer-string)))
              (should-not (string-search "sk_test_never_render_this"
                                         (buffer-string)))
              (should-not (string-search "\e" (buffer-string))))
          (when (buffer-live-p buf)
            (kill-buffer buf)))))))

(provide 'paymos-test)
;;; paymos-test.el ends here
