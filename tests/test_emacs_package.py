"""Verification and conformance test suite for the Paymos GNU Emacs package.

Cross-verifies all 20 canonical Paymos conformance vectors (3 request signing,
1 dual-v1 webhook, and 16 TON webhook vectors), MELPA & NonGNU ELPA metadata
invariants, Elisp S-expression syntax, checkdoc docstring rules, package-lint
rules, security invariants, exact 5 assets / 13 deposit / 11 withdrawal
networks / 45 ISO 4217 fiat currencies, and real GNU Emacs batch execution
whenever `emacs` is present on PATH.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib
import re
import shutil
import subprocess
import unittest


PKG_ROOT = pathlib.Path(__file__).resolve().parent.parent
PAYMOS_EL = PKG_ROOT / "paymos.el"
PAYMOS_TEST_EL = PKG_ROOT / "test" / "paymos-test.el"
COPYING_FILE = PKG_ROOT / "COPYING"

EXPECTED_AUTOLOADS = {
    "paymos-checkout-url",
    "paymos-system-time",
    "paymos-create-invoice",
    "paymos-get-invoice",
    "paymos-list-invoices",
    "paymos-cancel-invoice",
    "paymos-get-balances",
    "paymos-verify-webhook-signature",
}

ALLOWED_REQUIRES = {
    "auth-source",
    "cl-lib",
    "gnutls",
    "json",
    "subr-x",
    "url",
    "url-auth",
    "url-http",
    "url-parse",
}

CHECKDOC_WRONG_VOICE_VERBS = {
    "contains", "returns", "sets", "gets", "checks", "parses", "validates",
    "encodes", "decodes", "formats", "builds", "creates", "sends", "calls",
    "uses", "takes", "makes", "gives", "adds", "removes", "finds", "reads",
    "writes", "handles", "converts", "extracts", "verifies", "signs", "lists",
    "cancels", "fetches", "computes", "compares", "accepts", "rejects",
    "allows", "requires", "supports", "implements", "provides", "defaults",
    "represents", "indicates", "matches", "includes", "excludes", "enforces",
    "normalizes", "sanitizes", "redacts", "scrubs", "strips", "wraps", "opens",
    "closes", "kills", "displays", "renders", "prints", "shows", "prompts",
    "selects", "locks", "overrides", "fails", "maps", "pairs",
}

EXPECTED_ASSETS = {
    "USDT": ("stablecoin", 2),
    "USDC": ("stablecoin", 2),
    "USD1": ("stablecoin", 2),
    "DAI": ("stablecoin", 2),
    "XAUT": ("gold-backed", 6),
}

EXPECTED_DEPOSIT_NETWORKS = [
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
]

EXPECTED_WITHDRAWAL_NETWORKS = [
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
]

EXPECTED_FIAT_CURRENCIES = {
    "JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
    "BHD": 3, "KWD": 3,
    "USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2, "AUD": 2, "NZD": 2,
    "PLN": 2, "CZK": 2, "DKK": 2, "SEK": 2, "NOK": 2, "HUF": 2,
    "RUB": 2, "UAH": 2, "GEL": 2,
    "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2, "MYR": 2, "PHP": 2, "THB": 2,
    "PKR": 2, "SGD": 2,
    "BRL": 2, "MXN": 2, "ARS": 2,
    "TRY": 2, "AED": 2, "ILS": 2, "NGN": 2, "ZAR": 2,
    "BDT": 2, "BMD": 2, "LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
}


# ---------------------------------------------------------------------------
# Minimal Emacs Lisp S-Expression Parser (for static AST verification)
# ---------------------------------------------------------------------------

class Sym(str):
    """Represents an Elisp symbol token."""


class ElispStr(str):
    """Represents an Elisp string literal token."""


def tokenize_elisp(src: str) -> list[tuple[str, str, int]]:
    """Tokenize Emacs Lisp source into (kind, value, line_number) tuples."""
    tokens: list[tuple[str, str, int]] = []
    i = 0
    n = len(src)
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch in " \t\r\f":
            i += 1
        elif ch == ";":
            while i < n and src[i] != "\n":
                i += 1
        elif ch in "()[]":
            tokens.append((ch, ch, line))
            i += 1
        elif ch == "'":
            tokens.append(("QUOTE", "'", line))
            i += 1
        elif ch == "`":
            tokens.append(("BACKQUOTE", "`", line))
            i += 1
        elif ch == ",":
            if i + 1 < n and src[i + 1] == "@":
                tokens.append(("UNQUOTE_SPLICE", ",@", line))
                i += 2
            else:
                tokens.append(("UNQUOTE", ",", line))
                i += 1
        elif ch == "#" and i + 1 < n and src[i + 1] == "'":
            tokens.append(("FUNC_QUOTE", "#'", line))
            i += 2
        elif ch == "#" and i + 1 < n and src[i + 1] in "xXoObB":
            start = i
            i += 2
            while i < n and src[i] not in " \t\r\n()[]\";'`,":
                i += 1
            tokens.append(("NUM", src[start:i], line))
        elif ch == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 1
                    if i >= n:
                        raise SyntaxError(f"Unclosed string escape at line {start_line}")
                    esc = src[i]
                    if esc == "\n":
                        line += 1
                        i += 1
                    elif esc == "n":
                        buf.append("\n")
                        i += 1
                    elif esc == "r":
                        buf.append("\r")
                        i += 1
                    elif esc == "t":
                        buf.append("\t")
                        i += 1
                    elif esc == "e":
                        buf.append("\x1b")
                        i += 1
                    elif esc in ("\\", '"'):
                        buf.append(esc)
                        i += 1
                    elif esc == "u":
                        hex_val = src[i + 1 : i + 5]
                        buf.append(chr(int(hex_val, 16)))
                        i += 5
                    elif esc in "01234567":
                        oct_digits = esc
                        i += 1
                        while len(oct_digits) < 3 and i < n and src[i] in "01234567":
                            oct_digits += src[i]
                            i += 1
                        buf.append(chr(int(oct_digits, 8)))
                    else:
                        buf.append(esc)
                        i += 1
                elif c == '"':
                    i += 1
                    closed = True
                    break
                else:
                    if c == "\n":
                        line += 1
                    buf.append(c)
                    i += 1
            if not closed:
                raise SyntaxError(f"Unclosed string literal at line {start_line}")
            tokens.append(("STR", "".join(buf), start_line))
        elif ch == "?":
            start = i
            i += 1
            if i < n and src[i] == "\\":
                i += 2
                while i < n and src[i] in "-^":
                    i += 2
            elif i < n:
                i += 1
            tokens.append(("CHAR", src[start:i], line))
        else:
            start = i
            while i < n and src[i] not in " \t\r\n()[]\";'`,":
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            tok = src[start:i]
            if tok == ".":
                tokens.append(("DOT", ".", line))
            else:
                tokens.append(("ATOM", tok, line))
    return tokens


def parse_elisp(src: str) -> list[object]:
    """Parse Emacs Lisp source into nested Python lists/tuples/Sym/ElispStr."""
    tokens = tokenize_elisp(src)
    pos = 0
    n = len(tokens)

    def read_expr() -> object:
        nonlocal pos
        if pos >= n:
            raise SyntaxError("Unexpected EOF while parsing Elisp")
        kind, val, line = tokens[pos]
        pos += 1
        if kind == "(":
            items: list[object] = []
            while pos < n and tokens[pos][0] != ")":
                if tokens[pos][0] == "DOT":
                    pos += 1
                    cdr = read_expr()
                    if pos >= n or tokens[pos][0] != ")":
                        raise SyntaxError(f"Expected ')' after dotted pair at line {line}")
                    pos += 1
                    if len(items) == 1:
                        return (items[0], cdr)
                    return tuple(items) + (cdr,)
                items.append(read_expr())
            if pos >= n:
                raise SyntaxError(f"Unclosed '(' starting at line {line}")
            pos += 1
            return items
        if kind == "[":
            vec: list[object] = []
            while pos < n and tokens[pos][0] != "]":
                vec.append(read_expr())
            if pos >= n:
                raise SyntaxError(f"Unclosed '[' starting at line {line}")
            pos += 1
            return ("VECTOR", vec)
        if kind in (")", "]"):
            raise SyntaxError(f"Unexpected '{kind}' at line {line}")
        if kind == "QUOTE":
            return [Sym("quote"), read_expr()]
        if kind == "BACKQUOTE":
            return [Sym("`"), read_expr()]
        if kind == "UNQUOTE":
            return [Sym(","), read_expr()]
        if kind == "UNQUOTE_SPLICE":
            return [Sym(",@"), read_expr()]
        if kind == "FUNC_QUOTE":
            return [Sym("function"), read_expr()]
        if kind == "STR":
            return ElispStr(val)
        if kind in ("NUM", "CHAR"):
            return Sym(val)
        if re.fullmatch(r"-?[0-9]+", val):
            return int(val)
        return Sym(val)

    forms: list[object] = []
    while pos < n:
        forms.append(read_expr())
    return forms


def walk_forms(form: object):
    """Yield every list form recursively."""
    if isinstance(form, list):
        yield form
        for item in form:
            yield from walk_forms(item)
    elif isinstance(form, tuple):
        for item in form:
            yield from walk_forms(item)


# ---------------------------------------------------------------------------
# Reference Signing & Webhook Helpers (mirroring paymos.el)
# ---------------------------------------------------------------------------

def ref_sign_request(
    api_key: str,
    api_secret: str,
    timestamp: str,
    method: str,
    path: str,
    query: str = "",
    body: str = "",
) -> tuple[str, str]:
    """Compute canonical Paymos request signature and Authorization header."""
    body_hash = "" if body == "" else hashlib.sha256(body.encode("utf-8")).hexdigest()
    canonical = f"{timestamp}\n{method.upper()}\n{path}\n{query}\n{body_hash}"
    digest = hmac.new(
        api_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
    ).digest()
    sig_b64 = base64.b64encode(digest).decode("ascii")
    return sig_b64, f"HMAC-SHA256 {api_key}:{sig_b64}"


def ref_webhook_sig(secret: str, timestamp: int, raw_body: str) -> str:
    """Compute lowercase hex Paymos webhook v1 signature."""
    signed = f"{timestamp}.".encode("utf-8") + raw_body.encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()


class TestPaymosEmacsPackage(unittest.TestCase):
    """Verify paymos.el metadata, AST, checkdoc, package-lint, and 20/20 vectors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.el_src = PAYMOS_EL.read_text(encoding="utf-8")
        cls.test_src = PAYMOS_TEST_EL.read_text(encoding="utf-8")
        cls.el_forms = parse_elisp(cls.el_src)
        cls.test_forms = parse_elisp(cls.test_src)

    def test_copying_is_verbatim_gplv3(self) -> None:
        self.assertTrue(COPYING_FILE.is_file(), "COPYING file must exist")
        text = COPYING_FILE.read_text(encoding="utf-8")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", text)
        self.assertIn("Version 3, 29 June 2007", text)
        self.assertIn("Free Software Foundation, Inc.", text)
        self.assertGreater(len(text), 30000)

    def test_melpa_and_nongnu_elpa_headers(self) -> None:
        lines = self.el_src.splitlines()
        self.assertEqual(
            lines[0],
            ";;; paymos.el --- Paymos crypto payment gateway client and webhook verifier -*- lexical-binding: t; -*-",
        )
        for required_line in [
            ";; Copyright (C) 2026 Paymos Labs",
            ";; Author: Alex Volkov <alex@paymos.io>",
            ";; Maintainer: Alex Volkov <alex@paymos.io>",
            ";; Version: 1.0.0",
            ';; Package-Requires: ((emacs "28.1"))',
            ";; Keywords: comm, tools",
            ";; URL: https://paymos.io/docs/server-sdks",
            ";; SPDX-License-Identifier: GPL-3.0-or-later",
            ";; This file is not part of GNU Emacs.",
            ";;; Commentary:",
            ";;; Code:",
            "(provide 'paymos)",
            ";;; paymos.el ends here",
        ]:
            self.assertIn(required_line, lines, f"Missing required header/footer: {required_line}")
        self.assertEqual(lines[-1], ";;; paymos.el ends here")

    def test_zero_external_dependencies_and_no_deprecated_cl(self) -> None:
        requires = set()
        for form in walk_forms(self.el_forms):
            if form and form[0] == Sym("require") and len(form) >= 2:
                arg = form[1]
                if isinstance(arg, list) and len(arg) == 2 and arg[0] == Sym("quote"):
                    requires.add(str(arg[1]))
        self.assertNotIn("cl", requires, "Deprecated `cl' must never be required")
        self.assertTrue(
            requires.issubset(ALLOWED_REQUIRES),
            f"Unexpected non-builtin requires: {requires - ALLOWED_REQUIRES}",
        )
        # Ensure Emacs 29+ / 30-obsolete symbols are not called
        called_symbols = {
            str(form[0]) for form in walk_forms(self.el_forms) if form and isinstance(form[0], Sym)
        }
        for forbidden in (
            "string-split",
            "setopt",
            "defvar-keymap",
            "keymap-set",
            "keymap-global-set",
            "global-set-key",
            "advice-add",
            "defadvice",
            "add-hook",
            "json-available-p",
        ):
            self.assertNotIn(forbidden, called_symbols, f"Forbidden symbol used: {forbidden}")

    def test_package_lint_prefix_and_autoload_discipline(self) -> None:
        def_heads = {
            Sym("defun"),
            Sym("defmacro"),
            Sym("defcustom"),
            Sym("defconst"),
            Sym("defvar"),
            Sym("define-derived-mode"),
        }
        for form in self.el_forms:
            if isinstance(form, list) and form:
                head = form[0]
                if head in def_heads:
                    name = str(form[1])
                    self.assertTrue(
                        name.startswith("paymos-"),
                        f"Top-level symbol {name!r} violates paymos- prefix rule",
                    )
                elif head == Sym("defgroup"):
                    self.assertEqual(str(form[1]), "paymos")

        # Verify exact ;;;###autoload placement
        autoloaded: set[str] = set()
        lines = self.el_src.splitlines()
        for idx, line in enumerate(lines):
            if line.strip() == ";;;###autoload":
                self.assertLess(idx + 1, len(lines))
                nxt = lines[idx + 1]
                m = re.match(r"^\(defun\s+(paymos-[a-z0-9-]+)\s*\(", nxt)
                self.assertIsNotNone(m, f";;;###autoload must precede a defun, got: {nxt}")
                assert m is not None
                autoloaded.add(m.group(1))
        self.assertEqual(autoloaded, EXPECTED_AUTOLOADS)

        # Every autoloaded command must be interactive
        for form in self.el_forms:
            if isinstance(form, list) and len(form) >= 5 and form[0] == Sym("defun"):
                name = str(form[1])
                if name in EXPECTED_AUTOLOADS:
                    has_interactive = any(
                        isinstance(expr, list) and expr and expr[0] == Sym("interactive")
                        for expr in form[3:]
                    )
                    self.assertTrue(has_interactive, f"Autoloaded {name} must have (interactive ...)")

    def test_checkdoc_docstring_and_message_rules(self) -> None:
        bad_first_words = {
            "Returns", "Signs", "Verifies", "Creates", "Fetches",
            "Computes", "Encodes", "Decodes", "Validates", "Formats",
            "Displays", "Parses", "Builds", "Sends", "Redacts",
            "Sanitizes", "Compares", "Lists", "Cancels", "This",
        }
        for form in self.el_forms:
            if not isinstance(form, list) or not form:
                continue
            head = form[0]
            doc: str | None = None
            name = str(form[1]) if len(form) > 1 else ""
            params: list[str] = []
            if head == Sym("defun"):
                self.assertIsInstance(form[3], ElispStr, f"Missing docstring on defun {name}")
                doc = str(form[3])
                raw_params = form[2] if isinstance(form[2], list) else []
                for p in raw_params:
                    ps = str(p)
                    if ps not in ("&optional", "&rest") and not ps.startswith("_"):
                        params.append(ps)
            elif head in (Sym("defconst"), Sym("defcustom"), Sym("defvar")):
                self.assertGreaterEqual(len(form), 4, f"Missing docstring on {head} {name}")
                self.assertIsInstance(form[3], ElispStr, f"Missing docstring on {head} {name}")
                doc = str(form[3])
                self.assertFalse(doc.startswith("*"), f"Obsolete leading '*' in docstring of {name}")
            elif head == Sym("define-derived-mode"):
                self.assertIsInstance(form[4], ElispStr, f"Missing docstring on mode {name}")
                doc = str(form[4])

            if doc is not None:
                doc_lines = doc.splitlines()
                first_line = doc_lines[0]
                self.assertTrue(
                    first_line[0].isupper(),
                    f"Docstring first line for {name} must start capitalized: {first_line!r}",
                )
                self.assertTrue(
                    first_line.endswith("."),
                    f"Docstring first line for {name} must end with period: {first_line!r}",
                )
                if head == Sym("defun"):
                    first_word = first_line.split()[0]
                    self.assertNotIn(
                        first_word,
                        bad_first_words,
                        f"Docstring for {name} should use active imperative voice, not {first_word!r}",
                    )
                    # Check all words in defun docstrings against checkdoc wrong-voice verbs
                    for word in re.findall(r"\b[A-Za-z]+\b", doc):
                        self.assertNotIn(
                            word.lower(),
                            CHECKDOC_WRONG_VOICE_VERBS,
                            f"Wrong-voice verb {word!r} in docstring of {name}: {doc!r}",
                        )
                for dl in doc_lines:
                    self.assertLessEqual(
                        len(dl),
                        79,
                        f"Docstring line > 79 chars in {name} ({len(dl)} chars): {dl!r}",
                    )
                    # Check sentence-end-double-space rule within lines
                    self.assertIsNone(
                        re.search(r"[a-z0-9]\. [A-Z]", dl),
                        f"Single space after period in docstring of {name}: {dl!r}",
                    )
                    # Strip valid `symbol' pairs and verify no stray apostrophes/contractions
                    stripped = re.sub(r"`[^'\n]+'", "", dl)
                    self.assertNotIn(
                        "'",
                        stripped,
                        f"Unescaped apostrophe/contraction in docstring of {name}: {dl!r}",
                    )
                # Verify every parameter appears in UPPERCASE in exact arglist order
                cursor = 0
                for p in params:
                    upper = p.upper()
                    m = re.search(rf"\b{re.escape(upper)}\b", doc[cursor:])
                    self.assertIsNotNone(
                        m,
                        f"Parameter {upper} missing or out-of-order in docstring of {name}",
                    )
                    assert m is not None
                    cursor += m.end()

        # Verify test/paymos-test.el docstrings also stay <= 79 chars (Emacs 29/30 byte-compile)
        for form in self.test_forms:
            if not isinstance(form, list) or not form:
                continue
            head = form[0]
            doc = None
            name = str(form[1]) if len(form) > 1 else ""
            if head in (Sym("defun"), Sym("ert-deftest")) and len(form) >= 4:
                if isinstance(form[3], ElispStr):
                    doc = str(form[3])
            if doc is not None:
                for dl in doc.splitlines():
                    self.assertLessEqual(
                        len(dl),
                        79,
                        f"Test docstring line > 79 chars in {name} ({len(dl)} chars): {dl!r}",
                    )
                    stripped = re.sub(r"`[^'\n]+'", "", dl)
                    self.assertNotIn(
                        "'",
                        stripped,
                        f"Unescaped apostrophe in test docstring of {name}: {dl!r}",
                    )

        # Verify (error "...") / (user-error "...") and interactive prompts
        for form in walk_forms(self.el_forms):
            if not form:
                continue
            if form[0] in (Sym("error"), Sym("user-error")) and len(form) >= 2:
                if isinstance(form[1], ElispStr):
                    msg = str(form[1])
                    self.assertTrue(msg[0].isupper(), f"Error message must start capitalized: {msg!r}")
                    self.assertFalse(msg.endswith("."), f"Error message must not end with period: {msg!r}")
            if form[0] in (Sym("read-string"), Sym("read-passwd")) and len(form) >= 2:
                if isinstance(form[1], ElispStr):
                    prompt = str(form[1])
                    self.assertTrue(prompt[0].isupper(), f"Prompt must start capitalized: {prompt!r}")
                    self.assertTrue(prompt.endswith(": "), f"Prompt must end with ': ': {prompt!r}")

    def test_no_undefined_paymos_symbols_or_formatting_defects(self) -> None:
        # No tabs or trailing whitespace in any .el file
        for path in (PAYMOS_EL, PAYMOS_TEST_EL):
            for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                self.assertNotIn("\t", line, f"Tab character in {path.name}:{idx}")
                self.assertEqual(line, line.rstrip(" "), f"Trailing whitespace in {path.name}:{idx}")

        # Collect all defined paymos-* symbols in paymos.el and test/paymos-test.el
        defined: set[str] = {"paymos", "paymos-test"}
        def_heads = {
            Sym("defun"),
            Sym("defmacro"),
            Sym("defcustom"),
            Sym("defconst"),
            Sym("defvar"),
            Sym("defgroup"),
            Sym("define-derived-mode"),
            Sym("ert-deftest"),
        }
        for forms in (self.el_forms, self.test_forms):
            for form in forms:
                if isinstance(form, list) and len(form) >= 2 and form[0] in def_heads:
                    defined.add(str(form[1]))

        # Every paymos-* symbol referenced in code must be defined
        def collect_syms(node: object) -> set[str]:
            found: set[str] = set()
            if isinstance(node, Sym):
                s = str(node)
                if s.startswith("paymos-"):
                    found.add(s)
            elif isinstance(node, (list, tuple)):
                for child in node:
                    found.update(collect_syms(child))
            return found

        referenced = collect_syms(self.el_forms) | collect_syms(self.test_forms)
        undefined = referenced - defined
        self.assertEqual(undefined, set(), f"Undefined paymos-* symbols referenced: {undefined}")

    def test_security_invariants_in_source(self) -> None:
        self.assertIn("(encode-coding-string input 'utf-8-unix)", self.el_src)
        self.assertNotIn("(encode-coding-string input 'utf-8-unix t)", self.el_src)
        self.assertIn("(auth-sources nil)", self.el_src)
        self.assertIn("(url-request-noninteractive t)", self.el_src)
        self.assertIn("(url-http-real-basic-auth-storage nil)", self.el_src)
        self.assertIn("(url-mime-accept-string accept-str)", self.el_src)
        self.assertIn("(url-user-agent user-agent-str)", self.el_src)
        self.assertIn("(url-max-redirections 0)", self.el_src)
        self.assertIn("(url-automatic-caching nil)", self.el_src)
        self.assertIn("(gnutls-verify-error t)", self.el_src)
        self.assertIn("(unwind-protect", self.el_src)
        self.assertIn("(kill-buffer buf)", self.el_src)
        self.assertIn("(read-passwd ", self.el_src)
        self.assertIn("paymos--constant-time-equal", self.el_src)
        self.assertIn("(case-fold-search nil)", self.el_src)
        self.assertIn("(string-bytes header)", self.el_src)
        self.assertIn("paymos--reserved-headers", self.el_src)
        self.assertIn('(not (string-search ":" candidate))', self.el_src)
        self.assertIn("https://api.paymos.io", self.el_src)
        self.assertIn("https://checkout.paymos.io/invoice/%s", self.el_src)
        self.assertIn('"/v1/time"', self.el_src)

    def test_metadata_constants_exact_counts_and_values(self) -> None:
        consts: dict[str, object] = {}
        for form in self.el_forms:
            if isinstance(form, list) and len(form) >= 3 and form[0] == Sym("defconst"):
                consts[str(form[1])] = form[2]

        # 5 assets
        assets_quoted = consts["paymos-supported-assets"]
        assert isinstance(assets_quoted, list) and assets_quoted[0] == Sym("quote")
        parsed_assets: dict[str, tuple[str, int]] = {}
        for pair in assets_quoted[1]:
            assert isinstance(pair, tuple) and len(pair) == 2
            sym = str(pair[0])
            meta = dict((str(k), v) for k, v in pair[1])
            parsed_assets[sym] = (str(meta["kind"]), int(meta["decimals"]))
        self.assertEqual(parsed_assets, EXPECTED_ASSETS)

        # 13 deposit vs 11 withdrawal networks
        dep_quoted = consts["paymos-deposit-networks"]
        wdr_quoted = consts["paymos-withdrawal-networks"]
        assert isinstance(dep_quoted, list) and isinstance(wdr_quoted, list)
        self.assertEqual([str(x) for x in dep_quoted[1]], EXPECTED_DEPOSIT_NETWORKS)
        self.assertEqual([str(x) for x in wdr_quoted[1]], EXPECTED_WITHDRAWAL_NETWORKS)

        # 45 ISO 4217 fiat currencies
        fiat_quoted = consts["paymos-fiat-currencies"]
        assert isinstance(fiat_quoted, list)
        parsed_fiat = {str(k): int(v) for k, v in fiat_quoted[1]}
        self.assertEqual(len(parsed_fiat), 45)
        self.assertEqual(parsed_fiat, EXPECTED_FIAT_CURRENCIES)

    def test_all_20_conformance_vectors_verified_and_pinned(self) -> None:
        # Vector 1: post_signing
        sig1, auth1 = ref_sign_request(
            "pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", '{"amount":"10.00"}'
        )
        self.assertEqual(sig1, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
        self.assertEqual(auth1, "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
        self.assertIn(sig1, self.test_src)

        # Vector 2: post_empty_body_signing
        sig2, auth2 = ref_sign_request(
            "pk_test_key",
            "sk_test_secret",
            "1700000000",
            "POST",
            "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
            "",
            "",
        )
        self.assertEqual(sig2, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
        self.assertEqual(auth2, "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
        self.assertIn(sig2, self.test_src)

        # Vector 3: get_query_signing
        sig3, auth3 = ref_sign_request(
            "pk_test_key",
            "sk_test_secret",
            "1700000000",
            "GET",
            "/v1/invoices",
            "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
            "",
        )
        self.assertEqual(sig3, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
        self.assertEqual(auth3, "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
        self.assertIn(sig3, self.test_src)

        # Vector 4: canonical webhook with dual v1 header
        wh_body = (
            '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
            '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
        )
        wh_sig = ref_webhook_sig("whsec_test_secret", 1700000000, wh_body)
        self.assertEqual(wh_sig, "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")
        self.assertIn(wh_sig, self.test_src)

        # Vectors 5-20: all 16 TON webhook vectors
        raw_addr = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"
        raw_contract = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
        friendly_addr = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"
        friendly_contract = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"

        ton_vectors = [
            (
                "a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
                f'{{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{{"network":"TON","currency":"USDT","address":"{raw_addr}","contract_address":"{raw_contract}","expected":"10.50"}}}}}}',
            ),
            (
                "d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
                f'{{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{raw_addr}"}}}}',
            ),
            (
                "624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
                f'{{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"{raw_addr}","first_sender":"{raw_addr}","created_at":1700000000,"completed_at":1700000000}}}}',
            ),
            (
                "65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
                f'{{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"{raw_contract}","source_address":"{raw_addr}","destination_address":"{raw_addr}"}}}}',
            ),
            (
                "443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
                f'{{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{{"network":"TON","currency":"USDT","address":"{friendly_addr}","contract_address":"{friendly_contract}","expected":"10.50"}}}}}}',
            ),
            (
                "db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
                f'{{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{friendly_addr}"}}}}',
            ),
            (
                "12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
                f'{{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"{friendly_addr}","first_sender":"{friendly_addr}","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}}}',
            ),
            (
                "71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
                f'{{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"{friendly_contract}","source_address":"{friendly_addr}","destination_address":"{friendly_addr}"}}}}',
            ),
            (
                "5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
                f'{{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{{"network":"TON","currency":"USDT","address":"{raw_addr}","contract_address":"{raw_contract}","expected":"10.50"}}}}}}',
            ),
            (
                "fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
                f'{{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{raw_addr}"}}}}',
            ),
            (
                "64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
                f'{{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{raw_addr}","first_sender":"{raw_addr}"}}}}',
            ),
            (
                "26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
                f'{{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"{raw_contract}","source_address":"{raw_addr}","destination_address":"{raw_addr}"}}}}',
            ),
            (
                "b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
                f'{{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{{"network":"TON","currency":"USDT","address":"{friendly_addr}","contract_address":"{friendly_contract}","expected":"10.50"}}}}}}',
            ),
            (
                "188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
                f'{{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{friendly_addr}"}}}}',
            ),
            (
                "7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
                f'{{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"{friendly_addr}","first_sender":"{friendly_addr}"}}}}',
            ),
            (
                "97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
                f'{{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"{friendly_contract}","source_address":"{friendly_addr}","destination_address":"{friendly_addr}"}}}}',
            ),
        ]
        self.assertEqual(len(ton_vectors), 16)
        for expected_sig, body in ton_vectors:
            self.assertEqual(ref_webhook_sig("whsec_sdk_fixture", 1700000000, body), expected_sig)
            self.assertIn(expected_sig, self.test_src)
            # Confirm every vector body is valid JSON
            json.loads(body)

    def test_real_emacs_batch_if_installed(self) -> None:
        emacs = shutil.which("emacs")
        if not emacs:
            return
        # Byte-compile strictly, run checkdoc, and execute full ERT test suite
        byte_cmd = [
            emacs, "-Q", "--batch",
            "-L", str(PKG_ROOT),
            "--eval", "(setq byte-compile-error-on-warn t)",
            "-f", "batch-byte-compile",
            str(PAYMOS_EL), str(PAYMOS_TEST_EL),
        ]
        try:
            res = subprocess.run(byte_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"Byte-compile failed:\n{res.stdout}\n{res.stderr}")

            checkdoc_cmd = [
                emacs, "-Q", "--batch",
                "--eval", "(require 'checkdoc)",
                "--eval",
                "(setq checkdoc-create-error-function (lambda (text &rest _) (error \"Checkdoc: %s\" text)))",
                "--eval", f'(checkdoc-file "{PAYMOS_EL.as_posix()}")',
            ]
            res = subprocess.run(checkdoc_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"Checkdoc failed:\n{res.stdout}\n{res.stderr}")

            ert_cmd = [
                emacs, "-Q", "--batch",
                "-L", str(PKG_ROOT),
                "-L", str(PKG_ROOT / "test"),
                "-l", "paymos-test",
                "-f", "ert-run-tests-batch-and-exit",
            ]
            res = subprocess.run(ert_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"ERT failed:\n{res.stdout}\n{res.stderr}")
        finally:
            for elc in (PAYMOS_EL.with_suffix(".elc"), PAYMOS_TEST_EL.with_suffix(".elc")):
                if elc.exists():
                    elc.unlink()


if __name__ == "__main__":
    unittest.main()
