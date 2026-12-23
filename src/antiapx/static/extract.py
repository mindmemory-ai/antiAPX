"""Regex extraction of URLs from raw byte blobs.

``extract_strings`` decodes arbitrary bytes as latin-1 (lossless for any byte
value) and returns the ``http://``/``https://`` URLs found. Standalone domains
and IPs are deliberately NOT extracted from raw strings: DEX string tables are
full of Java dotted identifiers and version strings that are syntactically
indistinguishable from real domains/IPs (and ~1200 gTLDs collide with common
words), so they are pure noise. High-signal domains and IPs come from URL hosts
and from dynamic capture instead.
"""

from __future__ import annotations

import re

# scheme + anything up to whitespace/quotes/brackets or a control byte (DEX
# strings are NUL-terminated, so \x00 must stop a match).
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}\x00-\x1f\x7f]+")


def _dedupe(values: list[str]) -> list[str]:
    """De-duplicate while preserving first-seen order (deterministic)."""
    return list(dict.fromkeys(values))


def extract_strings(data: bytes) -> list[str]:
    """Return the ``http://``/``https://`` URLs found in ``data``, de-duplicated.

    ``data`` is decoded as latin-1, which maps every byte to a code point and
    therefore never raises.
    """
    text = data.decode("latin-1")
    return _dedupe(_URL_RE.findall(text))
