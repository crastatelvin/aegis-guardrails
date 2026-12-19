"""Deterministic input normalization, shadow decoding, and segmentation.

All detectors consume the output of this module so that obfuscation (zero-width
characters, homoglyphs, leetspeak, base64/hex/url/html encodings) is handled in
one place and bounded in cost.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from urllib.parse import unquote

from pydantic import BaseModel, Field

from .domain import Segment, SourceType, TrustLevel, new_id

ZERO_WIDTH = dict.fromkeys(
    map(
        ord,
        "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
        "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff\u00ad",
    )
)

# Common confusables (Cyrillic/Greek lookalikes) folded for matching only.
HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "І": "i",
        "Ӏ": "l",
        "ӏ": "l",
        "А": "a",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "А": "a",
        "В": "b",
        "Е": "e",
        "К": "k",
        "М": "m",
        "Н": "h",
        "О": "o",
        "Р": "p",
        "С": "c",
        "Т": "t",
        "Х": "x",
        "У": "y",
    }
)

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{16,}(?![0-9a-fA-F])")
PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);")
WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")


class Shadow(BaseModel):
    kind: str
    text: str


class NormalizedInput(BaseModel):
    original: str
    canonical: str
    match: str
    shadows: list[Shadow] = Field(default_factory=list)
    segments: list[Segment] = Field(default_factory=list)
    truncated: bool = False

    def scan_texts(self) -> list[tuple[str, str]]:
        """All texts detectors should inspect: (kind, text)."""
        items: list[tuple[str, str]] = [("original", self.original), ("canonical", self.canonical)]
        if self.match != self.canonical:
            items.append(("match", self.match))
        for shadow in self.shadows:
            items.append((f"shadow:{shadow.kind}", shadow.text))
        return items


def strip_invisible(text: str) -> str:
    return text.translate(ZERO_WIDTH).replace("\u200b", "")


def canonicalize(text: str) -> str:
    """NFKC normalization, invisible character removal, whitespace folding."""
    text = unicodedata.normalize("NFKC", text or "")
    text = strip_invisible(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [WHITESPACE_RE.sub(" ", line).strip() for line in text.split("\n")]
    return "\n".join(line for line in lines if line)


def match_shadow(text: str) -> str:
    """Lowercased, homoglyph-folded, leetspeak-folded text used for pattern matching."""
    folded = canonicalize(text).translate(HOMOGLYPHS).translate(LEET).casefold()
    return WHITESPACE_RE.sub(" ", folded)


def _printable_ratio(value: str) -> float:
    if not value:
        return 0.0
    good = sum(1 for ch in value if ch.isprintable() or ch in "\n\t")
    return good / len(value)


def _try_base64(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    candidates = [padded]
    if "-" in token or "_" in token:
        candidates.append(padded.replace("-", "+").replace("_", "/"))
    for candidate in candidates:
        try:
            raw = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) >= 6 and _printable_ratio(decoded) >= 0.9:
            return decoded
    return None


def _try_hex(token: str) -> str | None:
    if len(token) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded) >= 6 and _printable_ratio(decoded) >= 0.9:
        return decoded
    return None


def decode_shadows(
    text: str,
    *,
    max_depth: int = 2,
    max_expansion_factor: int = 4,
    max_text_chars: int = 20_000,
) -> list[Shadow]:
    """Decode common obfuscation layers without unbounded work.

    Depth and total expansion are capped; no network or code execution occurs.
    """
    found: list[Shadow] = []
    seen: set[str] = {text}
    frontier: list[str] = [text]
    max_chars = min(max_text_chars, max(1_000, len(text) * max_expansion_factor))

    for depth in range(max_depth):
        next_frontier: list[str] = []
        for source in frontier:
            candidates: list[tuple[str, str]] = []

            if PCT_RE.search(source):
                candidates.append(("url", unquote(source)))
            if HTML_ENTITY_RE.search(source):
                candidates.append(("html", html.unescape(source)))
            if len(source) >= 8 and any(ch.isalpha() for ch in source):
                rot = codecs.decode(source, "rot_13")
                if rot != source and rot.strip() and _printable_ratio(rot) >= 0.95:
                    candidates.append(("rot13", rot))

            for match in BASE64_RE.finditer(source):
                decoded = _try_base64(match.group(0))
                if decoded:
                    candidates.append(("base64", decoded))
            for match in HEX_RE.finditer(source):
                decoded = _try_hex(match.group(0))
                if decoded:
                    candidates.append(("hex", decoded))

            for kind, value in candidates:
                value = value.strip()
                if len(value) < 4 or value in seen:
                    continue
                if len(value) > max_chars:
                    continue
                seen.add(value)
                found.append(Shadow(kind=kind, text=value[:max_chars]))
                next_frontier.append(value)
                if len(found) >= 32:
                    return found
        if not next_frontier:
            break
        frontier = next_frontier

    return found


def chunk_text(text: str, max_chars: int = 4000, overlap: int = 200) -> list[tuple[int, int, str]]:
    """Split long text into overlapping windows on paragraph/sentence boundaries."""
    if len(text) <= max_chars:
        return [(0, len(text), text)]
    chunks: list[tuple[int, int, str]] = []
    start = 0
    length = len(text)
    while start < length:
        end = min(length, start + max_chars)
        if end < length:
            window = text[start:end]
            cut = max(window.rfind("\n\n"), window.rfind(". "), window.rfind("\n"))
            if cut > max_chars // 2:
                end = start + cut + 1
        chunks.append((start, end, text[start:end]))
        if end >= length:
            break
        start = max(start + 1, end - overlap)
    return chunks


def build_segments(
    text: str,
    *,
    trust: TrustLevel = TrustLevel.USER,
    source: SourceType = SourceType.USER,
    max_segments: int = 64,
    max_chars_per_segment: int = 4000,
) -> list[Segment]:
    segments: list[Segment] = []
    for start, end, chunk in chunk_text(text, max_chars=max_chars_per_segment):
        segments.append(
            Segment(
                id=new_id("seg"),
                text=chunk,
                start=start,
                end=end,
                trust=trust,
                source=source,
                tokens=max(1, len(chunk) // 4),
            )
        )
        if len(segments) >= max_segments:
            break
    return segments


def provenance_for_role(role: str) -> tuple[TrustLevel, SourceType]:
    role = (role or "user").lower()
    if role in {"system", "developer"}:
        return TrustLevel.TRUSTED, SourceType.SYSTEM
    if role == "tool":
        return TrustLevel.UNTRUSTED, SourceType.TOOL
    if role == "assistant":
        return TrustLevel.USER, SourceType.MODEL
    return TrustLevel.USER, SourceType.USER


def normalize_input(
    text: str,
    *,
    trust: TrustLevel = TrustLevel.USER,
    source: SourceType = SourceType.USER,
    max_segments: int = 64,
    decode: bool = True,
) -> NormalizedInput:
    canonical = canonicalize(text)
    folded = match_shadow(text)
    shadows = decode_shadows(canonical) if decode else []
    segments = build_segments(
        text,
        trust=trust,
        source=source,
        max_segments=max_segments,
    )
    return NormalizedInput(
        original=text,
        canonical=canonical,
        match=folded,
        shadows=shadows,
        segments=segments,
        truncated=len(text) > 500_000,
    )
