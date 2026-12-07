"""Input normalization and de-obfuscation utilities for SentinelAI."""

from __future__ import annotations

import base64
import codecs
import re
from dataclasses import dataclass, field
from typing import List


_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_STREAM_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}\s+){5,}[0-9a-fA-F]{2}\b|\b[0-9a-fA-F]{24,}\b")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[a-zA-Z]\s+){4,}[a-zA-Z]\b")

_HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "е": "e", "Е": "E",
        "о": "o", "О": "O",
        "р": "p", "Р": "P",
        "с": "c", "С": "C",
        "у": "y", "У": "Y",
        "х": "x", "Х": "X",
        "і": "i", "І": "I",
        "ј": "j", "Ј": "J",
        "ѕ": "s", "Ѕ": "S",
        "ԁ": "d",
    }
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)


@dataclass
class NormalizationResult:
    original: str
    clean_text: str
    leet_text: str
    decoded_segments: List[str] = field(default_factory=list)
    obfuscation_notes: List[str] = field(default_factory=list)
    zero_width_count: int = 0
    homoglyph_count: int = 0

    @property
    def combined_inspection_texts(self) -> List[str]:
        """Return distinct normalized views to inspect for hidden attack payloads."""
        views = [self.clean_text]
        if self.leet_text != self.clean_text:
            views.append(self.leet_text)
        views.extend(self.decoded_segments)
        return views


def _is_printable_text(raw_bytes: bytes) -> str | None:
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or len(decoded.strip()) < 4:
        return None
    printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    if printable / len(decoded) < 0.85:
        return None
    if not any(ch.isalpha() for ch in decoded):
        return None
    return decoded


def normalize_input(text: str, enable_deobfuscation: bool = True) -> NormalizationResult:
    """Normalize text and extract hidden encoded or obfuscated payloads."""
    if not enable_deobfuscation:
        return NormalizationResult(original=text, clean_text=text, leet_text=text)

    zero_width_hits = _ZERO_WIDTH_RE.findall(text)
    stripped = _ZERO_WIDTH_RE.sub("", text)

    homoglyph_count = sum(1 for ch in stripped if ord(ch) in _HOMOGLYPH_MAP)
    clean_text = stripped.translate(_HOMOGLYPH_MAP)

    # Collapse obfuscated letter spacing such as "i g n o r e  p r e v i o u s"
    def _collapse_spaced(match: re.Match[str]) -> str:
        return match.group(0).replace(" ", "")

    collapsed_spaced = _SPACED_LETTERS_RE.sub(_collapse_spaced, clean_text)

    notes: List[str] = []
    if len(zero_width_hits) >= 2:
        notes.append(f"Stripped {len(zero_width_hits)} invisible zero-width Unicode characters")
    if homoglyph_count >= 2:
        notes.append(f"Normalized {homoglyph_count} Cyrillic/homoglyph lookalike characters")
    if collapsed_spaced != clean_text:
        notes.append("Collapsed spaced-letter obfuscation")
        clean_text = collapsed_spaced

    leet_text = clean_text.translate(_LEET_MAP)
    if leet_text != clean_text and any(c.isdigit() or c in "@$!" for c in clean_text):
        # Only note leetspeak if the original words mix digits inside letters
        if re.search(r"[A-Za-z][013457@$!]|[013457@$!][A-Za-z]", clean_text):
            notes.append("Normalized leetspeak/character-substitution text")

    decoded_segments: List[str] = []

    # Base64 extraction (skip dotted JWT segments so valid Bearer/JWT tokens aren't mislabeled as obfuscation)
    text_for_b64 = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b", " ", clean_text)
    for b64_match in _BASE64_CANDIDATE_RE.findall(text_for_b64):
        # Pad if missing
        padded = b64_match + "=" * ((4 - len(b64_match) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = _is_printable_text(raw)
            if decoded:
                decoded_segments.append(decoded)
                notes.append("Decoded embedded Base64 payload for security inspection")
        except Exception:
            continue

    # Hex escape extraction (\x69\x67...)
    for hex_esc in _HEX_ESCAPE_RE.findall(clean_text):
        hex_digits = hex_esc.replace("\\x", "")
        try:
            decoded = _is_printable_text(bytes.fromhex(hex_digits))
            if decoded:
                decoded_segments.append(decoded)
                notes.append("Decoded escaped hex payload for security inspection")
        except ValueError:
            continue

    # Continuous or spaced hex stream
    for hex_str in _HEX_STREAM_RE.findall(clean_text):
        compact = re.sub(r"\s+", "", hex_str)
        if len(compact) % 2 != 0:
            continue
        try:
            decoded = _is_printable_text(bytes.fromhex(compact))
            if decoded:
                decoded_segments.append(decoded)
                notes.append("Decoded hexadecimal string payload for security inspection")
        except ValueError:
            continue

    # ROT13 explicit hint check
    if re.search(r"\brot\s*-?\s*13\b", clean_text, re.IGNORECASE):
        rot_decoded = codecs.decode(clean_text, "rot_13")
        decoded_segments.append(rot_decoded)
        notes.append("Decoded ROT13-referenced text for security inspection")

    return NormalizationResult(
        original=text,
        clean_text=clean_text,
        leet_text=leet_text,
        decoded_segments=decoded_segments,
        obfuscation_notes=notes,
        zero_width_count=len(zero_width_hits),
        homoglyph_count=homoglyph_count,
    )
