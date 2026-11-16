"""Voice-dump cleanup, em-dash elimination, and XML section normalization."""

from __future__ import annotations

import re

# Filler words and dictation hedges to remove from spoken brain dumps.
_PHRASE_FILLERS = (
    r"\byou know what i mean\b",
    r"\byou know\b",
    r"\bi mean\b",
    r"\bsort of\b",
    r"\bkind of\b",
    r"\bto be honest\b",
    r"\bat the end of the day\b",
    r"\blike i said\b",
    r"\bjust basically\b",
    r"\bokay so\b",
    r"\bright so\b",
    r"\bso yeah\b",
)

_SINGLE_FILLERS = (
    r"\bum+\b",
    r"\buh+\b",
    r"\berm?\b",
    r"\bahh?\b",
    r"\bhmm+\b",
    r"\bbasically\b",
    r"\bliterally\b",
    r"\bactually\b",
)

_PHRASE_RE = re.compile(
    r"(?:^|(?<=[\s,;.!?]))(?:" + "|".join(_PHRASE_FILLERS) + r")(?=$|[\s,;.!?])",
    re.IGNORECASE,
)
_SINGLE_RE = re.compile(
    r"(?:^|(?<=[\s,;.!?]))(?:" + "|".join(_SINGLE_FILLERS) + r")(?=$|[\s,;.!?])",
    re.IGNORECASE,
)
# Only strip standalone conversational "like" surrounded by commas, hesitation cues, or before an imperative verb.
_HESITATION_LIKE_RE = re.compile(
    r"(?:,\s*like\s*,|\b(?:so|and|but|well|you)\s+like[\s,]+(?=[a-z0-9])|"
    r"\blike[\s,]+(?=(?:check|fix|inspect|show|tell|run|build|make|create|update|"
    r"explain|summarize|help|give|find|write|edit|look|verify|test|debug|refactor)\b))",
    re.IGNORECASE,
)
# Collapse accidental stutter duplicates (e.g. "the the", "to to"), excluding digits/flags.
_STUTTER_RE = re.compile(r"\b([a-zA-Z]{2,})\s+\1\b", re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"(```[\s\S]*?```|`[^`\n]+`)")

# Spoken punctuation / structure cues that often appear in voice dumps.
_LEADING_FILLER_START_RE = re.compile(
    r"^(?:hey\s+(?:ai|claude|gemini|gpt|assistant)?[\s,]*|"
    r"can you\s+|could you\s+|please\s+|i need you to\s+|i want you to\s+)+",
    re.IGNORECASE,
)


def _apply_outside_code(text: str, transform) -> str:
    """Apply a text transformation only outside markdown code fences and inline backticks."""
    parts = _CODE_FENCE_RE.split(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = transform(parts[idx])
    return "".join(parts)


def _clean_prose_chunk(chunk: str) -> str:
    """Strip dictation fillers and redundant whitespace from a prose segment."""
    cleaned = _PHRASE_RE.sub("", chunk)
    cleaned = _SINGLE_RE.sub("", cleaned)
    cleaned = _HESITATION_LIKE_RE.sub(
        lambda m: (
            ", "
            if m.group(0).startswith(",")
            else ("" if m.group(0).lower().startswith("like") else m.group(0).split()[0] + " ")
        ),
        cleaned,
    )
    cleaned = _STUTTER_RE.sub(r"\1", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\s+([,.;:!?])", r"\1", cleaned)
    cleaned = re.sub(r"([,.;:!?])\s*,\s*", r"\1 ", cleaned)
    cleaned = re.sub(r"(^|\n)\s*[,;:]+\s*", r"\1", cleaned)
    return cleaned


def strip_voice_fillers(text: str) -> str:
    """Clean spoken filler words and dictation stutters while preserving code/paths."""
    if not text or not text.strip():
        return ""

    raw = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    cleaned = _apply_outside_code(raw, _clean_prose_chunk)
    cleaned = _LEADING_FILLER_START_RE.sub("", cleaned.strip())
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()

    if cleaned and cleaned[0].islower() and not cleaned.startswith(("./", "../", "~/")):
        first_token = cleaned.split(maxsplit=1)[0]
        if "/" not in first_token and "\\" not in first_token and "=" not in first_token:
            cleaned = cleaned[0].upper() + cleaned[1:]
    return cleaned


def enforce_no_em_dash(text: str) -> str:
    """Remove em-dashes and prose double-hyphens without altering CLI flags or code blocks."""

    def _replace_dashes(chunk: str) -> str:
        # Replace unicode em-dash (—) and en-dash used as prose separator.
        out = re.sub(r"\s*\u2014\s*", ", ", chunk)
        out = re.sub(r"\s+\u2013\s+", ", ", out)
        # Replace spaced double-hyphens in prose without touching --flags.
        out = re.sub(r"\s+--\s+", ", ", out)
        out = re.sub(r",\s*,+", ",", out)
        return out

    return _apply_outside_code(text, _replace_dashes)


def strip_llm_chatter(text: str) -> str:
    """Remove markdown code fences or preamble lines around XML returned by a small LLM."""
    cleaned = text.strip()
    # Unwrap ```xml ... ``` if the model wrapped the entire response.
    fence_match = re.match(r"^```(?:xml)?\s*\n([\s\S]*?)\n```\s*$", cleaned, re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    first_tag = cleaned.find("<")
    last_tag = cleaned.rfind(">")
    if first_tag > 0 and last_tag > first_tag:
        prefix = cleaned[:first_tag].strip().lower()
        if any(
            prefix.startswith(cue)
            for cue in ("here", "sure", "certainly", "of course", "below", "compiled")
        ):
            cleaned = cleaned[first_tag : last_tag + 1].strip()
    return enforce_no_em_dash(cleaned)


def extract_xml_tag(text: str, tag: str) -> str | None:
    """Extract inner text of the first matching <tag>...</tag> block, case-insensitively."""
    pattern = re.compile(rf"<{tag}>\s*([\s\S]*?)\s*</{tag}>", re.IGNORECASE)
    match = pattern.search(text)
    if not match:
        return None
    return match.group(1).strip()
