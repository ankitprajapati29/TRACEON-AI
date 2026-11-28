
"""
TRACEON AI - Message Context Analysis

Purpose:
- Detect safety warnings and negated instructions.
- Detect scam discussions and reported incidents.
- Extract quoted or reported suspicious content.
- Preserve exact evidence positions.
- Distinguish standalone warnings from mixed suspicious messages.

Important:
- Deterministic, rule-based context analyser.
- Does not independently classify a message as safe or fraudulent.
- Context signals must never automatically suppress unrelated threat evidence.
"""

import re
from typing import Any


MAX_MESSAGE_LENGTH = 10_000
MAX_QUOTED_SEGMENTS = 50
MAX_QUOTED_SEGMENT_LENGTH = 500


# --------------------------------------------------
# 1. NEGATION AND SAFETY WARNING PATTERNS
# --------------------------------------------------

NEGATION_PATTERNS = [
    # English
    r"\bnever\s+share\b",
    r"\bdo\s+not\s+share\b",
    r"\bdon't\s+share\b",
    r"\bnever\s+send\b",
    r"\bdo\s+not\s+send\b",
    r"\bdon't\s+send\b",
    r"\bnever\s+provide\b",
    r"\bdo\s+not\s+provide\b",
    r"\bdon't\s+provide\b",
    r"\bnever\s+enter\b",
    r"\bdo\s+not\s+enter\b",
    r"\bdon't\s+enter\b",
    r"\bnever\s+reveal\b",
    r"\bdo\s+not\s+reveal\b",
    r"\bdon't\s+reveal\b",
    r"\bnever\s+click\b",
    r"\bdo\s+not\s+click\b",
    r"\bdon't\s+click\b",
    r"\bnever\s+transfer\b",
    r"\bdo\s+not\s+transfer\b",
    r"\bdon't\s+transfer\b",
    r"\bdo\s+not\s+follow\b",
    r"\bdon't\s+follow\b",
    r"\bnever\s+follow\b",
    r"\bdo\s+not\s+install\b",
    r"\bdon't\s+install\b",
    r"\bdo\s+not\s+scan\b",
    r"\bdon't\s+scan\b",
    r"\bdo\s+not\s+pay\b",
    r"\bdon't\s+pay\b",
    r"\bdo\s+not\s+approve\b",
    r"\bdon't\s+approve\b",

    # Roman Hindi / Hinglish
    r"\bmat\s+share\s+karo\b",
    r"\bshare\s+mat\s+karo\b",
    r"\bmat\s+bhejo\b",
    r"\bkabhi\s+mat\s+bhejo\b",
    r"\bkabhi\s+share\s+mat\s+karo\b",
    r"\bmat\s+batana\b",
    r"\bmat\s+do\b",
    r"\bmat\s+click\s+karo\b",
    r"\bclick\s+mat\s+karo\b",
    r"\bmat\s+kholo\b",
    r"\blink\s+mat\s+kholo\b",
    r"\bpaise\s+mat\s+bhejo\b",
    r"\bpaise\s+mat\s+transfer\s+karo\b",
    r"\bna\s+batayein\b",
    r"\bna\s+dein\b",
    r"\bis\s+message\s+par\s+bharosa\s+mat\s+karo\b",
    r"\bis\s+link\s+par\s+click\s+mat\s+karo\b",
    r"\binstructions?\s+follow\s+mat\s+karo\b",

    # Devanagari Hindi
    r"ओटीपी\s+मत\s+बताएं",
    r"ओटीपी\s+मत\s+बताइए",
    r"पासवर्ड\s+मत\s+बताएं",
    r"पिन\s+मत\s+बताएं",
    r"पैसे\s+मत\s+भेजें",
    r"लिंक\s+पर\s+क्लिक\s+न\s+करें",
    r"क्लिक\s+न\s+करें",
    r"शेयर\s+न\s+करें",
    r"इस\s+लिंक\s+पर\s+क्लिक\s+न\s+करें",
    r"इन\s+निर्देशों\s+का\s+पालन\s+न\s+करें",
]


SAFETY_WARNING_PATTERNS = [
    # English
    r"\bbeware\s+of\b",
    r"\bbe\s+careful\b",
    r"\bstay\s+alert\b",
    r"\bthis\s+is\s+a\s+warning\b",
    r"\bdo\s+not\s+follow\s+these\s+instructions\b",
    r"\bdon't\s+follow\s+these\s+instructions\b",
    r"\bthis\s+message\s+is\s+fraudulent\b",
    r"\bthis\s+message\s+is\s+a\s+scam\b",
    r"\bthis\s+link\s+is\s+suspicious\b",
    r"\bdo\s+not\s+trust\s+this\s+message\b",

    # Roman Hindi / Hinglish
    r"\bsavdhan\s+raho\b",
    r"\bsatark\s+raho\b",
    r"\bye\s+fraud\s+hai\b",
    r"\bye\s+scam\s+hai\b",
    r"\bis\s+message\s+par\s+bharosa\s+mat\s+karo\b",
    r"\bis\s+tarah\s+ke\s+message\s+se\s+bacho\b",

    # Devanagari Hindi
    r"सावधान\s+रहें",
    r"सतर्क\s+रहें",
    r"यह\s+फ्रॉड\s+है",
    r"यह\s+स्कैम\s+है",
    r"इस\s+संदेश\s+पर\s+भरोसा\s+न\s+करें",
]


# --------------------------------------------------
# 2. SCAM DISCUSSION AND REPORT PATTERNS
# --------------------------------------------------

DISCUSSION_PATTERNS = [
    # English
    r"\bi\s+received\b",
    r"\bi\s+got\s+(?:a|an)\b",
    r"\bsomeone\s+(?:sent|called|messaged)\b",
    r"\bthis\s+(?:is\s+)?(?:a\s+)?scam\b",
    r"\bscam\s+message\b",
    r"\bfraud\s+message\b",
    r"\bcyber\s+fraud\b",
    r"\bis\s+this\s+(?:a\s+)?scam\b",
    r"\bis\s+this\s+(?:a\s+)?fraud\b",
    r"\breceived\s+(?:a\s+)?(?:lottery|prize|reward)\s+message\b",
    r"\bscam\s+awareness\b",
    r"\bhow\s+to\s+avoid\s+(?:a\s+)?scam\b",
    r"\bfraud\s+awareness\b",
    r"\bi\s+am\s+reporting\b",
    r"\bi\s+want\s+to\s+report\b",
    r"\bsomeone\s+is\s+trying\s+to\s+scam\b",
    r"\bthe\s+message\s+says\b",
    r"\bthe\s+text\s+says\b",
    r"\bthe\s+sms\s+says\b",
    r"\bthe\s+sender\s+claims\b",
    r"\bthe\s+message\s+claims\b",
    r"\bi\s+was\s+asked\s+to\b",
    r"\bi\s+was\s+told\s+to\b",
    r"\bi\s+got\s+a\s+message\b",
    r"\bi\s+got\s+an\s+sms\b",

    # Roman Hindi / Hinglish
    r"\bye\s+(?:scam|fraud)\s+(?:hai|message\s+hai)\b",
    r"\bmujhe\s+(?:scam|fraud)\s+message\s+(?:aaya|mila)\b",
    r"\bscam\s+message\s+aaya\b",
    r"\bmere\s+paas\s+(?:scam|fraud)\s+message\s+aaya\b",
    r"\bkisi\s+ne\s+mujhe\s+message\s+bheja\b",
    r"\bscam\s+ki\s+report\b",
    r"\bfraud\s+ki\s+report\b",
    r"\bscam\s+ke\s+baare\s+mein\b",
    r"\bmessage\s+mein\s+likha\s+hai\b",
    r"\bsms\s+mein\s+likha\s+hai\b",
    r"\bmujhe\s+bola\s+gaya\b",

    # Devanagari Hindi
    r"मुझे\s+स्कैम\s+मैसेज\s+आया",
    r"मुझे\s+फ्रॉड\s+मैसेज\s+मिला",
    r"यह\s+एक\s+स्कैम\s+है",
    r"यह\s+फ्रॉड\s+मैसेज\s+है",
    r"स्कैम\s+की\s+शिकायत",
    r"फ्रॉड\s+की\s+शिकायत",
    r"मैसेज\s+में\s+लिखा\s+है",
]


# --------------------------------------------------
# 3. ACTIVE INSTRUCTION PATTERNS
# --------------------------------------------------

ACTIVE_INSTRUCTION_PATTERNS = [
    r"\bshare\s+(?:your\s+)?(?:otp|password|pin|cvv|credentials)\b",
    r"\bsend\s+(?:your\s+)?(?:otp|password|pin|cvv)\b",
    r"\bprovide\s+(?:your\s+)?(?:password|credentials|otp)\b",
    r"\benter\s+(?:your\s+)?(?:password|otp|pin)\b",
    r"\bclick\s+(?:on\s+)?(?:this\s+)?link\b",
    r"\bscan\s+(?:this\s+)?(?:qr|qr\s+code)\b",
    r"\bpay\s+(?:the\s+)?(?:fee|amount|deposit)\b",
    r"\bdeposit\s+(?:money|funds|an?\s+amount)\b",
    r"\btransfer\s+(?:money|funds)\b",
    r"\bsend\s+money\b",
    r"\binstall\s+(?:this\s+)?(?:app|application|apk)\b",
    r"\bapprove\s+(?:the\s+)?(?:payment|collect\s+request)\b",
    r"\bunless\s+you\s+(?:share|send|provide|enter)\b",
    r"\baccount\s+will\s+be\s+blocked\b",
    r"\baccount\s+will\s+be\s+suspended\b",
    r"\baccount\s+will\s+be\s+disabled\b",
    r"\bpassword\s+has\s+expired\b",
    r"\bcurrent\s+password\b",

    # Roman Hindi / Hinglish
    r"\botp\s+(?:bhejo|share\s+karo|batao)\b",
    r"\bpin\s+(?:batao|bhejo|daalo)\b",
    r"\bpassword\s+(?:bhejo|batao|share\s+karo)\b",
    r"\bpaise\s+(?:bhejo|jama\s+karo|transfer\s+karo)\b",
    r"\bqr\s+scan\s+karo\b",
    r"\blink\s+par\s+click\s+karo\b",
    r"\bapp\s+install\s+karo\b",
]


# --------------------------------------------------
# 4. QUOTATION PATTERNS
# --------------------------------------------------

QUOTATION_PATTERNS = [
    rf'"[^"\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}"',
    rf"'[^'\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}'",
    rf"“[^”\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}”",
    rf"‘[^’\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}’",
    rf"「[^」\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}」",
    rf"『[^』\n]{{1,{MAX_QUOTED_SEGMENT_LENGTH}}}』",
]


# --------------------------------------------------
# 5. COMPILE PATTERNS ONCE
# --------------------------------------------------

_COMPILED_NEGATION = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in NEGATION_PATTERNS
]

_COMPILED_SAFETY_WARNINGS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in SAFETY_WARNING_PATTERNS
]

_COMPILED_DISCUSSION = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in DISCUSSION_PATTERNS
]

_COMPILED_ACTIVE_INSTRUCTIONS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in ACTIVE_INSTRUCTION_PATTERNS
]

_COMPILED_QUOTATIONS = [
    re.compile(pattern)
    for pattern in QUOTATION_PATTERNS
]


# --------------------------------------------------
# 6. INTERNAL UTILITIES
# --------------------------------------------------

def _validate_message(message: str) -> str:
    """Validate and return a non-empty message."""

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    if len(message) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            f"Message exceeds maximum length of "
            f"{MAX_MESSAGE_LENGTH} characters."
        )

    return message


def _collect_matches(
    text: str,
    compiled_patterns: list[re.Pattern],
) -> list[dict[str, Any]]:
    """Collect unique pattern matches with exact character positions."""

    results: list[dict[str, Any]] = []
    seen: set[tuple[int, int, str]] = set()

    for pattern in compiled_patterns:
        for match in pattern.finditer(text):
            key = (
                match.start(),
                match.end(),
                match.group(0).casefold(),
            )

            if key in seen:
                continue

            seen.add(key)

            results.append({
                "matched_text": match.group(0),
                "start": match.start(),
                "end": match.end(),
                "pattern": pattern.pattern,
            })

    results.sort(
        key=lambda item: (item["start"], item["end"])
    )

    return results


def _find_matches(
    text: str,
    patterns: list[str],
) -> list[str]:
    """Backward-compatible helper returning matched regex patterns."""

    matches = []

    for pattern in patterns:
        if re.search(pattern, text, flags=re.IGNORECASE):
            matches.append(pattern)

    return matches


def _get_sentence_spans(
    text: str,
) -> list[tuple[int, int]]:
    """
    Split text into approximate sentence spans.

    Offsets always refer to the original input.
    """

    spans = []
    start = 0

    for match in re.finditer(r"[.!?。！？\n]+", text):
        end = match.end()

        if text[start:end].strip():
            spans.append((start, end))

        start = end

    if text[start:].strip():
        spans.append((start, len(text)))

    return spans


def _get_sentence_for_position(
    position: int,
    sentence_spans: list[tuple[int, int]],
) -> tuple[int, int] | None:
    """Return the sentence span containing a character position."""

    for start, end in sentence_spans:
        if start <= position < end:
            return start, end

    return None


def _get_quoted_spans(
    text: str,
) -> list[tuple[int, int]]:
    """Return unique quotation positions."""

    spans = []

    for pattern in _COMPILED_QUOTATIONS:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end()))

            if len(spans) >= MAX_QUOTED_SEGMENTS:
                break

        if len(spans) >= MAX_QUOTED_SEGMENTS:
            break

    return sorted(set(spans))


def _overlaps_spans(
    start: int,
    end: int,
    spans: list[tuple[int, int]],
) -> bool:
    """Check whether a match overlaps any supplied span."""

    return any(
        start < span_end and end > span_start
        for span_start, span_end in spans
    )


def _get_action_verb(text: str) -> str | None:
    """
    Extract the leading action verb from an instruction match.

    This is intentionally conservative and only supports
    the verbs covered by the existing rule patterns.
    """

    words = re.findall(r"[a-z]+", text.casefold())

    if not words:
        return None

    action_verbs = {
        "share", "send", "provide", "enter", "click",
        "scan", "pay", "deposit", "transfer", "install",
        "approve", "bhejo", "batao", "daalo", "karo",
        "jama",
    }

    for word in words:
        if word in action_verbs:
            return word

    return None


def _is_instruction_negated(
    message: str,
    instruction: dict[str, Any],
    negation_matches: list[dict[str, Any]],
    sentence_spans: list[tuple[int, int]],
) -> bool:
    """
    Determine whether a negation likely applies to an instruction.

    A negation only applies when:
    - It occurs in the same sentence.
    - It precedes the instruction.
    - Its action verb matches the instruction action.
    - No contrast or clause boundary separates them.

    This is a heuristic, not full natural-language parsing.
    """

    instruction_start = instruction["start"]
    instruction_sentence = _get_sentence_for_position(
        instruction_start,
        sentence_spans,
    )

    if instruction_sentence is None:
        return False

    instruction_verb = _get_action_verb(
        instruction["matched_text"]
    )

    if instruction_verb is None:
        return False

    for negation in negation_matches:
        negation_start = negation["start"]
        negation_end = negation["end"]

        negation_sentence = _get_sentence_for_position(
            negation_start,
            sentence_spans,
        )

        if negation_sentence != instruction_sentence:
            continue

        if negation_end > instruction_start:
            continue

        negation_text = negation["matched_text"].casefold()
        negation_verb = _get_action_verb(negation_text)

        if negation_verb != instruction_verb:
            continue

        gap = message[negation_end:instruction_start]

        # Do not carry negation across a contrast or a new clause.
        if re.search(
            r"\b(?:but|however|instead|although|whereas)\b|[,;:!?]",
            gap,
            flags=re.IGNORECASE,
        ):
            continue

        # A small gap is expected between "never share"
        # and "your OTP", for example.
        if len(gap) > 60:
            continue

        return True

    return False


# --------------------------------------------------
# 7. NEGATION DETECTION
# --------------------------------------------------

def detect_negation(message: str) -> dict[str, Any]:
    """Detect common safety warnings and negated instructions."""

    text = _validate_message(message)

    matches = _collect_matches(
        text,
        _COMPILED_NEGATION,
    )

    return {
        "is_negated": bool(matches),
        "matched_patterns": [
            item["pattern"]
            for item in matches
        ],
        "match_details": matches,
    }


# --------------------------------------------------
# 8. SAFETY WARNING DETECTION
# --------------------------------------------------

def detect_safety_warnings(message: str) -> dict[str, Any]:
    """Detect explicit safety-warning language."""

    text = _validate_message(message)

    matches = _collect_matches(
        text,
        _COMPILED_SAFETY_WARNINGS,
    )

    return {
        "has_safety_warning": bool(matches),
        "matched_patterns": [
            item["pattern"]
            for item in matches
        ],
        "match_details": matches,
    }


# --------------------------------------------------
# 9. DISCUSSION CONTEXT DETECTION
# --------------------------------------------------

def detect_discussion_context(message: str) -> dict[str, Any]:
    """Detect whether a message appears to discuss or report content."""

    text = _validate_message(message)

    matches = _collect_matches(
        text,
        _COMPILED_DISCUSSION,
    )

    return {
        "is_discussion": bool(matches),
        "matched_patterns": [
            item["pattern"]
            for item in matches
        ],
        "match_details": matches,
    }


# --------------------------------------------------
# 10. QUOTED CONTENT EXTRACTION
# --------------------------------------------------

def detect_quoted_content(message: str) -> dict[str, Any]:
    """Extract content enclosed in supported quotation marks."""

    text = _validate_message(message)

    quoted_segments = []
    seen = set()

    for pattern in _COMPILED_QUOTATIONS:
        for match in pattern.finditer(text):
            segment = match.group(0)

            if segment in seen:
                continue

            seen.add(segment)

            quoted_segments.append({
                "text": segment,
                "start": match.start(),
                "end": match.end(),
            })

            if len(quoted_segments) >= MAX_QUOTED_SEGMENTS:
                break

        if len(quoted_segments) >= MAX_QUOTED_SEGMENTS:
            break

    quoted_segments.sort(
        key=lambda item: (item["start"], item["end"])
    )

    return {
        "has_quoted_content": bool(quoted_segments),
        "quoted_segments": quoted_segments,
    }


# --------------------------------------------------
# 11. ACTIVE INSTRUCTION DETECTION
# --------------------------------------------------

def _detect_active_instruction_outside_negation(
    message: str,
    negation_matches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Detect active instructions without blanket sentence suppression.

    Quoted instructions remain visible as evidence.
    Negation only suppresses the action it likely governs.
    """

    sentence_spans = _get_sentence_spans(message)
    quoted_spans = _get_quoted_spans(message)

    raw_matches = _collect_matches(
        message,
        _COMPILED_ACTIVE_INSTRUCTIONS,
    )

    results = []

    for match in raw_matches:
        start = match["start"]
        end = match["end"]

        is_quoted = _overlaps_spans(
            start,
            end,
            quoted_spans,
        )

        is_negated = _is_instruction_negated(
            message,
            match,
            negation_matches,
            sentence_spans,
        )

        results.append({
            **match,
            "is_quoted": is_quoted,
            "is_negated": is_negated,
            "is_active": not is_negated,
            "context": (
                "negated"
                if is_negated
                else "quoted"
                if is_quoted
                else "active"
            ),
        })

    return results


# --------------------------------------------------
# 12. COMBINED CONTEXT ANALYSIS
# --------------------------------------------------

def analyze_context(message: str) -> dict[str, Any]:
    """
    Perform combined message context analysis.

    Possible context types:
        - mixed_context
        - discussion_or_report
        - safety_warning_or_negated_instruction
        - quoted_content
        - active_or_unknown

    is_negated is retained for backward compatibility.
    It is True only for a standalone safety warning.

    Context analysis never declares a message safe.
    """

    text = _validate_message(message)

    negation = detect_negation(text)
    safety_warning = detect_safety_warnings(text)
    discussion = detect_discussion_context(text)
    quotation = detect_quoted_content(text)

    has_negation = negation["is_negated"]
    has_discussion = discussion["is_discussion"]
    has_quotes = quotation["has_quoted_content"]
    has_safety_warning = safety_warning["has_safety_warning"]

    active_instruction_matches = (
        _detect_active_instruction_outside_negation(
            text,
            negation["match_details"],
        )
    )

    active_matches = [
        item
        for item in active_instruction_matches
        if item["is_active"]
    ]

    unquoted_active_matches = [
        item
        for item in active_matches
        if not item["is_quoted"]
    ]

    quoted_active_matches = [
        item
        for item in active_matches
        if item["is_quoted"]
    ]

    has_active_instruction = bool(active_matches)

    has_mixed_evidence = (
        has_negation
        and (
            has_discussion
            or has_quotes
            or has_active_instruction
        )
    )

    # Only a pure standalone warning can qualify for
    # the legacy global suppression signal.
    standalone_warning = (
        has_negation
        and not has_mixed_evidence
        and not has_discussion
        and not has_quotes
        and not has_active_instruction
    )

    if has_mixed_evidence:
        context_type = "mixed_context"

    elif has_discussion:
        context_type = "discussion_or_report"

    elif has_quotes:
        context_type = "quoted_content"

    elif standalone_warning:
        context_type = "safety_warning_or_negated_instruction"

    else:
        context_type = "active_or_unknown"

    return {
        "context_type": context_type,

        # Backward compatibility:
        # Existing engine may use this field for suppression.
        "is_negated": standalone_warning,

        # Raw context signals
        "has_negation": has_negation,
        "is_discussion": has_discussion,
        "has_quoted_content": has_quotes,
        "has_safety_warning": has_safety_warning,
        "has_active_instruction": has_active_instruction,
        "has_mixed_evidence": has_mixed_evidence,

        "evidence": {
            "negation_patterns": negation["matched_patterns"],
            "negation_matches": negation["match_details"],

            "safety_warning_patterns": (
                safety_warning["matched_patterns"]
            ),
            "safety_warning_matches": (
                safety_warning["match_details"]
            ),

            "discussion_patterns": discussion["matched_patterns"],
            "discussion_matches": discussion["match_details"],

            "active_instruction_matches": (
                active_instruction_matches
            ),

            "unquoted_active_instruction_matches": (
                unquoted_active_matches
            ),

            "quoted_active_instruction_matches": (
                quoted_active_matches
            ),

            "quoted_segments": quotation["quoted_segments"],
        },

        "limitations": [
            "Context detection uses predefined patterns.",
            "Negation scope is approximated using local action matching.",
            "Sentence boundaries may not match natural language perfectly.",
            "Contrast and clause detection is heuristic.",
            "Discussion language does not prove that all content is harmless.",
            "Quoted content may still contain an active threat.",
            "Active instruction patterns do not independently establish fraud.",
            "Unrecognized languages and spelling variations may be missed.",
            "Character offsets refer to the exact original input.",
            "Context indicators do not independently establish fraud.",
        ],
    }
