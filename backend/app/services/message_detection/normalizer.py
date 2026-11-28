
import re
import unicodedata


# Characters that can invisibly split words or manipulate text direction.
# These are removed only from the detection copy.
_INVISIBLE_FORMAT_CHARACTERS = frozenset({
    "\u00ad",  # Soft hyphen
    "\u061c",  # Arabic Letter Mark
    "\u200b",  # Zero Width Space
    "\u200e",  # Left-to-Right Mark
    "\u200f",  # Right-to-Left Mark
    "\u202a",  # Left-to-Right Embedding
    "\u202b",  # Right-to-Left Embedding
    "\u202c",  # Pop Directional Formatting
    "\u202d",  # Left-to-Right Override
    "\u202e",  # Right-to-Left Override
    "\u2060",  # Word Joiner
    "\u2066",  # Left-to-Right Isolate
    "\u2067",  # Right-to-Left Isolate
    "\u2068",  # First Strong Isolate
    "\u2069",  # Pop Directional Isolate
    "\ufeff",  # BOM / Zero Width No-Break Space
})

# Keep ordinary whitespace temporarily; collapse it later.
_ALLOWED_WHITESPACE = frozenset({
    "\n",
    "\r",
    "\t",
})

_WHITESPACE_PATTERN = re.compile(r"\s+")


def normalize_message(message: str) -> str:
    """
    Normalize untrusted message text for TRACEON AI detection.

    Processing:
        1. Validate input type.
        2. Apply Unicode NFC normalization.
        3. Remove selected invisible formatting characters.
        4. Remove unwanted control characters.
        5. Collapse repeated whitespace.
        6. Apply Unicode-aware case folding.
        7. Apply NFC normalization again.

    Important:
        - This function returns a detection copy.
        - Never replace the original message with this output.
        - Preserve original input separately for evidence and reporting.
        - ZWJ and ZWNJ are intentionally preserved because they can
          be meaningful in Indic languages and emoji sequences.
        - NFC is used instead of NFKC to avoid unnecessary
          compatibility transformations.

    Args:
        message: Original untrusted message.

    Returns:
        Normalized message string.

    Raises:
        TypeError: If message is not a string.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message:
        return ""

    # Step 1: Canonical Unicode normalization.
    text = unicodedata.normalize("NFC", message)

    # Step 2: Remove selected invisible formatting characters.
    text = "".join(
        char
        for char in text
        if char not in _INVISIBLE_FORMAT_CHARACTERS
    )

    # Step 3: Remove control characters while preserving
    # normal whitespace for the next processing step.
    text = "".join(
        char
        for char in text
        if (
            unicodedata.category(char) != "Cc"
            or char in _ALLOWED_WHITESPACE
        )
    )

    # Step 4: Normalize repeated spaces, tabs and newlines.
    text = _WHITESPACE_PATTERN.sub(" ", text).strip()

    if not text:
        return ""

    # Step 5: Unicode-aware case-insensitive normalization.
    text = text.casefold()

    # Step 6: Normalize again after case folding.
    text = unicodedata.normalize("NFC", text)

    return text
