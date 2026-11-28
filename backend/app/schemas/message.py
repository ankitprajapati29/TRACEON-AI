
import unicodedata

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


class MessageRequest(BaseModel):
    """
    Validated input schema for message threat analysis.

    Supports SMS, WhatsApp, email and other text-based
    communication content.
    """

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_strip_whitespace=True,
        validate_assignment=True,
    )

    message: str = Field(
        ...,
        min_length=3,
        max_length=10000,
        description=(
            "Message content submitted for security "
            "and scam threat analysis."
        ),
        examples=[
            "Your account is suspended. Verify your details immediately.",
            "Congratulations! You have won a reward. Claim it now.",
        ],
    )

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        """
        Validate message input without destroying potentially
        important security evidence.
        """

        if not value:
            raise ValueError(
                "Message cannot be empty."
            )

        if len(value) < 3:
            raise ValueError(
                "Message must contain at least 3 characters."
            )

        if len(value) > 10000:
            raise ValueError(
                "Message exceeds the maximum allowed length."
            )

        for char in value:
            category = unicodedata.category(char)

            # Reject unsupported control characters.
            # Normal multiline messages remain supported.
            if category == "Cc" and char not in "\n\r\t":
                raise ValueError(
                    "Message contains unsupported control characters."
                )

            # Reject invalid Unicode surrogate characters.
            if category == "Cs":
                raise ValueError(
                    "Message contains invalid Unicode characters."
                )

        return value
