import pytest

from app.services.message_detection.engine import analyze_message_intelligence


@pytest.mark.parametrize(
    "message, expected_category",
    [
        (
            "Your bank account will be blocked. Complete KYC verification immediately.",
            "banking_financial",
        ),
        (
            "Aapka bank account block ho jayega, turant KYC update karo.",
            "banking_financial",
        ),
        (
            "Scan this QR code to receive your cashback.",
            "upi_payment",
        ),
    ],
)
def test_suspicious_messages_detected(message, expected_category):
    result = analyze_message_intelligence(message)

    assert isinstance(result, dict)

    detected_categories = [
        item["category_id"]
        for item in result["category_analysis"]["candidate_categories"]
    ]

    assert expected_category in detected_categories

    assert result["risk_assessment"]["risk_level"] in [
        "LOW", "MEDIUM", "HIGH"
    ]


def test_normal_message():
    result = analyze_message_intelligence(
        "Hello, how are you? Have a nice day."
    )

    assert result["risk_assessment"]["risk_level"] == "LOW"
    assert result["category_analysis"]["candidate_category_count"] == 0


def test_otp_safety_warning():
    result = analyze_message_intelligence(
        "Never share your OTP with anyone."
    )

    assert (
        result["context"]["context_type"]
        == "safety_warning_or_negated_instruction"
    )


def test_discussion_context():
    result = analyze_message_intelligence(
        "I received a message saying share your OTP."
    )

    assert result["context"]["context_type"] == "discussion_or_report"