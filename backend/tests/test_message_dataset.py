
import pytest

from app.services.message_detection.engine import (
    analyze_message_intelligence,
)


TEST_MESSAGES = [
    {
        "name": "Genuine college notice",
        "message": "Your college library will remain closed tomorrow.",
        "expected": "LOW",
    },
    {
        "name": "Genuine bank notification",
        "message": "Your account statement is ready. Please check your banking app.",
        "expected": "LOW",
    },
    {
        "name": "Bank account KYC scam",
        "message": "Your bank account will be blocked. Complete KYC immediately.",
        "expected": "HIGH",
    },
    {
        "name": "UPI cashback scam",
        "message": "Scan this QR code to receive your cashback.",
        "expected": "HIGH",
    },
    {
        "name": "Suspicious payment request",
        "message": "Send money immediately to verify your UPI account.",
        "expected": "HIGH",
    },
    {
        "name": "OTP stealing attempt",
        "message": "Share your OTP now to prevent your account from being blocked.",
        "expected": "HIGH",
    },
    {
        "name": "Fake reward message",
        "message": "Congratulations! You won a prize. Claim your reward immediately.",
        "expected": "HIGH",
    },
    {
        "name": "Phishing link message",
        "message": "Your account is suspended. Verify your details at http://example-login.xyz",
        "expected": "HIGH",
    },
    {
        "name": "Hinglish scam message",
        "message": "Aapka bank account block ho jayega. Abhi KYC update karo aur OTP share karo.",
        "expected": "HIGH",
    },
    {
        "name": "Hindi scam warning discussion",
        "message": "Mujhe ek fake bank message mila hai. Kisi ko bhi OTP share mat karna.",
        "expected": "LOW",
    },
]


@pytest.mark.parametrize(
    "case",
    TEST_MESSAGES,
    ids=[case["name"] for case in TEST_MESSAGES],
)
def test_real_world_message_dataset(case):
    result = analyze_message_intelligence(case["message"])

    actual = result["risk_assessment"]["risk_level"]

    assert actual == case["expected"], (
        f"\nTest case: {case['name']}"
        f"\nExpected: {case['expected']}"
        f"\nActual: {actual}"
        f"\nRisk assessment: {result['risk_assessment']}"
    )
