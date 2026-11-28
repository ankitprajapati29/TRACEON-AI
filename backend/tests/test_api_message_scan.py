
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_valid_suspicious_message():
    response = client.post(
        "/api/v1/scan/message",
        json={
            "message": "Your bank account will be blocked. Complete KYC verification immediately."
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["input_type"] == "message"
    assert "risk_assessment" in data["result"]
    assert data["result"]["risk_assessment"]["risk_level"] in [
        "LOW", "MEDIUM", "HIGH"
    ]


def test_normal_message():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "Hello, have a nice day."},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["result"]["risk_assessment"]["risk_level"] == "LOW"


def test_empty_message():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": ""},
    )

    assert response.status_code == 422


def test_message_too_short():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "ab"},
    )

    assert response.status_code == 422


def test_message_too_long():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "A" * 10001},
    )

    assert response.status_code == 422


def test_message_with_extra_spaces():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "   Hello, have a nice day.   "},
    )

    assert response.status_code == 200
    assert response.json()["success"] is True
