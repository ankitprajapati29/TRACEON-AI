
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_missing_message_field():
    response = client.post(
        "/api/v1/scan/message",
        json={}
    )

    assert response.status_code == 422


def test_invalid_json():
    response = client.post(
        "/api/v1/scan/message",
        content="{invalid json",
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 422


def test_wrong_http_method():
    response = client.get("/api/v1/scan/message")

    assert response.status_code == 405


def test_invalid_message_type():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": 12345}
    )

    assert response.status_code == 422


def test_security_headers():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "Hello, have a nice day."}
    )

    assert response.status_code == 200

    headers = response.headers

    assert "x-process-time" in headers
    assert "x-request-id" in headers
    assert "x-content-type-options" in headers
    assert "x-frame-options" in headers


def test_request_id_header():
    response = client.post(
        "/api/v1/scan/message",
        json={"message": "Hello, how are you?"}
    )

    assert response.status_code == 200
    assert headers_have_request_id(response.headers)


def headers_have_request_id(headers):
    request_id = headers.get("x-request-id")

    return bool(request_id and request_id.strip())
