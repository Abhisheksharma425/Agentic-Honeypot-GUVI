"""
Tests for FastAPI API Endpoints
"""

import pytest
from fastapi.testclient import TestClient
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Set test API key before importing
os.environ["API_SECRET_KEY"] = "test-api-key"

from main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def valid_headers():
    """Valid API headers."""
    return {
        "x-api-key": "test-api-key",
        "Content-Type": "application/json"
    }


@pytest.fixture
def invalid_headers():
    """Invalid API headers."""
    return {
        "x-api-key": "wrong-key",
        "Content-Type": "application/json"
    }


class TestHealthEndpoints:
    """Test health check endpoints."""
    
    def test_root_endpoint(self, client):
        """Test root health check."""
        response = client.get("/")
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "service" in data
    
    def test_health_endpoint(self, client):
        """Test detailed health check."""
        response = client.get("/health")
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "openai_configured" in data


class TestAuthentication:
    """Test API authentication."""
    
    def test_missing_api_key(self, client):
        """Test request without API key."""
        response = client.post(
            "/api/honeypot",
            json={
                "sessionId": "test-session",
                "message": {"sender": "scammer", "text": "test", "timestamp": "2024-01-01T00:00:00Z"}
            }
        )
        
        assert response.status_code == 401
    
    def test_invalid_api_key(self, client, invalid_headers):
        """Test request with invalid API key."""
        response = client.post(
            "/api/honeypot",
            headers=invalid_headers,
            json={
                "sessionId": "test-session",
                "message": {"sender": "scammer", "text": "test", "timestamp": "2024-01-01T00:00:00Z"}
            }
        )
        
        assert response.status_code == 401
    
    def test_valid_api_key(self, client, valid_headers):
        """Test request with valid API key."""
        response = client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-session-valid",
                "message": {"sender": "scammer", "text": "Hello", "timestamp": "2024-01-01T00:00:00Z"}
            }
        )
        
        assert response.status_code == 200


class TestHoneypotEndpoint:
    """Test main honeypot endpoint."""
    
    def test_basic_request(self, client, valid_headers):
        """Test basic honeypot request."""
        response = client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-basic",
                "message": {
                    "sender": "scammer",
                    "text": "Your bank account will be blocked today!",
                    "timestamp": "2024-01-01T00:00:00Z"
                },
                "conversationHistory": [],
                "metadata": {
                    "channel": "SMS",
                    "language": "English",
                    "locale": "IN"
                }
            }
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
        assert "reply" in data
        assert len(data["reply"]) > 0
    
    def test_follow_up_request(self, client, valid_headers):
        """Test follow-up message in conversation."""
        # First message
        client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-followup",
                "message": {
                    "sender": "scammer",
                    "text": "Your account is suspended",
                    "timestamp": "2024-01-01T00:00:00Z"
                },
                "conversationHistory": []
            }
        )
        
        # Follow-up message
        response = client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-followup",
                "message": {
                    "sender": "scammer",
                    "text": "Share your UPI ID to verify",
                    "timestamp": "2024-01-01T00:01:00Z"
                },
                "conversationHistory": [
                    {
                        "sender": "scammer",
                        "text": "Your account is suspended",
                        "timestamp": "2024-01-01T00:00:00Z"
                    },
                    {
                        "sender": "user",
                        "text": "What happened?",
                        "timestamp": "2024-01-01T00:00:30Z"
                    }
                ]
            }
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
    
    def test_scam_detection(self, client, valid_headers):
        """Test that scam messages are detected."""
        response = client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-scam-detect",
                "message": {
                    "sender": "scammer",
                    "text": "URGENT: Your SBI account will be blocked. Share OTP immediately!",
                    "timestamp": "2024-01-01T00:00:00Z"
                },
                "conversationHistory": []
            }
        )
        
        assert response.status_code == 200
        
        # Check session info
        session_response = client.get(
            "/api/session/test-scam-detect",
            headers=valid_headers
        )
        
        assert session_response.status_code == 200
        session_data = session_response.json()
        assert session_data["scamDetected"] == True


class TestSessionEndpoints:
    """Test session management endpoints."""
    
    def test_get_nonexistent_session(self, client, valid_headers):
        """Test getting a session that doesn't exist."""
        response = client.get(
            "/api/session/nonexistent-session-xyz",
            headers=valid_headers
        )
        
        assert response.status_code == 404
    
    def test_get_existing_session(self, client, valid_headers):
        """Test getting an existing session."""
        # Create session first
        client.post(
            "/api/honeypot",
            headers=valid_headers,
            json={
                "sessionId": "test-get-session",
                "message": {
                    "sender": "scammer",
                    "text": "Test message",
                    "timestamp": "2024-01-01T00:00:00Z"
                }
            }
        )
        
        # Get session info
        response = client.get(
            "/api/session/test-get-session",
            headers=valid_headers
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["sessionId"] == "test-get-session"
        assert "messageCount" in data
        assert "intelligence" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
