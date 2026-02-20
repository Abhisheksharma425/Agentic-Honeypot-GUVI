"""
Tests for Scam Detection Service
"""

import pytest
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.scam_detector import ScamDetector


class TestPatternDetection:
    """Test pattern-based scam detection."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.detector = ScamDetector()
    
    def test_urgency_detection(self):
        """Test detection of urgency patterns."""
        messages = [
            "Your account will be blocked immediately!",
            "Urgent: Verify your account now",
            "This is your last chance to save your account",
            "Act within 24 hours or face consequences",
        ]
        
        for msg in messages:
            score, keywords = self.detector._pattern_score(msg)
            assert score > 0, f"Failed to detect urgency in: {msg}"
            assert any(k in ["urgency", "urgent", "immediately"] for k in keywords) or "urgency" in keywords
    
    def test_threat_detection(self):
        """Test detection of threat patterns."""
        messages = [
            "Your account has been suspended",
            "We will take legal action against you",
            "Police will arrest you if you don't comply",
            "Your account will be blocked permanently",
        ]
        
        for msg in messages:
            score, keywords = self.detector._pattern_score(msg)
            assert score > 0, f"Failed to detect threat in: {msg}"
    
    def test_financial_detection(self):
        """Test detection of financial scam patterns."""
        messages = [
            "Share your bank account number",
            "Send the OTP you received",
            "Transfer Rs. 5000 to this UPI ID",
            "Enter your credit card CVV",
        ]
        
        for msg in messages:
            score, keywords = self.detector._pattern_score(msg)
            assert score > 0, f"Failed to detect financial scam in: {msg}"
    
    def test_impersonation_detection(self):
        """Test detection of impersonation patterns."""
        messages = [
            "This is RBI customer care",
            "I am calling from SBI Bank",
            "This is an official government notice",
            "Income Tax Department requires verification",
        ]
        
        for msg in messages:
            score, keywords = self.detector._pattern_score(msg)
            assert score > 0, f"Failed to detect impersonation in: {msg}"
    
    def test_legitimate_message(self):
        """Test that legitimate messages get low scores."""
        messages = [
            "Hi, how are you?",
            "Can we meet for coffee tomorrow?",
            "I finished the project report",
            "Happy birthday!",
        ]
        
        for msg in messages:
            score, keywords = self.detector._pattern_score(msg)
            assert score < 0.5, f"False positive on legitimate message: {msg}"
    
    def test_combined_scam_message(self):
        """Test detection of messages with multiple scam indicators."""
        message = "URGENT: Your SBI account will be blocked. Share your OTP immediately to verify."
        score, keywords = self.detector._pattern_score(message)
        
        assert score >= 0.5, "Failed to detect combined scam message"
        assert len(keywords) >= 3, "Should detect multiple scam indicators"


class TestFullDetection:
    """Test full detection pipeline."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.detector = ScamDetector()
    
    def test_detect_returns_tuple(self):
        """Test that detect returns expected format."""
        result = self.detector.detect("Your account is blocked")
        
        assert isinstance(result, tuple), "detect() should return a tuple"
        assert len(result) == 3, "detect() should return 3 elements"
        
        is_scam, confidence, keywords = result
        assert isinstance(is_scam, bool), "is_scam should be boolean"
        assert isinstance(confidence, float), "confidence should be float"
        assert isinstance(keywords, list), "keywords should be list"
    
    def test_scam_detection_basic(self):
        """Test basic scam message detection."""
        scam_messages = [
            "Your bank account will be blocked today. Verify immediately.",
            "Share your UPI ID to avoid account suspension.",
            "Click this link to update your KYC: http://fake-bank.tk",
            "You won a lottery of Rs 50 lakhs! Send OTP to claim.",
        ]
        
        for msg in scam_messages:
            is_scam, confidence, _ = self.detector.detect(msg)
            # Using pattern-only detection, threshold is 0.5
            assert is_scam or confidence >= 0.3, f"Low confidence for scam message: {msg}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
