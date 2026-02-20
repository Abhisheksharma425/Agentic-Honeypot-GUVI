"""
Tests for Intelligence Extraction Service
"""

import pytest
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.intelligence_extractor import IntelligenceExtractor


class TestBankAccountExtraction:
    """Test bank account number extraction."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_extract_account_number(self):
        """Test extraction of bank account numbers."""
        text = "Transfer to account number 123456789012"
        intel = self.extractor.extract(text)
        
        assert "123456789012" in intel.bankAccounts
    
    def test_ignore_phone_numbers(self):
        """Test that 10-digit phone numbers are not extracted as accounts."""
        text = "Call me at 9876543210"
        intel = self.extractor.extract(text)
        
        assert "9876543210" not in intel.bankAccounts
    
    def test_ignore_years(self):
        """Test that years are not extracted as accounts."""
        text = "This happened in 2024"
        intel = self.extractor.extract(text)
        
        assert "2024" not in intel.bankAccounts


class TestUPIExtraction:
    """Test UPI ID extraction."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_extract_upi_id(self):
        """Test extraction of UPI IDs."""
        text = "Send money to scammer@upi immediately"
        intel = self.extractor.extract(text)
        
        assert "scammer@upi" in intel.upiIds
    
    def test_extract_paytm_upi(self):
        """Test extraction of Paytm UPI ID."""
        text = "Pay to user123@paytm"
        intel = self.extractor.extract(text)
        
        assert "user123@paytm" in intel.upiIds
    
    def test_extract_bank_upi(self):
        """Test extraction of bank-specific UPI IDs."""
        text = "Transfer to account@oksbi or user@ybl"
        intel = self.extractor.extract(text)
        
        assert any("oksbi" in upi for upi in intel.upiIds)
        assert any("ybl" in upi for upi in intel.upiIds)


class TestPhoneNumberExtraction:
    """Test phone number extraction."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_extract_indian_mobile(self):
        """Test extraction of Indian mobile numbers."""
        text = "Call us at 9876543210 for help"
        intel = self.extractor.extract(text)
        
        assert any("9876543210" in phone for phone in intel.phoneNumbers)
    
    def test_extract_with_country_code(self):
        """Test extraction of numbers with country code."""
        text = "Contact: +91-9876543210"
        intel = self.extractor.extract(text)
        
        assert len(intel.phoneNumbers) > 0


class TestPhishingLinkExtraction:
    """Test phishing link extraction."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_extract_http_link(self):
        """Test extraction of HTTP links."""
        text = "Click here: http://malicious-site.tk/login"
        intel = self.extractor.extract(text)
        
        assert len(intel.phishingLinks) > 0
        assert any("malicious-site.tk" in link for link in intel.phishingLinks)
    
    def test_extract_https_link(self):
        """Test extraction of HTTPS links."""
        text = "Verify at https://fake-bank-verify.com"
        intel = self.extractor.extract(text)
        
        assert len(intel.phishingLinks) > 0


class TestKeywordExtraction:
    """Test suspicious keyword extraction."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_extract_urgency_keywords(self):
        """Test extraction of urgency keywords."""
        text = "This is urgent! Respond immediately to avoid suspension."
        intel = self.extractor.extract(text)
        
        assert "urgent" in intel.suspiciousKeywords
        assert "immediately" in intel.suspiciousKeywords
    
    def test_extract_threat_keywords(self):
        """Test extraction of threat keywords."""
        text = "Your account will be blocked and legal action will be taken."
        intel = self.extractor.extract(text)
        
        assert "blocked" in intel.suspiciousKeywords
        assert "legal action" in intel.suspiciousKeywords


class TestMergeIntelligence:
    """Test intelligence merging across messages."""
    
    def setup_method(self):
        self.extractor = IntelligenceExtractor()
    
    def test_merge_from_conversation(self):
        """Test merging intelligence from multiple messages."""
        messages = [
            {"text": "Send money to scammer@upi"},
            {"text": "Call us at 9876543210"},
            {"text": "Click http://fake-site.tk"},
        ]
        
        intel = self.extractor.extract_from_conversation(messages)
        
        assert len(intel.upiIds) > 0
        assert len(intel.phoneNumbers) > 0
        assert len(intel.phishingLinks) > 0
    
    def test_no_duplicates_in_merge(self):
        """Test that merging doesn't create duplicates."""
        messages = [
            {"text": "Send to scammer@upi now"},
            {"text": "Please send to scammer@upi immediately"},
        ]
        
        intel = self.extractor.extract_from_conversation(messages)
        
        # Should not have duplicates
        assert len(intel.upiIds) == len(set(intel.upiIds))


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
