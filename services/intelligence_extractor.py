"""
Intelligence Extraction Service

Extracts actionable intelligence from scam conversations:
- Bank account numbers
- UPI IDs
- Phone numbers
- Phishing links
- Suspicious keywords
"""

import re
from typing import List, Set
from urllib.parse import urlparse

from models.response_models import ExtractedIntelligence
from config import logger


class IntelligenceExtractor:
    """
    Extracts scam-related intelligence from message text.
    """
    
    # Patterns for extraction
    BANK_ACCOUNT_PATTERN = r'\b\d{9,18}\b'  # 9-18 digit numbers (potential account numbers)
    
    UPI_ID_PATTERN = r'[\w.\-]+@[a-zA-Z]+'  # name@upi format
    
    PHONE_PATTERN = r'(?:\+91[\-\s]?)?[6-9]\d{9}|\+?\d{10,13}'  # Indian and international formats
    
    URL_PATTERN = r'https?://[^\s<>"{}|\\^`\[\]]+'  # HTTP/HTTPS URLs
    
    EMAIL_PATTERN = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    
    # Context-based patterns for IDs
    CASE_ID_PATTERN = r'(?:case|reference|ref|ticket)\s*(?:id|no|number|#)?\s*[:\-\s]?\s*([a-zA-Z0-9\-]{4,})'
    POLICY_NO_PATTERN = r'(?:policy|insurance)\s*(?:id|no|number|#)?\s*[:\-\s]?\s*([a-zA-Z0-9\-]{4,})'
    ORDER_NO_PATTERN = r'(?:order|tracking)\s*(?:id|no|number|#)?\s*[:\-\s]?\s*([a-zA-Z0-9\-]{4,})'
    
    # Keywords that indicate scam activity
    SCAM_KEYWORDS = {
        # ... (keep existing keywords) ...
        # Urgency
        "urgent", "immediately", "right now", "hurry", "quick", "asap",
        "last chance", "final notice", "deadline", "expire", "expiring",
        
        # Threats
        "blocked", "suspended", "deactivated", "closed", "frozen",
        "legal action", "police", "arrest", "court", "lawsuit",
        "penalty", "fine", "charge",
        
        # Financial
        "otp", "pin", "cvv", "password", "credentials",
        "bank account", "credit card", "debit card",
        "upi", "paytm", "gpay", "phonepe", "bhim",
        "transfer", "payment", "transaction",
        
        # Impersonation
        "rbi", "reserve bank", "income tax", "it department",
        "customer care", "customer service", "helpline",
        "government", "official", "authorized",
        "support", "agent", "executive",
        
        # Phishing
        "verify", "confirm", "validate", "update", "click here",
        "link", "form", "kyc", "submit",
        
        # Scam offers
        "lottery", "winner", "prize", "reward", "cashback", "refund",
        "congratulations", "selected", "lucky", "gift", "deal", "offer"
    }
    
    # ... (keep existing patterns) ...
    SUSPICIOUS_DOMAIN_PATTERNS = [
        r'.*\.(tk|ml|ga|cf|gq)$',  # Free domain TLDs often used in scams
        r'.*bit\.ly.*',
        r'.*tinyurl.*',
        r'.*t\.co.*',
        r'.*goo\.gl.*',
        r'.*-verify.*',
        r'.*-secure.*',
        r'.*-update.*',
        r'.*login.*bank.*',
        r'.*bank.*login.*',
        r'.*ngrok.*',  # Often used for tunneling
        r'.*serveo.*',
    ]
    
    def __init__(self):
        """Initialize the intelligence extractor."""
        pass

    def _extract_email_addresses(self, text: str) -> List[str]:
        """Extract email addresses from text."""
        matches = re.findall(self.EMAIL_PATTERN, text)
        return list(set(matches))

    def _extract_ids_by_context(self, text: str, pattern: str) -> List[str]:
        """Extract IDs based on surrounding context."""
        matches = re.findall(pattern, text, re.IGNORECASE)
        # Filter out matches that are just common words or too short
        valid_ids = [m for m in matches if len(m) > 3 and not m.lower() in ['the', 'this', 'that', 'your', 'my']]
        return list(set(valid_ids))

    def _extract_bank_accounts(self, text: str) -> List[str]:
        """Extract potential bank account numbers."""
        # Find all number sequences
        matches = re.findall(self.BANK_ACCOUNT_PATTERN, text)
        
        # Filter out obvious non-account numbers (like years, phone numbers)
        accounts = []
        for match in matches:
            # Skip if it looks like a year (1900-2100)
            if len(match) == 4 and match.startswith(('19', '20', '21')):
                continue
            # Skip if it's a 10-digit phone number starting with 6-9 (Indian mobile)
            if len(match) == 10 and match[0] in '6789':
                continue
            accounts.append(match)
        
        return list(set(accounts))
    
    def _extract_upi_ids(self, text: str) -> List[str]:
        """Extract UPI IDs from text."""
        matches = re.findall(self.UPI_ID_PATTERN, text, re.IGNORECASE)
        
        # Filter to valid UPI providers
        valid_upi_suffixes = [
            'upi', 'oksbi', 'okicici', 'okaxis', 'okhdfcbank', 'ybl', 'paytm',
            'apl', 'axisbank', 'sbi', 'icici', 'hdfcbank', 'ibl', 'axl'
        ]
        
        upi_ids = []
        for match in matches:
            suffix = match.split('@')[-1].lower()
            if any(valid_suffix in suffix for valid_suffix in valid_upi_suffixes):
                upi_ids.append(match)
        
        return list(set(upi_ids))
    
    def _extract_phone_numbers(self, text: str) -> List[str]:
        """Extract phone numbers from text."""
        matches = re.findall(self.PHONE_PATTERN, text)
        
        # Clean and normalize
        phone_numbers = []
        for match in matches:
            # Remove spaces and dashes
            cleaned = re.sub(r'[\s\-]', '', match)
            # Add +91 prefix for Indian numbers if missing
            if len(cleaned) == 10 and cleaned[0] in '6789':
                cleaned = '+91' + cleaned
            phone_numbers.append(cleaned)
        
        return list(set(phone_numbers))
    
    def _extract_phishing_links(self, text: str) -> List[str]:
        """Extract suspicious/phishing URLs from text."""
        matches = re.findall(self.URL_PATTERN, text)
        
        suspicious_links = []
        for url in matches:
            try:
                parsed = urlparse(url)
                domain = parsed.netloc.lower()
                
                # Check against suspicious patterns
                is_suspicious = False
                for pattern in self.SUSPICIOUS_DOMAIN_PATTERNS:
                    if re.match(pattern, domain, re.IGNORECASE):
                        is_suspicious = True
                        break
                
                # Also flag any URL in a scam context
                # (we're already in scam detection, so all URLs are suspect)
                if not is_suspicious:
                    # Check if domain looks unofficial
                    if any(bank in domain for bank in ['sbi', 'hdfc', 'icici', 'axis', 'rbi']):
                        # Check if it's NOT the official domain
                        official_domains = ['sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'rbi.org.in']
                        if not any(domain.endswith(official) for official in official_domains):
                            is_suspicious = True
                
                if is_suspicious or True:  # Flag all URLs in scam context
                    suspicious_links.append(url)
                    
            except Exception as e:
                logger.debug(f"Error parsing URL {url}: {e}")
                suspicious_links.append(url)  # Still include it
        
        return list(set(suspicious_links))
    
    def _extract_keywords(self, text: str) -> List[str]:
        """Extract suspicious keywords from text."""
        text_lower = text.lower()
        found_keywords = []
        
        for keyword in self.SCAM_KEYWORDS:
            if keyword in text_lower:
                found_keywords.append(keyword)
        
        return list(set(found_keywords))

    def extract(self, text: str) -> ExtractedIntelligence:
        """
        Extract all intelligence from a message.
        
        Args:
            text: Message text to analyze
            
        Returns:
            ExtractedIntelligence object with all findings
        """
        logger.debug(f"Extracting intelligence from: {text[:100]}...")
        
        intelligence = ExtractedIntelligence(
            bankAccounts=self._extract_bank_accounts(text),
            upiIds=self._extract_upi_ids(text),
            phoneNumbers=self._extract_phone_numbers(text),
            phishingLinks=self._extract_phishing_links(text),
            emailAddresses=self._extract_email_addresses(text),
            caseIds=self._extract_ids_by_context(text, self.CASE_ID_PATTERN),
            policyNumbers=self._extract_ids_by_context(text, self.POLICY_NO_PATTERN),
            orderNumbers=self._extract_ids_by_context(text, self.ORDER_NO_PATTERN),
            suspiciousKeywords=self._extract_keywords(text)
        )
        
        count_summary = (
            f"{len(intelligence.bankAccounts)} accounts, "
            f"{len(intelligence.upiIds)} UPIs, "
            f"{len(intelligence.phoneNumbers)} phones, "
            f"{len(intelligence.phishingLinks)} links, "
            f"{len(intelligence.emailAddresses)} emails, "
            f"{len(intelligence.caseIds)} case IDs"
        )
        logger.info(f"Extracted intelligence: {count_summary}")
        
        return intelligence
    
    def extract_from_conversation(self, messages: List[dict]) -> ExtractedIntelligence:
        """
        Extract intelligence from entire conversation history.
        
        Args:
            messages: List of message dictionaries with 'text' field
            
        Returns:
            Merged ExtractedIntelligence from all messages
        """
        combined = ExtractedIntelligence()
        
        for message in messages:
            text = message.get('text', '')
            if text:
                message_intel = self.extract(text)
                combined = combined.merge(message_intel)
        
        return combined


# Global instance
intelligence_extractor = IntelligenceExtractor()
