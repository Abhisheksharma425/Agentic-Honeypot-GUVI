"""
Scam Detection Service

Uses a hybrid approach combining:
1. Pattern-based detection (fast, rule-based)
2. LLM-based detection (accurate, context-aware)
"""

import re
from typing import Tuple, List
from openai import OpenAI

from config import settings, logger


class ScamDetector:
    """
    Detects scam intent in messages using pattern matching and LLM analysis.
    """
    
    # Common scam patterns
    URGENCY_PATTERNS = [
        r'\b(urgent|immediately|right now|today|within \d+ (hours?|minutes?))\b',
        r'\b(hurry|quick|fast|asap|emergency)\b',
        r'\b(last chance|final notice|deadline)\b',
    ]
    
    THREAT_PATTERNS = [
        r'\b(block(ed)?|suspend(ed)?|deactivat(ed?|e)|clos(ed?|e)|freez(e|ing))\b',
        r'\b(legal action|police|arrest|court|lawsuit)\b',
        r'\b(penalty|fine|charge|fee)\b',
    ]
    
    FINANCIAL_PATTERNS = [
        r'\b(bank account|account number|credit card|debit card)\b',
        r'\b(upi|paytm|gpay|phonepe|bhim)\b',
        r'\b(otp|pin|cvv|password|credentials)\b',
        r'\b(transfer|payment|transaction|amount|rupees?|rs\.?|₹)\b',
    ]
    
    IMPERSONATION_PATTERNS = [
        r'\b(rbi|reserve bank|income tax|it department)\b',
        r'\b(sbi|hdfc|icici|axis|kotak)\b',
        r'\b(customer (care|service|support)|helpline)\b',
        r'\b(government|official|authorized)\b',
    ]
    
    REQUEST_PATTERNS = [
        r'\b(click|tap|visit|go to|open)\s+(this|the)?\s*(link|url|website)\b',
        r'\b(share|send|provide|give|enter)\s+(your|the)?\s*(otp|pin|password|details)\b',
        r'\b(verify|confirm|validate|update)\s+(your)?\s*(account|identity|details)\b',
        r'\b(call|contact|reach)\s+(us|me|this number)\b',
    ]
    
    # Suspicious keywords for extraction
    SUSPICIOUS_KEYWORDS = [
        "urgent", "blocked", "suspended", "verify", "confirm", "otp", 
        "password", "pin", "cvv", "account", "transfer", "payment",
        "immediately", "click here", "link", "update", "expire",
        "lottery", "winner", "prize", "reward", "cashback", "refund",
        "kyc", "aadhar", "pan card", "document", "legal", "police"
    ]
    
    def __init__(self):
        """Initialize the scam detector."""
        self.client = None
        if settings.openai_api_key:
            self.client = OpenAI(api_key=settings.openai_api_key)
        else:
            logger.warning("OpenAI API key not configured. Using pattern-only detection.")
    
    def _pattern_score(self, text: str) -> Tuple[float, List[str]]:
        """
        Calculate scam likelihood score based on pattern matching.
        Returns a score (0-1) and list of matched keywords.
        """
        text_lower = text.lower()
        score = 0.0
        matched_keywords = []
        
        # Check each pattern category
        pattern_categories = [
            (self.URGENCY_PATTERNS, 0.15, "urgency"),
            (self.THREAT_PATTERNS, 0.25, "threat"),
            (self.FINANCIAL_PATTERNS, 0.20, "financial"),
            (self.IMPERSONATION_PATTERNS, 0.15, "impersonation"),
            (self.REQUEST_PATTERNS, 0.25, "request"),
        ]
        
        for patterns, weight, category in pattern_categories:
            for pattern in patterns:
                if re.search(pattern, text_lower, re.IGNORECASE):
                    score += weight
                    matched_keywords.append(category)
                    break  # Only count once per category
        
        # Check for suspicious keywords
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword.lower() in text_lower:
                if keyword not in matched_keywords:
                    matched_keywords.append(keyword)
        
        return min(score, 1.0), matched_keywords
    
    def _llm_analysis(self, text: str, conversation_context: str = "") -> Tuple[float, str]:
        """
        Use LLM to analyze message for scam intent.
        Returns confidence score and analysis notes.
        """
        if not self.client:
            return 0.0, "LLM analysis unavailable"
        
        try:
            prompt = f"""Analyze the following message for scam/fraud intent. Consider:
1. Social engineering tactics (urgency, authority, fear)
2. Requests for sensitive information (OTP, passwords, bank details)
3. Impersonation of officials/banks/government
4. Suspicious links or phone numbers
5. Too-good-to-be-true offers

Message to analyze:
"{text}"

{f"Previous conversation context: {conversation_context}" if conversation_context else ""}

Respond in this exact format:
SCAM_PROBABILITY: [0.0 to 1.0]
TACTICS_DETECTED: [comma-separated list of tactics]
ANALYSIS: [brief one-line analysis]"""

            response = self.client.chat.completions.create(
                model=settings.openai_model,
                messages=[
                    {"role": "system", "content": "You are a fraud detection expert. Analyze messages for scam intent."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=200,
                temperature=0.1
            )
            
            result = response.choices[0].message.content.strip()
            
            # Parse the response
            lines = result.split('\n')
            probability = 0.0
            analysis = ""
            
            for line in lines:
                if line.startswith("SCAM_PROBABILITY:"):
                    try:
                        probability = float(line.split(":")[1].strip())
                    except ValueError:
                        probability = 0.5
                elif line.startswith("ANALYSIS:"):
                    analysis = line.split(":", 1)[1].strip()
            
            logger.debug(f"LLM analysis result: probability={probability}, analysis={analysis}")
            return probability, analysis
            
        except Exception as e:
            logger.error(f"LLM analysis failed: {str(e)}")
            return 0.0, f"LLM analysis error: {str(e)}"
    
    def detect(self, text: str, conversation_history: List[dict] = None) -> Tuple[bool, float, List[str]]:
        """
        Detect if a message contains scam intent.
        
        Args:
            text: The message text to analyze
            conversation_history: Optional list of previous messages
            
        Returns:
            Tuple of (is_scam, confidence, detected_keywords)
        """
        logger.info(f"Analyzing message for scam intent: {text[:100]}...")
        
        # Pattern-based detection
        pattern_score, keywords = self._pattern_score(text)
        logger.debug(f"Pattern score: {pattern_score}, keywords: {keywords}")
        
        # LLM-based detection (if available)
        llm_score = 0.0
        if self.client:
            context = ""
            if conversation_history:
                context = " | ".join([f"{m.get('sender', 'unknown')}: {m.get('text', '')}" 
                                     for m in conversation_history[-3:]])
            llm_score, analysis = self._llm_analysis(text, context)
            logger.debug(f"LLM score: {llm_score}")
        
        # Combine scores (weighted average)
        if self.client:
            # Give more weight to LLM when available
            combined_score = (pattern_score * 0.4) + (llm_score * 0.6)
        else:
            combined_score = pattern_score
        
        # Threshold for scam detection
        is_scam = combined_score >= 0.5
        
        logger.info(f"Scam detection result: is_scam={is_scam}, confidence={combined_score:.2f}")
        return is_scam, combined_score, keywords


# Global instance
scam_detector = ScamDetector()
