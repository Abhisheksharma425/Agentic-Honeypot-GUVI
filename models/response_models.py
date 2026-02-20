"""
Pydantic models for API responses and internal data structures.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field


class HoneypotResponse(BaseModel):
    """
    API response format.
    
    Example:
    {
        "status": "success",
        "reply": "Why is my account being suspended?"
    }
    """
    status: str = Field(default="success", description="Response status")
    reply: str = Field(..., description="AI agent's response to the scammer")


class ExtractedIntelligence(BaseModel):
    """
    Intelligence extracted from the conversation.
    Accumulated across all messages in a session.
    """
    bankAccounts: List[str] = Field(default_factory=list, description="Detected bank account numbers")
    upiIds: List[str] = Field(default_factory=list, description="Detected UPI IDs")
    phishingLinks: List[str] = Field(default_factory=list, description="Detected phishing/suspicious URLs")
    phoneNumbers: List[str] = Field(default_factory=list, description="Detected phone numbers")
    emailAddresses: List[str] = Field(default_factory=list, description="Detected email addresses")
    caseIds: List[str] = Field(default_factory=list, description="Detected case/reference IDs")
    policyNumbers: List[str] = Field(default_factory=list, description="Detected policy numbers")
    orderNumbers: List[str] = Field(default_factory=list, description="Detected order numbers")
    suspiciousKeywords: List[str] = Field(default_factory=list, description="Detected scam-related keywords")
    
    def merge(self, other: "ExtractedIntelligence") -> "ExtractedIntelligence":
        """Merge intelligence from another extraction, avoiding duplicates."""
        return ExtractedIntelligence(
            bankAccounts=list(set(self.bankAccounts + other.bankAccounts)),
            upiIds=list(set(self.upiIds + other.upiIds)),
            phishingLinks=list(set(self.phishingLinks + other.phishingLinks)),
            phoneNumbers=list(set(self.phoneNumbers + other.phoneNumbers)),
            emailAddresses=list(set(self.emailAddresses + other.emailAddresses)),
            caseIds=list(set(self.caseIds + other.caseIds)),
            policyNumbers=list(set(self.policyNumbers + other.policyNumbers)),
            orderNumbers=list(set(self.orderNumbers + other.orderNumbers)),
            suspiciousKeywords=list(set(self.suspiciousKeywords + other.suspiciousKeywords))
        )
    
    def is_empty(self) -> bool:
        """Check if no intelligence has been extracted."""
        return (
            len(self.bankAccounts) == 0 and
            len(self.upiIds) == 0 and
            len(self.phishingLinks) == 0 and
            len(self.phoneNumbers) == 0 and
            len(self.emailAddresses) == 0 and
            len(self.caseIds) == 0 and
            len(self.policyNumbers) == 0 and
            len(self.orderNumbers) == 0 and
            len(self.suspiciousKeywords) == 0
        )
    
    def to_dict(self) -> Dict[str, List[str]]:
        """Convert to dictionary for JSON serialization."""
        return {
            "bankAccounts": self.bankAccounts,
            "upiIds": self.upiIds,
            "phishingLinks": self.phishingLinks,
            "phoneNumbers": self.phoneNumbers,
            "emailAddresses": self.emailAddresses,
            "caseIds": self.caseIds,
            "policyNumbers": self.policyNumbers,
            "orderNumbers": self.orderNumbers,
            "suspiciousKeywords": self.suspiciousKeywords
        }


class GuviCallbackPayload(BaseModel):
    """
    Payload for the GUVI evaluation callback.
    """
    sessionId: str = Field(..., description="Session ID from the platform")
    scamDetected: bool = Field(..., description="Whether scam intent was confirmed")
    totalMessagesExchanged: int = Field(..., description="Total messages in the session")
    engagementDurationSeconds: int = Field(..., description="Duration of the engagement in seconds")
    extractedIntelligence: Dict[str, List[str]] = Field(..., description="Extracted intelligence")
    agentNotes: str = Field(..., description="Summary of scammer behavior")
    scamType: Optional[str] = Field(default=None, description="Type of scam detected")
    confidenceLevel: Optional[float] = Field(default=None, description="Confidence score of detection")


class SessionState(BaseModel):
    """
    Internal state tracking for a conversation session.
    """
    session_id: str
    start_time: float = Field(default_factory=lambda: datetime.now().timestamp())
    last_message_time: float = Field(default_factory=lambda: datetime.now().timestamp())
    scam_detected: bool = False
    scam_confidence: float = 0.0
    message_count: int = 0
    intelligence: ExtractedIntelligence = Field(default_factory=ExtractedIntelligence)
    agent_notes: List[str] = Field(default_factory=list)
    callback_sent: bool = False
    conversation_summary: str = ""
