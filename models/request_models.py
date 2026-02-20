"""
Pydantic models for API request validation.
"""

from typing import List, Optional, Union
from datetime import datetime
from pydantic import BaseModel, Field, field_validator
import uuid


class Message(BaseModel):
    """Single message in the conversation."""
    sender: str = Field(..., description="Message sender: 'scammer' or 'user'")
    text: str = Field(..., description="Message content")
    timestamp: Optional[Union[str, int, float]] = Field(default=None, description="Timestamp (ISO-8601 string or Unix milliseconds)")
    
    @field_validator('timestamp', mode='before')
    @classmethod
    def convert_timestamp(cls, v):
        """Convert Unix timestamp (milliseconds) to ISO-8601 string."""
        if v is None:
            return datetime.utcnow().isoformat() + "Z"
        if isinstance(v, (int, float)):
            # Convert Unix milliseconds to seconds, then to ISO string
            try:
                dt = datetime.utcfromtimestamp(v / 1000)  # Divide by 1000 for milliseconds
                return dt.isoformat() + "Z"
            except:
                return datetime.utcnow().isoformat() + "Z"
        return str(v)


class Metadata(BaseModel):
    """Optional metadata about the conversation."""
    channel: Optional[str] = Field(default="SMS", description="Communication channel: SMS/WhatsApp/Email/Chat")
    language: Optional[str] = Field(default="English", description="Language used")
    locale: Optional[str] = Field(default="IN", description="Country or region code")


def generate_session_id() -> str:
    """Generate a unique session ID."""
    return f"session-{uuid.uuid4().hex[:12]}"


class HoneypotRequest(BaseModel):
    """
    Complete honeypot API request.
    
    Example first message:
    {
        "message": {
            "sender": "scammer",
            "text": "Your bank account will be blocked today.",
            "timestamp": "2026-01-21T10:15:30Z"
        },
        "conversationHistory": [],
        "metadata": {
            "channel": "SMS",
            "language": "English",
            "locale": "IN"
        }
    }
    """
    # sessionId is optional - will be auto-generated if not provided
    sessionId: Optional[str] = Field(default_factory=generate_session_id, description="Unique session identifier (auto-generated if not provided)")
    message: Message = Field(..., description="Current incoming message")
    conversationHistory: List[Message] = Field(
        default_factory=list, 
        description="Previous messages in the conversation"
    )
    metadata: Optional[Metadata] = Field(
        default_factory=Metadata, 
        description="Optional conversation metadata"
    )
