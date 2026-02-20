"""
GUVI Hackathon Callback Utility

Sends final results to the GUVI evaluation endpoint.
"""

import httpx
from typing import Optional

from models.response_models import GuviCallbackPayload, SessionState
from config import settings, logger


async def send_guvi_callback(session: SessionState) -> bool:
    """
    Send the final extracted intelligence to the GUVI evaluation endpoint.
    
    Args:
        session: The session state containing all extracted information
        
    Returns:
        True if callback was successful, False otherwise
    """
    # We should send the callback regardless of detection status to ensure we get points
    # for engagement and intelligence if the detection threshold wasn't quite met.
    # if not session.scam_detected:
    #     logger.warning(f"Skipping callback for session {session.session_id}: scam not detected")
    #     return False
    
    if session.callback_sent:
        logger.warning(f"Callback already sent for session {session.session_id}")
        return False
    
    # Calculate engagement duration
    duration_seconds = int(session.last_message_time - session.start_time)
    
    # Infer scam type based on intelligence
    scam_type = "Generic Scam"
    if session.intelligence.upiIds:
        scam_type = "UPI Fraud"
    elif session.intelligence.bankAccounts:
        scam_type = "Bank Fraud"
    elif session.intelligence.phishingLinks:
        scam_type = "Phishing"
    elif any(k in ["otp", "pin", "cvv"] for k in session.intelligence.suspiciousKeywords):
        scam_type = "Financial Fraud"
        
    # Build the payload
    payload = GuviCallbackPayload(
        sessionId=session.session_id,
        scamDetected=session.scam_detected,
        totalMessagesExchanged=session.message_count,
        engagementDurationSeconds=duration_seconds,
        extractedIntelligence=session.intelligence.to_dict(),
        agentNotes="; ".join(session.agent_notes) if session.agent_notes else "Scam engagement completed",
        scamType=scam_type,
        confidenceLevel=session.scam_confidence
    )
    
    logger.info(f"Sending GUVI callback for session {session.session_id} (Duration: {duration_seconds}s)")
    logger.debug(f"Callback payload: {payload.model_dump_json()}")
    
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                settings.guvi_callback_url,
                json=payload.model_dump(),
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code == 200:
                logger.info(f"GUVI callback successful for session {session.session_id}")
                return True
            else:
                logger.error(f"GUVI callback failed: {response.status_code} - {response.text}")
                return False
                
    except httpx.TimeoutException:
        logger.error(f"GUVI callback timeout for session {session.session_id}")
        return False
    except Exception as e:
        logger.error(f"GUVI callback error for session {session.session_id}: {str(e)}")
        return False


async def send_guvi_callback_sync(
    session_id: str,
    scam_detected: bool,
    total_messages: int,
    intelligence_dict: dict,
    agent_notes: str
) -> bool:
    """
    Send callback using individual parameters (convenience method).
    
    Args:
        session_id: Session identifier
        scam_detected: Whether scam was detected
        total_messages: Total message count
        intelligence_dict: Dictionary of extracted intelligence
        agent_notes: Notes about the engagement
        
    Returns:
        True if successful, False otherwise
    """
    payload = {
        "sessionId": session_id,
        "scamDetected": scam_detected,
        "totalMessagesExchanged": total_messages,
        "extractedIntelligence": intelligence_dict,
        "agentNotes": agent_notes
    }
    
    logger.info(f"Sending GUVI callback for session {session_id}")
    
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                settings.guvi_callback_url,
                json=payload,
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code == 200:
                logger.info(f"GUVI callback successful for session {session_id}")
                return True
            else:
                logger.error(f"GUVI callback failed: {response.status_code} - {response.text}")
                return False
                
    except Exception as e:
        logger.error(f"GUVI callback error: {str(e)}")
        return False
