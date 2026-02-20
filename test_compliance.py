
import asyncio
from datetime import datetime
import logging
from services.intelligence_extractor import intelligence_extractor
from services.session_manager import session_manager
from models.response_models import GuviCallbackPayload
from utils.guvi_callback import send_guvi_callback

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("test_compliance")

def test_intelligence_extraction():
    logger.info("Testing Intelligence Extraction...")
    
    scam_text = """
    URGENT: Your SBI account has been compromised. 
    Ref ID: CASE-1234-ABCD. 
    Please contact support@fake-sbi.com immediately.
    Your Policy No: POL-98765 is at risk.
    Order # ORD-5555-XYZ pending.
    """
    
    intelligence = intelligence_extractor.extract(scam_text)
    
    # Check Emails
    assert "support@fake-sbi.com" in intelligence.emailAddresses, "Failed to extract email"
    logger.info(f"✅ Email extraction: {intelligence.emailAddresses}")
    
    # Check Case IDs
    assert any("CASE-1234-ABCD" in x for x in intelligence.caseIds), "Failed to extract Case ID"
    logger.info(f"✅ Case ID extraction: {intelligence.caseIds}")
    
    # Check Policy Numbers
    assert any("POL-98765" in x for x in intelligence.policyNumbers), "Failed to extract Policy Number"
    logger.info(f"✅ Policy Number extraction: {intelligence.policyNumbers}")
    
    # Check Order Numbers
    assert any("ORD-5555-XYZ" in x for x in intelligence.orderNumbers), "Failed to extract Order Number"
    logger.info(f"✅ Order Number extraction: {intelligence.orderNumbers}")

def test_session_metrics():
    logger.info("\nTesting Session Metrics...")
    
    session_id = "test-session-123"
    session = session_manager.create_session(session_id)
    
    start_time = session.start_time
    logger.info(f"Session started at: {start_time}")
    
    # Simulate a message interaction
    session_manager.increment_message_count(session_id)
    
    assert session.message_count == 1, "Message count should be 1"
    assert session.last_message_time >= start_time, "Last message time should be updated"
    
    logger.info(f"✅ Message count: {session.message_count}")
    logger.info(f"✅ Last message time updated: {session.last_message_time}")
    
    # Check Engagement Duration Calculation (in logic)
    duration = int(session.last_message_time - session.start_time)
    logger.info(f"✅ Calculated Engagement Duration: {duration}s")

async def test_callback_payload_structure():
    logger.info("\nTesting Callback Payload Structure...")
    
    session_id = "test-payload-generation"
    session = session_manager.create_session(session_id)
    session.scam_detected = True
    session.scam_confidence = 0.95
    session.message_count = 10
    
    # Add some dummy intelligence
    from models.response_models import ExtractedIntelligence
    intel = ExtractedIntelligence(
        bankAccounts=["123456"],
        emailAddresses=["scam@bad.com"]
    )
    session_manager.add_intelligence(session_id, intel)
    
    # Simulate time passing
    session.last_message_time = session.start_time + 120 # 2 minutes later
    
    duration_seconds = int(session.last_message_time - session.start_time)
    
    # Manually construct payload to verify it matches model
    payload = GuviCallbackPayload(
        sessionId=session.session_id,
        scamDetected=session.scam_detected,
        totalMessagesExchanged=session.message_count,
        engagementDurationSeconds=duration_seconds,
        extractedIntelligence=session.intelligence.to_dict(),
        agentNotes="Test notes",
        scamType="Bank Fraud",
        confidenceLevel=session.scam_confidence
    )
    
    logger.info(f"✅ Payload constructed successfully: {payload.model_dump_json()}")
    assert payload.engagementDurationSeconds == 120, "Duration should be 120"
    assert "emailAddresses" in payload.extractedIntelligence, "Payload should include emailAddresses"

if __name__ == "__main__":
    try:
        test_intelligence_extraction()
        test_session_metrics()
        asyncio.run(test_callback_payload_structure())
        logger.info("\n🎉 ALL COMPLIANCE TESTS PASSED!")
    except AssertionError as e:
        logger.error(f"\n❌ TEST FAILED: {str(e)}")
    except Exception as e:
        import traceback
        logger.error(f"\n❌ UNEXPECTED ERROR: {str(e)}")
        traceback.print_exc()
