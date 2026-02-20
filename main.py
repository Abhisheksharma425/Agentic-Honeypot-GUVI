from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from contextlib import asynccontextmanager
import asyncio

from config import settings, logger
from models.request_models import HoneypotRequest
from models.response_models import HoneypotResponse
from middleware.auth import verify_api_key
from services.scam_detector import scam_detector
from services.ai_agent import ai_agent
from services.intelligence_extractor import intelligence_extractor
from services.session_manager import session_manager
from services.honeypot_graph import honeypot_graph
from utils.guvi_callback import send_guvi_callback
from utils.guvi_callback import send_guvi_callback


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events."""
    logger.info("=" * 50)
    logger.info("Agentic Honeypot API starting up...")
    logger.info(f"OpenAI Model: {settings.openai_model}")
    logger.info(f"Log Level: {settings.log_level}")
    logger.info(f"GUVI Callback URL: {settings.guvi_callback_url}")
    logger.info("=" * 50)
    
    # Start background session cleanup task
    cleanup_task = asyncio.create_task(periodic_cleanup())
    
    yield
    
    # Cleanup on shutdown
    cleanup_task.cancel()
    logger.info("Agentic Honeypot API shutting down...")


async def periodic_cleanup():
    """Periodically clean up expired sessions."""
    while True:
        await asyncio.sleep(3600)  # Every hour
        session_manager.cleanup_expired()


# Create FastAPI app
app = FastAPI(
    title="Agentic Honeypot API",
    description="AI-powered honeypot for scam detection and intelligence extraction",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Custom validation error handler for better error messages
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Handle validation errors with clear messages."""
    # Log the raw request body for debugging
    try:
        body = await request.body()
        body_str = body.decode('utf-8') if body else "empty"
        logger.warning(f"RAW REQUEST BODY: {body_str}")
    except Exception as e:
        logger.warning(f"Could not read request body: {e}")
    
    errors = exc.errors()
    error_messages = []
    for error in errors:
        loc = " -> ".join(str(l) for l in error.get("loc", []))
        msg = error.get("msg", "Invalid value")
        error_messages.append(f"{loc}: {msg}")
    
    logger.warning(f"Validation error: {error_messages}")
    return JSONResponse(
        status_code=422,
        content={
            "status": "error",
            "reply": f"Validation error: {'; '.join(error_messages)}",
            "detail": error_messages
        }
    )


@app.get("/")
async def root():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "Agentic Honeypot API",
        "version": "1.0.0",
        "active_sessions": session_manager.get_session_count()
    }


@app.get("/health")
async def health_check():
    """Detailed health check."""
    return {
        "status": "healthy",
        "openai_configured": bool(settings.openai_api_key),
        "model": settings.openai_model,
        "active_sessions": session_manager.get_session_count()
    }


@app.post("/api/honeypot", response_model=HoneypotResponse)
async def honeypot_endpoint(
    request: HoneypotRequest,
    background_tasks: BackgroundTasks,
    api_key: str = Depends(verify_api_key)
):
    """
    Main honeypot endpoint for scam message processing.
    
    Accepts incoming messages, detects scam intent, engages scammers,
    and extracts intelligence.
    
    Headers:
        x-api-key: Your API secret key
        Content-Type: application/json
    
    Request Body:
        - sessionId: Unique session identifier
        - message: Current message (sender, text, timestamp)
        - conversationHistory: Previous messages (optional)
        - metadata: Channel, language, locale (optional)
    
    Response:
        - status: "success" or "error"
        - reply: AI agent's response to continue the conversation
    """
    logger.info(f"Received request for session: {request.sessionId}")
    logger.debug(f"Message from {request.message.sender}: {request.message.text[:100]}...")
    
    try:
        # Get or create session
        session = session_manager.get_or_create_session(request.sessionId)
        
        # Increment message count natively to state machine
        message_count = session_manager.increment_message_count(request.sessionId)
        logger.debug(f"Session {request.sessionId} message count: {message_count}")
        
        # Invoke LangGraph Workflow
        initial_state = {
            "session": session,
            "current_message": request.message,
            "conversation_history": request.conversationHistory,
            "reply": "",
            "trigger_callback": False
            }
        
        final_state = honeypot_graph.invoke(initial_state)
        reply = final_state.get("reply", "")
        
        # Check if we should send GUVI callback based on evaluation node output
        if final_state.get("trigger_callback", False):
            logger.info(f"Scheduling GUVI callback for session {request.sessionId}")
            # Send callback in background to not delay response
            background_tasks.add_task(send_callback_and_mark, request.sessionId)
        
        logger.info(f"Responding to session {request.sessionId}")
        return HoneypotResponse(status="success", reply=reply)
        
    except Exception as e:
        logger.error(f"Error processing request: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")


async def send_callback_and_mark(session_id: str):
    """Send GUVI callback and mark session as complete."""
    session = session_manager.get_session(session_id)
    if session and not session.callback_sent:
        success = await send_guvi_callback(session)
        if success:
            session_manager.mark_callback_sent(session_id)


@app.post("/api/force-callback/{session_id}")
async def force_callback(
    session_id: str,
    api_key: str = Depends(verify_api_key)
):
    """
    Manually trigger GUVI callback for a session.
    Useful for testing or forcing early completion.
    """
    session = session_manager.get_session(session_id)
    
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    if session.callback_sent:
        return {"status": "already_sent", "message": "Callback was already sent for this session"}
    
    success = await send_guvi_callback(session)
    if success:
        session_manager.mark_callback_sent(session_id)
        return {"status": "success", "message": "Callback sent successfully"}
    else:
        return {"status": "failed", "message": "Callback failed to send"}


@app.get("/api/session/{session_id}")
async def get_session_info(
    session_id: str,
    api_key: str = Depends(verify_api_key)
):
    """
    Get information about a specific session.
    Useful for debugging and monitoring.
    """
    session = session_manager.get_session(session_id)
    
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return {
        "sessionId": session.session_id,
        "scamDetected": session.scam_detected,
        "scamConfidence": session.scam_confidence,
        "messageCount": session.message_count,
        "intelligence": session.intelligence.to_dict(),
        "agentNotes": session.agent_notes,
        "callbackSent": session.callback_sent
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
        log_level=settings.log_level.lower()
    )
