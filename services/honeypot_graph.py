"""
LangGraph Workflow Integration

Manages the lifecycle of a single honeypot request by passing state 
through isolated processing nodes.
"""

from typing import TypedDict, List
from langgraph.graph import StateGraph, END

from models.request_models import Message
from models.response_models import SessionState
from config import settings, logger

# Import services
from services.scam_detector import scam_detector
from services.intelligence_extractor import intelligence_extractor
from services.ai_agent import ai_agent
from services.session_manager import session_manager


class HoneypotState(TypedDict):
    """
    The state of a single honeypot invocation.
    Flows through the graph nodes sequentially.
    """
    session: SessionState
    current_message: Message
    conversation_history: List[Message]
    reply: str
    trigger_callback: bool
    

def detect_scam_node(state: HoneypotState) -> HoneypotState:
    """Analyze the message to detect scam probability."""
    session = state["session"]
    current_message = state["current_message"]
    history = state["conversation_history"]
    
    # We only run detection if it hasn't been detected as a scam yet
    if not session.scam_detected:
        # Build history context
        history_dicts = [{"sender": msg.sender, "text": msg.text, "timestamp": msg.timestamp} for msg in history]
        
        is_scam, confidence, keywords = scam_detector.detect(
            current_message.text,
            history_dicts
        )
        
        if is_scam:
            logger.info(f"Scam detected in session {session.session_id} with confidence {confidence:.2f}")
            session_manager.update_session(
                session.session_id,
                scam_detected=True,
                scam_confidence=confidence
            )
            session_manager.add_agent_note(
                session.session_id,
                f"Scam detected with {confidence:.0%} confidence"
            )
            
            # Refresh session to ensure we have the mutated attributes 
            state["session"] = session_manager.get_session(session.session_id)
            
    return state


def extract_intelligence_node(state: HoneypotState) -> HoneypotState:
    """Extract valuable context/data from the message history."""
    session = state["session"]
    
    # Compile messages to scan
    all_messages = [
        {"sender": msg.sender, "text": msg.text, "timestamp": msg.timestamp}
        for msg in state["conversation_history"]
    ]
    all_messages.append({
        "sender": state["current_message"].sender,
        "text": state["current_message"].text,
        "timestamp": state["current_message"].timestamp
    })
    
    # Extract intelligence and mutate session state
    intelligence = intelligence_extractor.extract_from_conversation(all_messages)
    session_manager.add_intelligence(session.session_id, intelligence)
    
    # Sync session object
    state["session"] = session_manager.get_session(session.session_id)
    return state


def generate_reply_node(state: HoneypotState) -> HoneypotState:
    """Prompt the LLM agent to generate a naive victim response."""
    session = state["session"]
    
    # Calculate current message count
    # Message count corresponds to what exists in the history + our current message.
    # It might be safer to dynamically query the session manager's message_count.
    current_count = session.message_count 
    
    history_dicts = [{"sender": msg.sender, "text": msg.text, "timestamp": msg.timestamp} for msg in state["conversation_history"]]
    
    reply, agent_note = ai_agent.generate_response(
        scammer_message=state["current_message"].text,
        conversation_history=history_dicts,
        scam_confidence=session.scam_confidence if session.scam_detected else 0.5,
        message_count=current_count
    )
    
    if agent_note:
        session_manager.add_agent_note(session.session_id, agent_note)
        
    state["reply"] = reply
    state["session"] = session_manager.get_session(session.session_id)
    return state


def evaluate_callback_node(state: HoneypotState) -> HoneypotState:
    """Evaluate whether the conditions require triggering the GUVI callback."""
    session = state["session"]
    
    state["trigger_callback"] = session_manager.should_send_callback(
        session.session_id,
        settings.min_messages_for_callback,
        settings.max_messages_for_callback
    )
    
    return state


# Build the Graph
builder = StateGraph(HoneypotState)

# Add Nodes
builder.add_node("detect_scam", detect_scam_node)
builder.add_node("extract_intelligence", extract_intelligence_node)
builder.add_node("generate_reply", generate_reply_node)
builder.add_node("evaluate_callback", evaluate_callback_node)

# Add Edges
builder.set_entry_point("detect_scam")
builder.add_edge("detect_scam", "extract_intelligence")
builder.add_edge("extract_intelligence", "generate_reply")
builder.add_edge("generate_reply", "evaluate_callback")
builder.add_edge("evaluate_callback", END)

# Compile Graph
honeypot_graph = builder.compile()
