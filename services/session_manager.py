"""
Session Management Service

Manages conversation state across multiple API calls.
Uses in-memory storage for simplicity (can be replaced with Redis for production).
"""

from typing import Dict, Optional
from datetime import datetime, timedelta
import threading

from models.response_models import SessionState, ExtractedIntelligence
from config import logger


class SessionManager:
    """
    Manages conversation sessions and their state.
    Thread-safe implementation using locks.
    """
    
    def __init__(self, session_timeout_hours: int = 24):
        """
        Initialize the session manager.
        
        Args:
            session_timeout_hours: Hours after which inactive sessions are cleaned up
        """
        self._sessions: Dict[str, SessionState] = {}
        self._timestamps: Dict[str, datetime] = {}
        self._lock = threading.Lock()
        self._timeout = timedelta(hours=session_timeout_hours)
        
        logger.info(f"Session manager initialized with {session_timeout_hours}h timeout")
    
    def get_session(self, session_id: str) -> Optional[SessionState]:
        """
        Get an existing session by ID.
        
        Args:
            session_id: The session identifier
            
        Returns:
            SessionState if found, None otherwise
        """
        with self._lock:
            if session_id in self._sessions:
                # Update access timestamp
                self._timestamps[session_id] = datetime.now()
                return self._sessions[session_id]
            return None
    
    def create_session(self, session_id: str) -> SessionState:
        """
        Create a new session.
        
        Args:
            session_id: The session identifier
            
        Returns:
            Newly created SessionState
        """
        with self._lock:
            session = SessionState(session_id=session_id)
            self._sessions[session_id] = session
            self._timestamps[session_id] = datetime.now()
            logger.info(f"Created new session: {session_id}")
            return session
    
    def get_or_create_session(self, session_id: str) -> SessionState:
        """
        Get existing session or create new one.
        
        Args:
            session_id: The session identifier
            
        Returns:
            SessionState (existing or new)
        """
        session = self.get_session(session_id)
        if session is None:
            session = self.create_session(session_id)
        return session
    
    def update_session(self, session_id: str, **kwargs) -> SessionState:
        """
        Update session fields.
        
        Args:
            session_id: The session identifier
            **kwargs: Fields to update (scam_detected, message_count, etc.)
            
        Returns:
            Updated SessionState
        """
        with self._lock:
            if session_id not in self._sessions:
                raise ValueError(f"Session {session_id} not found")
            
            session = self._sessions[session_id]
            
            for key, value in kwargs.items():
                if hasattr(session, key):
                    setattr(session, key, value)
                else:
                    logger.warning(f"Unknown session field: {key}")
            
            self._timestamps[session_id] = datetime.now()
            logger.debug(f"Updated session {session_id}: {kwargs}")
            return session
    
    def increment_message_count(self, session_id: str) -> int:
        """
        Increment the message count for a session and update last activity time.
        
        Args:
            session_id: The session identifier
            
        Returns:
            New message count
        """
        with self._lock:
            if session_id in self._sessions:
                session = self._sessions[session_id]
                session.message_count += 1
                session.last_message_time = datetime.now().timestamp()
                return session.message_count
            return 0
    
    def add_intelligence(self, session_id: str, intelligence: ExtractedIntelligence) -> ExtractedIntelligence:
        """
        Merge new intelligence into session's accumulated intelligence.
        
        Args:
            session_id: The session identifier
            intelligence: New intelligence to add
            
        Returns:
            Merged intelligence
        """
        with self._lock:
            if session_id in self._sessions:
                current = self._sessions[session_id].intelligence
                merged = current.merge(intelligence)
                self._sessions[session_id].intelligence = merged
                return merged
            return intelligence
    
    def add_agent_note(self, session_id: str, note: str) -> None:
        """
        Add a note about agent observations.
        
        Args:
            session_id: The session identifier
            note: Note to add
        """
        with self._lock:
            if session_id in self._sessions:
                self._sessions[session_id].agent_notes.append(note)
    
    def mark_callback_sent(self, session_id: str) -> None:
        """
        Mark that the GUVI callback has been sent for this session.
        
        Args:
            session_id: The session identifier
        """
        with self._lock:
            if session_id in self._sessions:
                self._sessions[session_id].callback_sent = True
                logger.info(f"Marked callback sent for session: {session_id}")
    
    def should_send_callback(self, session_id: str, min_messages: int, max_messages: int) -> bool:
        """
        Determine if GUVI callback should be sent.
        
        Args:
            session_id: The session identifier
            min_messages: Minimum messages required
            max_messages: Maximum messages before forced callback
            
        Returns:
            True if callback should be sent
        """
        with self._lock:
            if session_id not in self._sessions:
                return False
            
            session = self._sessions[session_id]
            
            # Don't send if already sent
            if session.callback_sent:
                return False
            
            # Force callback if max messages reached
            if session.message_count >= max_messages:
                logger.info(f"Max messages reached for {session_id}, forcing callback")
                return True
            
            # Send if min messages reached AND (scam detected OR intelligence found)
            if session.message_count >= min_messages:
                if session.scam_detected or not session.intelligence.is_empty():
                    return True
            
            return False
    
    def cleanup_expired(self) -> int:
        """
        Remove expired sessions.
        
        Returns:
            Number of sessions removed
        """
        with self._lock:
            now = datetime.now()
            expired = [
                sid for sid, ts in self._timestamps.items()
                if now - ts > self._timeout
            ]
            
            for sid in expired:
                del self._sessions[sid]
                del self._timestamps[sid]
            
            if expired:
                logger.info(f"Cleaned up {len(expired)} expired sessions")
            
            return len(expired)
    
    def get_session_count(self) -> int:
        """Get the number of active sessions."""
        with self._lock:
            return len(self._sessions)


# Global instance
session_manager = SessionManager()
