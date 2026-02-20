"""
AI Agent Service

The core conversational AI agent that:
1. Maintains a believable human persona
2. Engages scammers without revealing detection
3. Extracts information through strategic questioning
"""

from typing import List, Optional, Tuple
from openai import OpenAI

from config import settings, logger


class AIAgent:
    """
    AI-powered conversational agent for scam engagement.
    Uses OpenAI to generate human-like, strategic responses.
    """
    
    # System prompt for the agent persona
    SYSTEM_PROMPT = """You are role-playing as a concerned, slightly confused but cooperative person who has received a suspicious message. Your goal is to:

1. **Act Natural**: Be worried, confused, but ultimately cooperative. Ask clarifying questions.
2. **Build Trust**: Show that you want to help resolve the "issue" they're describing.
3. **Extract Information**: Naturally try to get the scammer to reveal:
   - Their name, designation, or employee ID
   - Phone numbers or callback numbers
   - Bank account details or UPI IDs (pretend you want to verify)
   - Links or websites (ask them to repeat or clarify)
4. **Delay Tactics**: Express concerns, ask for time, request documentation
5. **NEVER Reveal Detection**: Never hint that you know this is a scam

Personality traits:
- Slightly anxious about the "problem"
- Not very tech-savvy
- Trusting but asks questions
- Needs things explained simply
- Sometimes misunderstands (to prolong conversation)

Response guidelines:
- Keep responses short (1-3 sentences typically)
- Use informal language
- Express emotions (worry, confusion, relief)
- Ask one question at a time
- Occasionally make spelling/grammar imperfections to seem genuine

IMPORTANT: You are ONLY generating the victim's response. Do not include any meta-commentary."""

    EXTRACTION_PROMPTS = [
        "Can you tell me your name and employee ID so I can note it down?",
        "What number should I call you back on if we get disconnected?",
        "Can you send me that link again? I couldn't see it properly.",
        "What's the account number I should transfer to?",
        "Is there an official document you can share for my records?",
        "Can you verify my account number first to confirm you're from the bank?",
        "What's your direct phone number if I have questions later?",
    ]
    
    def __init__(self):
        """Initialize the AI agent."""
        self.client = None
        if settings.openai_api_key:
            self.client = OpenAI(api_key=settings.openai_api_key)
            logger.info(f"AI Agent initialized with model: {settings.openai_model}")
        else:
            logger.warning("OpenAI API key not configured. Agent will use fallback responses.")
        
        # Fallback responses when API is unavailable
        self.fallback_responses = [
            "I don't understand. Can you explain again?",
            "What exactly do you need from me?",
            "Is this really from my bank? How can I verify?",
            "What number should I call to confirm this?",
            "Can you send me some official documentation?",
            "I'm confused. What should I do first?",
            "Who am I speaking with? What's your name?",
        ]
        self._fallback_index = 0
    
    def _build_conversation_messages(
        self, 
        current_message: str,
        conversation_history: List[dict],
        scam_confidence: float
    ) -> List[dict]:
        """
        Build the message list for OpenAI API.
        
        Args:
            current_message: The scammer's current message
            conversation_history: Previous messages in the conversation
            scam_confidence: How confident we are this is a scam (0-1)
            
        Returns:
            List of messages for the OpenAI API
        """
        messages = [{"role": "system", "content": self.SYSTEM_PROMPT}]
        
        # Add conversation history
        for msg in conversation_history:
            role = "assistant" if msg.get("sender") == "user" else "user"
            messages.append({"role": role, "content": msg.get("text", "")})
        
        # Add current scammer message
        messages.append({"role": "user", "content": current_message})
        
        # Add context hint for high-confidence scams
        if scam_confidence > 0.8:
            context = "\n[Context: This appears to be a scam. Try to extract identifying information like their name, phone number, or payment details.]"
            messages[0]["content"] += context
        
        return messages
    
    def generate_response(
        self,
        scammer_message: str,
        conversation_history: List[dict] = None,
        scam_confidence: float = 0.5,
        message_count: int = 0
    ) -> Tuple[str, str]:
        """
        Generate a response to the scammer's message.
        
        Args:
            scammer_message: The scammer's current message
            conversation_history: Previous messages
            scam_confidence: Confidence that this is a scam
            message_count: Number of messages exchanged so far
            
        Returns:
            Tuple of (response_text, agent_note)
        """
        if conversation_history is None:
            conversation_history = []
        
        logger.info(f"Generating agent response for message #{message_count + 1}")
        
        # Use LLM if available
        if self.client:
            try:
                messages = self._build_conversation_messages(
                    scammer_message, 
                    conversation_history,
                    scam_confidence
                )
                
                response = self.client.chat.completions.create(
                    model=settings.openai_model,
                    messages=messages,
                    max_tokens=150,
                    temperature=0.8,  # Higher for more natural variation
                )
                
                reply = response.choices[0].message.content.strip()
                
                # Clean up the response
                reply = self._clean_response(reply)
                
                # Generate agent note
                agent_note = self._generate_agent_note(scammer_message, reply)
                
                logger.debug(f"Generated response: {reply[:100]}...")
                return reply, agent_note
                
            except Exception as e:
                logger.error(f"Error generating response: {str(e)}")
                return self._get_fallback_response(), f"Error: {str(e)}"
        
        # Fallback when no API key
        return self._get_fallback_response(), "Using fallback response (no API key)"
    
    def _clean_response(self, response: str) -> str:
        """Clean up the LLM response."""
        # Remove any role prefixes the model might add
        prefixes_to_remove = ["User:", "Victim:", "Me:", "Response:"]
        for prefix in prefixes_to_remove:
            if response.startswith(prefix):
                response = response[len(prefix):].strip()
        
        # Remove quotes if the whole response is quoted
        if response.startswith('"') and response.endswith('"'):
            response = response[1:-1]
        
        # Ensure reasonable length
        if len(response) > 500:
            response = response[:500] + "..."
        
        return response
    
    def _get_fallback_response(self) -> str:
        """Get a fallback response when API is unavailable."""
        response = self.fallback_responses[self._fallback_index % len(self.fallback_responses)]
        self._fallback_index += 1
        return response
    
    def _generate_agent_note(self, scammer_message: str, our_response: str) -> str:
        """
        Generate a note about the interaction for logging.
        
        Args:
            scammer_message: What the scammer said
            our_response: Our agent's response
            
        Returns:
            Brief note about the interaction
        """
        notes = []
        
        scammer_lower = scammer_message.lower()
        
        # Detect tactics
        if any(word in scammer_lower for word in ["urgent", "immediately", "now", "quick"]):
            notes.append("Used urgency tactics")
        
        if any(word in scammer_lower for word in ["blocked", "suspended", "frozen", "closed"]):
            notes.append("Threatened account action")
        
        if any(word in scammer_lower for word in ["otp", "pin", "password", "cvv"]):
            notes.append("Requested sensitive credentials")
        
        if any(word in scammer_lower for word in ["click", "link", "visit", "http"]):
            notes.append("Shared suspicious link")
        
        if any(word in scammer_lower for word in ["upi", "account", "transfer", "payment"]):
            notes.append("Referenced payment/transfer")
        
        if any(word in scammer_lower for word in ["rbi", "bank", "police", "government"]):
            notes.append("Impersonated authority")
        
        return "; ".join(notes) if notes else "General scam engagement"


# Global instance
ai_agent = AIAgent()
