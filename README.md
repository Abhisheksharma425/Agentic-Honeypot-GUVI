# Honeypot API

## Description
An AI-powered agentic honeypot designed to detect scams, extract actionable intelligence, and waste scammers' time through realistic, multi-turn conversations. The system uses a hybrid detection engine combining regex pattern matching with OpenAI's LLM to accurately identify various fraud types (Bank, UPI, Phishing) while maintaining a believable "naive victim" persona.

## Tech Stack
- **Language/Framework**: Python 3.11, FastAPI
- **Key Libraries**: 
  - `fastapi` & `uvicorn` (API Server)
  - `pydantic` (Data Validation)
  - `httpx` (Async Requests)
  - `pytest` (Testing)
- **LLM/AI Models**: OpenAI GPT-3.5-Turbo (Context-aware responses and sentiment analysis)

## Setup Instructions

### 1. Clone the repository
```bash
git clone <your-repo-url>
cd "d:\Old laptop data\Python Haier\Python FIles\NLP to SQL"
```

### 2. Install dependencies
```bash
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Set environment variables
Create a `.env` file based on `.env.example`:
```bash
copy .env.example .env
```
Update `.env` with your keys:
```env
OPENAI_API_KEY=your-openai-key
API_SECRET_KEY=your-secret-key
```

### 4. Run the application
```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

## API Endpoint

- **URL**: `https://agentic-honeypot-tjxv.onrender.com/api/honeypot`
- **Method**: `POST`
- **Authentication**: `x-api-key` header

### Example Request
```bash
curl -X POST https://agentic-honeypot-tjxv.onrender.com/api/honeypot \
  -H "x-api-key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{
    "message": {
      "sender": "scammer",
      "text": "URGENT: Your connection will be cut. Call 9876543210 immediately.",
      "timestamp": "2026-02-20T10:00:00Z"
    }
  }'
```

## Approach

### How we detect scams
We use a **Hybrid Detection Engine**:
1.  **Pattern Matching**: Immediate flagging of high-risk keywords ("OTP", "blocked", "verify") and patterns (phone numbers, UPI IDs).
2.  **LLM Analysis**: If keywords are ambiguous, the message is analyzed by GPT-3.5 to determine intent and urgency.
3.  **Confidence Scoring**: A weighted score (0.0 to 1.0) determines if the interaction is malicious.

### How we extract intelligence
We employ a specialized **Intelligence Extractor** (`services/intelligence_extractor.py`) using robust regex patterns and context-aware logic to harvest:
-   **Bank Accounts**: 9-18 digit sequences
-   **UPI IDs**: Valid handles (e.g., `user@oksbi`)
-   **Phone Numbers**: Indian (+91) and international formats
-   **Phishing Links**: Suspicious domains (`.tk`, `.ml`, `bit.ly`) and unofficial bank URLs
-   **Identifiers**: Email addresses, Case IDs, Policy Numbers, and Order IDs

### How we maintain engagement
The **AI Agent** (`services/ai_agent.py`) adopts a specific persona ("naive elderly user" or "confused customer") to:
-   **Stall**: Asking clarification questions ("Which bank is this again?", "My internet is slow").
-   **Feign Compliance**: Pretending to follow instructions while providing fake/invalid data.
-   **Trigger Responses**: Deliberately making "mistakes" to prompt the scammer to reveal more information (e.g., asking "Should I send it to your personal number?").
-   **Dynamic Context**: Remembering conversation history to maintain continuity over multiple turns.

---

## Project Structure
```
├── main.py                    # FastAPI application
├── models/                    # Pydantic data models
├── services/                  # Business logic (Detector, Agent, Extractor)
├── utils/                     # Helpers (GUVI Callback)
├── tests/                     # Compliance & Unit tests
└── requirements.txt           # Dependencies
```

## Testing
Run the compliance verification script:
```bash
python test_compliance.py
```
