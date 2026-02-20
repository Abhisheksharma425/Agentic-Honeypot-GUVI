# Agentic Honeypot - Code Flow Documentation

This document explains the complete flow of the honeypot system with diagrams.

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph External
        GUVI[GUVI Platform]
        SCAMMER[Scammer]
    end
    
    subgraph "Your Honeypot API"
        MAIN[main.py<br/>FastAPI App]
        AUTH[middleware/auth.py<br/>API Key Validation]
        DETECTOR[services/scam_detector.py<br/>Scam Detection]
        AGENT[services/ai_agent.py<br/>AI Response Generator]
        EXTRACTOR[services/intelligence_extractor.py<br/>Intel Extraction]
        SESSION[services/session_manager.py<br/>Session State]
        CALLBACK[utils/guvi_callback.py<br/>GUVI Reporter]
    end
    
    SCAMMER -->|Sends message| GUVI
    GUVI -->|POST /api/honeypot| MAIN
    MAIN --> AUTH
    AUTH --> DETECTOR
    DETECTOR --> AGENT
    AGENT --> EXTRACTOR
    EXTRACTOR --> SESSION
    SESSION --> CALLBACK
    MAIN -->|Reply| GUVI
    GUVI -->|Agent's response| SCAMMER
```

---

## 2. Main API Flow (`main.py`)

### When a message arrives at `/api/honeypot`:

```mermaid
flowchart TD
    START([POST /api/honeypot]) --> AUTH{API Key Valid?}
    AUTH -->|No| REJECT[401 Unauthorized]
    AUTH -->|Yes| PARSE[Parse Request Body]
    
    PARSE --> GET_SESSION[session_manager.get_or_create_session]
    GET_SESSION --> INCREMENT[session_manager.increment_message_count]
    
    INCREMENT --> CHECK_SCAM{Session already<br/>marked as scam?}
    CHECK_SCAM -->|No| DETECT[scam_detector.detect]
    CHECK_SCAM -->|Yes| SKIP_DETECT[Skip Detection]
    
    DETECT --> IS_SCAM{Is Scam?}
    IS_SCAM -->|Yes| UPDATE_SESSION[Update session:<br/>scam_detected = True]
    IS_SCAM -->|No| SKIP_DETECT
    
    UPDATE_SESSION --> EXTRACT
    SKIP_DETECT --> EXTRACT[intelligence_extractor.extract_from_conversation]
    
    EXTRACT --> MERGE[session_manager.add_intelligence]
    MERGE --> GENERATE[ai_agent.generate_response]
    
    GENERATE --> ADD_NOTE[session_manager.add_agent_note]
    ADD_NOTE --> CHECK_CALLBACK{Should send<br/>GUVI callback?}
    
    CHECK_CALLBACK -->|Yes| SCHEDULE[Schedule Background Task:<br/>send_guvi_callback]
    CHECK_CALLBACK -->|No| RESPOND
    SCHEDULE --> RESPOND
    
    RESPOND([Return JSON Response])
```

---

## 3. Session Management Flow (`session_manager.py`)

### How sessions track multi-turn conversations:

```mermaid
flowchart TD
    subgraph "Session Storage (In-Memory Dict)"
        STORE["sessions = {<br/>'session-001': SessionState,<br/>'session-002': SessionState,<br/>...}"]
    end
    
    subgraph "Per Session State"
        STATE["SessionState {<br/>  session_id: 'session-001'<br/>  scam_detected: True<br/>  scam_confidence: 0.85<br/>  message_count: 5<br/>  intelligence: {...}<br/>  agent_notes: [...]<br/>  callback_sent: False<br/>}"]
    end
    
    CALL1[API Call 1] --> GET1[get_or_create_session]
    GET1 -->|New session| CREATE[Create SessionState]
    CREATE --> STORE
    
    CALL2[API Call 2<br/>Same session_id] --> GET2[get_or_create_session]
    GET2 -->|Existing| RETRIEVE[Retrieve from STORE]
    RETRIEVE --> UPDATE[Update state]
    UPDATE --> STORE
    
    CALL3[API Call 3<br/>Same session_id] --> GET3[get_or_create_session]
    GET3 -->|Existing| RETRIEVE2[Retrieve updated state]
```

### Session Functions Used:

| Function | When Called | What It Does |
|----------|-------------|--------------|
| `get_or_create_session(id)` | Every API call | Gets existing or creates new session |
| `increment_message_count(id)` | Every API call | Adds 1 to message counter |
| `update_session(id, **kwargs)` | When scam detected | Updates scam_detected, confidence |
| `add_intelligence(id, intel)` | After extraction | Merges new intel with existing |
| `add_agent_note(id, note)` | After generating reply | Logs observations |
| `should_send_callback(id)` | End of each call | Checks if ready for GUVI |
| `mark_callback_sent(id)` | After GUVI callback | Prevents duplicate callbacks |

---

## 4. Scam Detection Flow (`scam_detector.py`)

```mermaid
flowchart TD
    INPUT[/"Message Text"/] --> PATTERN[Pattern-Based Detection]
    
    subgraph "Pattern Matching"
        PATTERN --> URGENCY[Check Urgency Patterns<br/>'urgent', 'immediately', 'blocked']
        URGENCY --> THREAT[Check Threat Patterns<br/>'suspended', 'legal action', 'police']
        THREAT --> FINANCIAL[Check Financial Patterns<br/>'OTP', 'UPI', 'bank account']
        FINANCIAL --> IMPERSONATE[Check Impersonation<br/>'RBI', 'SBI', 'customer care']
        IMPERSONATE --> REQUEST[Check Requests<br/>'share', 'verify', 'click link']
    end
    
    REQUEST --> CALC_PATTERN[Calculate Pattern Score<br/>0.0 - 1.0]
    
    CALC_PATTERN --> HAS_LLM{OpenAI<br/>configured?}
    
    HAS_LLM -->|Yes| LLM[LLM Analysis]
    subgraph "LLM Detection"
        LLM --> PROMPT[Send to GPT:<br/>'Analyze for scam intent...']
        PROMPT --> PARSE_LLM[Parse: SCAM_PROBABILITY]
    end
    PARSE_LLM --> LLM_SCORE[LLM Score: 0.0 - 1.0]
    
    HAS_LLM -->|No| PATTERN_ONLY[Use Pattern Score Only]
    
    LLM_SCORE --> COMBINE[Combined Score<br/>= 0.4×Pattern + 0.6×LLM]
    PATTERN_ONLY --> USE_PATTERN[Score = Pattern Score]
    
    COMBINE --> THRESHOLD{Score >= 0.5?}
    USE_PATTERN --> THRESHOLD
    
    THRESHOLD -->|Yes| SCAM_TRUE[Return: is_scam=True]
    THRESHOLD -->|No| SCAM_FALSE[Return: is_scam=False]
```

---

## 5. AI Agent Flow (`ai_agent.py`)

```mermaid
flowchart TD
    INPUT[/"Scammer's Message<br/>+ Conversation History"/] --> BUILD[Build Messages Array]
    
    BUILD --> SYSTEM[Add System Prompt:<br/>'You are a confused victim...']
    SYSTEM --> HISTORY[Add Conversation History<br/>as user/assistant messages]
    HISTORY --> CURRENT[Add Current Scammer Message]
    
    CURRENT --> HAS_API{OpenAI<br/>configured?}
    
    HAS_API -->|Yes| CALL_LLM[Call OpenAI API]
    CALL_LLM --> CLEAN[Clean Response:<br/>Remove prefixes, quotes]
    CLEAN --> NOTE[Generate Agent Note:<br/>'Used urgency tactics']
    
    HAS_API -->|No| FALLBACK[Use Fallback Response:<br/>'I don't understand...']
    FALLBACK --> NOTE
    
    NOTE --> RETURN[/"Return: (reply, note)"/]
```

### Agent Persona (System Prompt):

```
You are role-playing as a concerned, slightly confused but 
cooperative person who has received a suspicious message.

Goals:
1. Act worried but cooperative
2. Ask clarifying questions
3. Try to extract: name, phone, bank details, links
4. NEVER reveal you know it's a scam
5. Keep responses short (1-3 sentences)
```

---

## 6. Intelligence Extraction Flow (`intelligence_extractor.py`)

```mermaid
flowchart TD
    INPUT[/"All Messages in Session"/] --> LOOP[For Each Message]
    
    LOOP --> BANK[Extract Bank Accounts<br/>Regex: \d{9,18}]
    BANK --> UPI[Extract UPI IDs<br/>Regex: name@provider]
    UPI --> PHONE[Extract Phone Numbers<br/>Regex: +91XXXXXXXXXX]
    PHONE --> LINKS[Extract URLs<br/>Regex: http://...]
    LINKS --> KEYWORDS[Extract Keywords<br/>Match against list]
    
    KEYWORDS --> MERGE[Merge with Existing Intel<br/>Remove Duplicates]
    
    MERGE --> RESULT[/"ExtractedIntelligence {<br/>  bankAccounts: [...]<br/>  upiIds: [...]<br/>  phoneNumbers: [...]<br/>  phishingLinks: [...]<br/>  suspiciousKeywords: [...]<br/>}"/]
```

---

## 7. GUVI Callback Flow (`guvi_callback.py`)

```mermaid
flowchart TD
    TRIGGER{When to Send?} --> AUTO[Auto: message_count >= 5<br/>AND has intelligence]
    TRIGGER --> FORCE[Manual: /api/force-callback]
    TRIGGER --> MAX[Max: message_count >= 20]
    
    AUTO --> CHECK
    FORCE --> CHECK
    MAX --> CHECK
    
    CHECK{Already sent<br/>for this session?}
    CHECK -->|Yes| SKIP[Skip - Prevent Duplicate]
    CHECK -->|No| BUILD[Build Payload]
    
    BUILD --> PAYLOAD["GuviCallbackPayload {<br/>  sessionId: 'abc123'<br/>  scamDetected: true<br/>  totalMessagesExchanged: 8<br/>  extractedIntelligence: {...}<br/>  agentNotes: '...'<br/>}"]
    
    PAYLOAD --> POST[POST to GUVI Endpoint]
    POST --> SUCCESS{Status 200?}
    
    SUCCESS -->|Yes| MARK[Mark session:<br/>callback_sent = True]
    SUCCESS -->|No| LOG[Log Error]
```

---

## 8. Complete Multi-Turn Example

```mermaid
sequenceDiagram
    participant S as Scammer
    participant G as GUVI Platform
    participant A as Your API
    participant DB as Session Store
    
    Note over S,DB: Turn 1 - First Message
    S->>G: "Your account is blocked!"
    G->>A: POST /api/honeypot<br/>sessionId: "s1"<br/>history: []
    A->>DB: Create session "s1"
    A->>A: Detect scam (TRUE)
    A->>DB: Update: scam_detected=True
    A->>A: Extract intel: ["blocked"]
    A->>DB: Add intelligence
    A->>A: Generate: "What happened?"
    A->>DB: msg_count = 1
    A->>G: {reply: "What happened?"}
    G->>S: "What happened?"
    
    Note over S,DB: Turn 2 - Follow-up
    S->>G: "Share your UPI: scam@upi"
    G->>A: POST /api/honeypot<br/>sessionId: "s1"<br/>history: [msg1, reply1]
    A->>DB: Get session "s1"
    A->>A: Skip detect (already TRUE)
    A->>A: Extract: ["scam@upi"]
    A->>DB: Merge intelligence
    A->>A: Generate: "What is UPI?"
    A->>DB: msg_count = 2
    A->>G: {reply: "What is UPI?"}
    G->>S: "What is UPI?"
    
    Note over S,DB: Turn 5+ - Callback Triggered
    S->>G: "Send OTP now!"
    G->>A: POST (msg_count becomes 5)
    A->>DB: Update
    A->>A: Check: should_send_callback? YES
    A->>G: POST to GUVI callback
    A->>DB: callback_sent = True
    A->>G: {reply: "Which OTP?"}
```

---

## Summary: Function Call Order Per Request

```
1. verify_api_key()           → Authenticate
2. get_or_create_session()    → Load/Create session
3. increment_message_count()  → Track message count
4. scam_detector.detect()     → Check if scam (if not already)
5. update_session()           → Store scam result
6. extract_from_conversation() → Get intel from all messages
7. add_intelligence()         → Merge intel into session
8. ai_agent.generate_response() → Create reply
9. add_agent_note()           → Log observations
10. should_send_callback()    → Check if ready for GUVI
11. send_guvi_callback()      → Report to GUVI (if ready)
12. Return response           → Send reply to caller
```

---

## Key Insight: How Multi-Turn Works

| Component | Who Manages It |
|-----------|----------------|
| **Conversation History** | GUVI Platform (sends with each request) |
| **Session State** | Your API (in-memory, keyed by sessionId) |
| **Intelligence** | Your API (accumulates per session) |
| **Message Count** | Your API (increments per request) |

The `sessionId` is the **link** that connects multiple API calls into one conversation!
