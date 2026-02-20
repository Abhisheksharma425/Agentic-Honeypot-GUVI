"""
Test Script for Agentic Honeypot API
Run this script to test the honeypot system interactively.
"""

import httpx
import json
from datetime import datetime

# Configuration - Update these values!
BASE_URL = "http://localhost:8000"
API_KEY = "your-secret-api-key-here"  # Change this to match your .env

def test_health():
    """Test if the server is running."""
    print("\n" + "="*50)
    print("🔍 Testing Health Endpoint...")
    print("="*50)
    
    response = httpx.get(f"{BASE_URL}/health")
    print(f"Status Code: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    return response.status_code == 200


def test_honeypot_single_message():
    """Test with a single scam message."""
    print("\n" + "="*50)
    print("🎯 Testing Scam Detection (Single Message)...")
    print("="*50)
    
    payload = {
        "sessionId": "demo-session-1",
        "message": {
            "sender": "scammer",
            "text": "URGENT: Your SBI bank account will be blocked today! Share your OTP immediately to verify your account.",
            "timestamp": datetime.now().isoformat()
        },
        "conversationHistory": [],
        "metadata": {
            "channel": "SMS",
            "language": "English",
            "locale": "IN"
        }
    }
    
    print(f"\n📨 Scammer Message: {payload['message']['text']}")
    
    response = httpx.post(
        f"{BASE_URL}/api/honeypot",
        headers={"x-api-key": API_KEY, "Content-Type": "application/json"},
        json=payload,
        timeout=30.0
    )
    
    print(f"\n✅ Status Code: {response.status_code}")
    result = response.json()
    print(f"🤖 Agent Reply: {result.get('reply', 'No reply')}")
    
    return response.status_code == 200


def test_multi_turn_conversation():
    """Test a multi-turn conversation."""
    print("\n" + "="*50)
    print("💬 Testing Multi-turn Conversation...")
    print("="*50)
    
    session_id = "demo-session-2"
    history = []
    
    scammer_messages = [
        "Hello, this is RBI customer care. Your account has been flagged for suspicious activity.",
        "To avoid account suspension, please confirm your UPI ID and registered mobile number.",
        "Please share the OTP sent to your registered mobile for verification. This is urgent!"
    ]
    
    for i, scammer_text in enumerate(scammer_messages, 1):
        print(f"\n--- Turn {i} ---")
        print(f"📨 Scammer: {scammer_text}")
        
        payload = {
            "sessionId": session_id,
            "message": {
                "sender": "scammer",
                "text": scammer_text,
                "timestamp": datetime.now().isoformat()
            },
            "conversationHistory": history,
            "metadata": {"channel": "WhatsApp", "language": "English", "locale": "IN"}
        }
        
        response = httpx.post(
            f"{BASE_URL}/api/honeypot",
            headers={"x-api-key": API_KEY, "Content-Type": "application/json"},
            json=payload,
            timeout=30.0
        )
        
        result = response.json()
        agent_reply = result.get("reply", "No reply")
        print(f"🤖 Agent: {agent_reply}")
        
        # Update history for next message
        history.append({"sender": "scammer", "text": scammer_text, "timestamp": datetime.now().isoformat()})
        history.append({"sender": "user", "text": agent_reply, "timestamp": datetime.now().isoformat()})
    
    return True


def test_get_session_info():
    """Get session information after conversation."""
    print("\n" + "="*50)
    print("📊 Getting Session Intelligence...")
    print("="*50)
    
    response = httpx.get(
        f"{BASE_URL}/api/session/demo-session-2",
        headers={"x-api-key": API_KEY},
        timeout=10.0
    )
    
    if response.status_code == 200:
        data = response.json()
        print(f"\n✅ Session ID: {data['sessionId']}")
        print(f"🚨 Scam Detected: {data['scamDetected']}")
        print(f"📈 Confidence: {data.get('scamConfidence', 'N/A')}")
        print(f"💬 Message Count: {data['messageCount']}")
        print(f"\n🔍 Extracted Intelligence:")
        intel = data['intelligence']
        print(f"   - Bank Accounts: {intel['bankAccounts']}")
        print(f"   - UPI IDs: {intel['upiIds']}")
        print(f"   - Phone Numbers: {intel['phoneNumbers']}")
        print(f"   - Phishing Links: {intel['phishingLinks']}")
        print(f"   - Keywords: {intel['suspiciousKeywords'][:5]}...")  # Show first 5
        print(f"\n📝 Agent Notes: {data['agentNotes']}")
    else:
        print(f"❌ Error: {response.status_code}")
    
    return response.status_code == 200


def test_invalid_api_key():
    """Test that invalid API keys are rejected."""
    print("\n" + "="*50)
    print("🔒 Testing Authentication (Invalid Key)...")
    print("="*50)
    
    response = httpx.post(
        f"{BASE_URL}/api/honeypot",
        headers={"x-api-key": "wrong-key", "Content-Type": "application/json"},
        json={
            "sessionId": "test",
            "message": {"sender": "scammer", "text": "test", "timestamp": datetime.now().isoformat()}
        }
    )
    
    print(f"Status Code: {response.status_code}")
    print(f"Expected: 401 Unauthorized")
    print(f"Result: {'✅ PASS' if response.status_code == 401 else '❌ FAIL'}")
    
    return response.status_code == 401


def main():
    """Run all tests."""
    print("\n" + "🍯"*25)
    print("  AGENTIC HONEYPOT - TEST SUITE")
    print("🍯"*25)
    
    print(f"\n🔧 Configuration:")
    print(f"   Base URL: {BASE_URL}")
    print(f"   API Key: {API_KEY[:10]}...")
    
    tests = [
        ("Health Check", test_health),
        ("Single Message Scam Detection", test_honeypot_single_message),
        ("Multi-turn Conversation", test_multi_turn_conversation),
        ("Session Intelligence", test_get_session_info),
        ("Authentication Test", test_invalid_api_key),
    ]
    
    results = []
    for name, test_func in tests:
        try:
            passed = test_func()
            results.append((name, passed))
        except Exception as e:
            print(f"❌ Error in {name}: {str(e)}")
            results.append((name, False))
    
    # Summary
    print("\n" + "="*50)
    print("📋 TEST SUMMARY")
    print("="*50)
    for name, passed in results:
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"   {status} - {name}")
    
    passed_count = sum(1 for _, p in results if p)
    print(f"\n   Total: {passed_count}/{len(results)} tests passed")
    print("="*50)


if __name__ == "__main__":
    main()
