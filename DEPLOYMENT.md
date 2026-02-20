# Deployment Guide - Agentic Honeypot

## Quick Deployment to Render (Free)

### Step 1: Push to GitHub

1. Create a new GitHub repository
2. Push your code:

```bash
cd "d:\Old laptop data\Python Haier\Python FIles\NLP to SQL"
git init
git add .
git commit -m "Agentic Honeypot - Initial commit"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO.git
git push -u origin main
```

---

### Step 2: Create Render Account

1. Go to **https://render.com**
2. Click **"Get Started for Free"**
3. Sign up with GitHub (recommended)

---

### Step 3: Create Web Service

1. Click **"New +"** → **"Web Service"**
2. Connect your GitHub repository
3. Configure:

| Setting | Value |
|---------|-------|
| **Name** | `agentic-honeypot` |
| **Region** | Singapore (closest to India) |
| **Branch** | `main` |
| **Runtime** | `Python 3` |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `uvicorn main:app --host 0.0.0.0 --port $PORT` |
| **Instance Type** | `Free` |

---

### Step 4: Add Environment Variables

In Render dashboard → **Environment** → Add these:

| Key | Value |
|-----|-------|
| `OPENAI_API_KEY` | `sk-your-openai-key` |
| `API_SECRET_KEY` | `your-secure-api-key` |
| `LOG_LEVEL` | `INFO` |
| `PYTHON_VERSION` | `3.11.0` |

---

### Step 5: Deploy

1. Click **"Create Web Service"**
2. Wait 2-5 minutes for build
3. Your API will be at: `https://agentic-honeypot.onrender.com`

---

## Test Your Deployed API

### Health Check
```
GET https://agentic-honeypot.onrender.com/health
```

### Test Honeypot
```bash
curl -X POST https://agentic-honeypot.onrender.com/api/honeypot \
  -H "x-api-key: your-secure-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "sessionId": "test-1",
    "message": {
      "sender": "scammer", 
      "text": "Your account is blocked!",
      "timestamp": "2026-02-01T10:00:00Z"
    }
  }'
```

---

## Submit to GUVI

After deployment, submit your API URL:
```
https://YOUR-APP-NAME.onrender.com/api/honeypot
```

With headers:
```
x-api-key: your-secure-api-key
Content-Type: application/json
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Build fails | Check requirements.txt has all packages |
| 500 errors | Check logs in Render dashboard |
| OpenAI not working | Verify OPENAI_API_KEY is set correctly |
| Slow first request | Free tier sleeps after 15min inactivity |

---

## Note: Free Tier Limitations

- Sleeps after 15 minutes of inactivity
- First request after sleep takes ~30 seconds
- 750 free hours per month
- Consider upgrading for hackathon competition
