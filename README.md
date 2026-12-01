# Andromeda — one shared office login, private PIN profiles, one shared LLM key

## Run locally
1. `pip install -r requirements.txt`
2. LLM option A (free, local): install Ollama, `ollama pull llama3.2`
   LLM option B (hosted, needed for a live link): set env vars, e.g. for Google AI Studio (free key):
   `LLM_URL=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`
   `LLM_KEY=<your key>`  `MODEL=<current Gemini model name shown in AI Studio>`
3. Set `JWT_SECRET` (long random), and optionally `OFFICE_USER` / `OFFICE_PASS`.
4. `uvicorn app:app --reload` → http://localhost:8000  (default office login: office / andromeda123)

## Live link (Render.com, free)
New Web Service from a GitHub repo of this folder. Build: `pip install -r requirements.txt`
Start: `uvicorn app:app --host 0.0.0.0 --port $PORT`. Add the env vars above in the dashboard.
Note: free tier storage is temporary, so data resets on redeploy, and the app sleeps when idle.

## How it works
- Everyone in the office uses ONE login. Then each person opens their own profile with a PIN.
- First profile created = Admin. Admin can create/disable/delete profiles, reset PINs, see usage COUNTS.
- Admin cannot read chats: no endpoint returns another profile's messages.
- profile_id comes only from the signed token; foreign IDs return 404. PINs are bcrypt-hashed,
  5 wrong PINs lock a profile for 1 minute, sessions expire in 30 min, UI auto-locks after 10 idle minutes.
- Test: `pip install pytest && pytest -q test_privacy.py`

## Known limits (mention in report)
Anyone with the office login can try PINs (rate-limited) and create profiles. The server owner can read the
database; a stronger version would encrypt each profile's chats with a key derived from its PIN.
