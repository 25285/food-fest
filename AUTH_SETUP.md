# Authentication configuration

Install with `python -m pip install -r requirements.txt`. For HTTPS hosting start
with `gunicorn --bind 0.0.0.0:$PORT app:app`. For local development run
`python app.py` and set `COOKIE_SECURE=0` only for localhost HTTP.

- Set `SESSION_SECRET_KEY` to a fresh random secret of at least 32 characters.
- Keep cookies secure on HTTPS. Keep `FOOD_FEST_DB_PATH` on
  writable persistent storage shared by the app's worker processes on one host.
  Multiple instances with independent SQLite files cannot share OTPs or sessions.
- Default OTP provider is EmailJS. Set `OTP_MAIL_PROVIDER` to
  `emailjs` or `smtp`. EmailJS requires `EMAILJS_SERVICE_ID`, `EMAILJS_TEMPLATE_ID`,
  `EMAILJS_USER_ID` and `EMAILJS_PRIVATE_KEY`. Its template receives `to_email`,
  `to_name` and `otp`. SMTP requires `SMTP_HOST`, `SMTP_SENDER_EMAIL` and
  `SMTP_PASSWORD`. Optional settings are `SMTP_USERNAME` and `SMTP_PORT` (587).
  Rotate previously committed live credentials in the provider before using this branch.
- Validate the client IP seen through your trusted hosting proxy before rollout.
  Rate limiting uses the actual peer address and ignores forwarded headers.
- Set `FOOD_FEST_DB_PATH` to the existing database to preserve its user roster, or
  set `FOOD_FEST_STUDENT_EMAIL` and `FOOD_FEST_MANAGER_EMAIL` to seed a fresh test roster.
  Use distinct addresses. Existing roles are preserved. Older QR codes must be reissued.
- Set `EVENT_UTC_OFFSET_MINUTES` for event time, defaulting to 330 for India.

