import json
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.request import Request, urlopen


DEFAULT_PROVIDER = "emailjs"


def send_code(recipient, code, name=""):
    provider = os.environ.get("OTP_MAIL_PROVIDER", DEFAULT_PROVIDER)
    if provider == "emailjs":
        private_key = os.environ["EMAILJS_PRIVATE_KEY"]
        data = {
            "service_id": os.environ["EMAILJS_SERVICE_ID"],
            "template_id": os.environ["EMAILJS_TEMPLATE_ID"],
            "user_id": os.environ["EMAILJS_USER_ID"],
            "accessToken": private_key,
            "template_params": {"to_email": recipient, "to_name": name, "otp": code},
        }
        request = Request("https://api.emailjs.com/api/v1.0/email/send",
                          data=json.dumps(data).encode(),
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10):
            return
    if provider != "smtp":
        raise ValueError("OTP_MAIL_PROVIDER must be emailjs or smtp")
    sender = os.environ["SMTP_SENDER_EMAIL"]
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = "Your sign-in code"
    message.set_content(f"Your code is {code}. It expires in five minutes.")
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "587")), timeout=10) as mail:
        mail.starttls(context=ssl.create_default_context())
        mail.login(os.environ.get("SMTP_USERNAME", sender), os.environ["SMTP_PASSWORD"])
        mail.send_message(message)
