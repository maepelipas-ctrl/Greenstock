import os
import smtplib
from email.message import EmailMessage
from dotenv import load_dotenv

load_dotenv()

email_address = os.getenv("MAIL_USERNAME")
email_password = os.getenv("MAIL_PASSWORD")

message = EmailMessage()
message["Subject"] = "GreenStock Email Test"
message["From"] = email_address
message["To"] = email_address
message.set_content("GreenStock email configuration is working!")

try:
    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(email_address, email_password)
        server.send_message(message)

    print("Test email sent successfully!")

except Exception:
    print("Email test failed. Please check your .env settings.")