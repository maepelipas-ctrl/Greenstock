
import os
import smtplib
import logging

from datetime import datetime
from email.message import EmailMessage
from zoneinfo import ZoneInfo

from dotenv import load_dotenv


load_dotenv()


# ==========================================
# GREENSTOCK EMAIL CONFIGURATION
# ==========================================

SYSTEM_NAME = "GreenStock"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587

PH_TIMEZONE = ZoneInfo("Asia/Manila")


# ==========================================
# PHILIPPINE DATE AND TIME
# ==========================================

def get_philippine_time():
    """
    Return the current date and time
    in Philippine Standard Time.
    """

    return datetime.now(
        PH_TIMEZONE
    ).strftime(
        "%Y-%m-%d %I:%M:%S %p PHT"
    )


# ==========================================
# SEND EMAIL
# ==========================================

def send_security_email(
    receiver_email,
    subject,
    body
):
    """
    Send a GreenStock security notification
    through the existing Gmail SMTP account.

    Returns True if SMTP accepts the email.
    Returns False if sending fails.
    """

    try:

        sender = os.getenv("MAIL_USERNAME")
        password = os.getenv("MAIL_PASSWORD")

        if not sender or not password:
            logging.error(
                "GreenStock SMTP credentials are missing."
            )
            return False

        if not receiver_email:
            logging.error(
                "GreenStock security email has no recipient."
            )
            return False

        message = EmailMessage()

        message["From"] = sender
        message["To"] = receiver_email
        message["Subject"] = subject

        message.set_content(body)

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=20
        ) as server:

            server.ehlo()
            server.starttls()
            server.ehlo()

            server.login(
                sender,
                password
            )

            server.send_message(message)

        return True

    except Exception:

        logging.exception(
            "GreenStock security email delivery failed."
        )

        return False


# ==========================================
# LOCKOUT SECURITY ALERT
# ==========================================

def send_lockout_alert(
    receiver_email,
    username,
    tier,
    failed_attempts,
    ip_address,
    user_agent,
    lockout_seconds
):
    """
    Notify an account owner when their
    account reaches lockout tier 1, 2 or 3.

    The login service determines when
    each tier is reached.
    """

    try:

        tier = int(tier)
        failed_attempts = int(failed_attempts)
        lockout_seconds = int(lockout_seconds)

        if tier not in (1, 2, 3):
            return False

        event_time = get_philippine_time()

        subject = (
            f"{SYSTEM_NAME} - "
            "Failed sign-in attempts on your account"
        )

        body = f"""
Hello {username},

GreenStock detected multiple unsuccessful
sign-in attempts on your account.

SECURITY ALERT DETAILS

Account Username: {username}

Lockout Tier: {tier}

Failed Login Attempts: {failed_attempts}

Account Lockout Duration: {lockout_seconds} seconds

Date and Time: {event_time}

IP Address: {ip_address or "Unknown"}

Browser / Device:
{user_agent or "Unknown"}

Your account has been temporarily locked
to help prevent unauthorized access.

If these attempts were made by you,
you may try again after the lockout expires.

If this was not you, reset your password now.

You can access the Forgot Password page
from the GreenStock login screen.

SECURITY REMINDER

Never share your password or verification
codes with anyone.

GreenStock will never ask you to send
your password through email.

If you did not attempt to sign in,
please review your account security.

Regards,
GreenStock Security Team
"""

        return send_security_email(
            receiver_email,
            subject,
            body
        )

    except Exception:

        logging.exception(
            "Unable to prepare GreenStock lockout alert."
        )

        return False


# ==========================================
# PASSWORD CHANGE SECURITY ALERT
# ==========================================

def send_password_change_alert(
    receiver_email,
    username,
    ip_address,
    user_agent
):
    """
    Notify the account owner after
    a successful password change.
    """

    try:

        event_time = get_philippine_time()

        subject = (
            f"{SYSTEM_NAME} - "
            "Your password was changed"
        )

        body = f"""
Hello {username},

This is a security notification from
GreenStock.

Your account password was successfully
changed.

PASSWORD CHANGE DETAILS

Account Username: {username}

Date and Time: {event_time}

IP Address: {ip_address or "Unknown"}

Browser / Device:
{user_agent or "Unknown"}

If you made this change, no further action
is required.

If you did not change your password,
please use the Forgot Password option
on the GreenStock login page immediately.

SECURITY REMINDER

Never share your account password
or verification codes.

GreenStock will never ask you
to disclose your password by email.

Regards,
GreenStock Security Team
"""

        return send_security_email(
            receiver_email,
            subject,
            body
        )

    except Exception:

        logging.exception(
            "Unable to prepare password change alert."
        )

        return False
