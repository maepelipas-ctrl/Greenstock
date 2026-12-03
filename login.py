
import math
import logging
from datetime import datetime, timedelta

from flask import has_request_context, request

from db import get_db_connection
from security import verify_password
from otp import request_otp
from security_logger import log_security_event
from email_alerts import send_lockout_alert


# ==========================================
# IT 107 - UNIFORM SECURITY SETTINGS
# ==========================================

LOCKOUT_DURATIONS = {
    3: 15,
    6: 30,
    9: 60,
}

LOCKOUT_EVENTS = {
    3: (1, "LOCKOUT_TIER_1"),
    6: (2, "LOCKOUT_TIER_2"),
    9: (3, "LOCKOUT_TIER_3"),
}


def get_lockout_seconds(attempts):
    """
    Instructor requirements:

    3 failed logins = 15 seconds
    6 failed logins = 30 seconds
    9 failed logins = 60 seconds

    Other failure counts do not start
    a new lockout.
    """
    return LOCKOUT_DURATIONS.get(attempts, 0)


def get_lockout_tier(attempts):
    return LOCKOUT_EVENTS.get(attempts)


# ==========================================
# REQUEST INFORMATION
# ==========================================

def get_client_information():

    if not has_request_context():
        return "Unknown", "Unknown"

    ip_address = request.remote_addr or "Unknown"

    user_agent = request.headers.get(
        "User-Agent",
        "Unknown",
    )

    return ip_address, user_agent


# ==========================================
# SECURITY EVENT LOGGING
# ==========================================

def record_login_event(
    event_type,
    username_typed=None,
    user_id=None,
    details=None,
):

    saved = log_security_event(
        event_type=event_type,
        username_typed=username_typed,
        user_id=user_id,
        details=details,
    )

    if not saved:
        logging.error(
            "GreenStock security event not saved: %s",
            event_type,
        )

    return saved


# ==========================================
# AUTOMATIC LOCKOUT EMAIL
# ==========================================

def send_automatic_lockout_alert(
    user,
    username_typed,
    tier,
    attempts,
    lockout_seconds,
):
    """
    Send an account-lockout notification
    after the database transaction commits.
    """

    ip_address, user_agent = get_client_information()

    try:
        sent = send_lockout_alert(
            receiver_email=user["email"],
            username=user["username"],
            tier=tier,
            failed_attempts=attempts,
            ip_address=ip_address,
            user_agent=user_agent,
            lockout_seconds=lockout_seconds,
        )

        if sent:

            record_login_event(
                event_type="ALERT_EMAIL_SENT",
                username_typed=username_typed,
                user_id=user["user_id"],
                details={
                    "alert_type": "ACCOUNT_LOCKOUT",
                    "tier": tier,
                    "failed_attempts": attempts,
                    "lockout_seconds": lockout_seconds,
                },
            )

            logging.info(
                "GreenStock lockout alert accepted by SMTP."
            )

        else:
            logging.error(
                "GreenStock lockout alert email failed."
            )

        return bool(sent)

    except Exception:
        logging.exception(
            "GreenStock lockout email failed."
        )
        return False


# ==========================================
# USER AUTHENTICATION
# ==========================================

def authenticate_user(username, password):
    """
    Verify username and password.

    Account lockout thresholds:
        3 attempts = 15 seconds
        6 attempts = 30 seconds
        9 attempts = 60 seconds

    Successful credentials must still
    complete login OTP verification.

    Returns:
        (success, message, user_data)
    """

    connection = None
    cursor = None

    try:

        username_typed = str(username or "")
        username = username_typed.strip()
        password = str(password or "")

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # ==================================
        # LOCK ACCOUNT ROW
        # ==================================

        cursor.execute(
            """
            SELECT
                user_id,
                username,
                email,
                password_hash,
                failed_login_attempts,
                lockout_until,
                is_verified
            FROM users
            WHERE username = %s
            FOR UPDATE
            """,
            (username,),
        )

        user = cursor.fetchone()

        # ==================================
        # UNKNOWN USER
        # ==================================

        if not user:

            connection.rollback()

            record_login_event(
                event_type="LOGIN_FAILED",
                username_typed=username_typed,
                details={
                    "reason": "Invalid credentials",
                },
            )

            return (
                False,
                "Invalid username or password.",
                None,
            )

        user_id = user["user_id"]
        now = datetime.now()

        # ==================================
        # CHECK ACTIVE ACCOUNT LOCKOUT
        # ==================================

        lockout_until = user["lockout_until"]

        if (
            lockout_until is not None
            and lockout_until > now
        ):

            remaining_seconds = max(
                1,
                math.ceil(
                    (
                        lockout_until - now
                    ).total_seconds()
                ),
            )

            connection.rollback()

            return (
                False,
                (
                    "Account temporarily locked. "
                    f"Please try again in "
                    f"{remaining_seconds} seconds."
                ),
                None,
            )

        # ==================================
        # VERIFY PASSWORD
        # ==================================

        if not verify_password(
            password,
            user["password_hash"],
        ):

            failed_attempts = (
                int(
                    user["failed_login_attempts"] or 0
                ) + 1
            )

            lockout_seconds = get_lockout_seconds(
                failed_attempts
            )

            new_lockout_until = None

            if lockout_seconds > 0:

                new_lockout_until = (
                    now + timedelta(
                        seconds=lockout_seconds
                    )
                )

            # ==================================
            # UPDATE FAILED LOGIN COUNT
            # ==================================

            cursor.execute(
                """
                UPDATE users
                SET
                    failed_login_attempts = %s,
                    lockout_until = %s
                WHERE user_id = %s
                """,
                (
                    failed_attempts,
                    new_lockout_until,
                    user_id,
                ),
            )

            # Save the failure and lockout
            # before logging or emailing.

            connection.commit()

            # ==================================
            # LOG FAILED LOGIN
            # ==================================

            record_login_event(
                event_type="LOGIN_FAILED",
                username_typed=username_typed,
                user_id=user_id,
                details={
                    "reason": "Invalid credentials",
                    "failed_attempts": failed_attempts,
                },
            )

            # ==================================
            # PROCESS LOCKOUT TIER
            # ==================================

            lockout = get_lockout_tier(
                failed_attempts
            )

            if lockout:

                tier, lockout_event = lockout

                record_login_event(
                    event_type=lockout_event,
                    username_typed=username_typed,
                    user_id=user_id,
                    details={
                        "failed_attempts": failed_attempts,
                        "lockout_seconds": lockout_seconds,
                    },
                )

                send_automatic_lockout_alert(
                    user=user,
                    username_typed=username_typed,
                    tier=tier,
                    attempts=failed_attempts,
                    lockout_seconds=lockout_seconds,
                )

                # ==================================
                # FIX: DISPLAY LOCKOUT IMMEDIATELY
                # ==================================

                return (
                    False,
                    (
                        "Account temporarily locked "
                        f"for {lockout_seconds} seconds "
                        "due to multiple failed "
                        "login attempts."
                    ),
                    None,
                )

            # ==================================
            # NORMAL INCORRECT PASSWORD
            # ==================================

            return (
                False,
                "Invalid username or password.",
                None,
            )

        # ==================================
        # CHECK EMAIL VERIFICATION
        # ==================================

        if not user["is_verified"]:

            connection.rollback()

            return (
                False,
                "Please verify your email first.",
                None,
            )

        # ==================================
        # PASSWORD CORRECT
        # ==================================

        # Do not mark the user as logged in.
        # Email OTP must be verified first.
        #
        # Do not reset failed attempts here.
        # They reset after successful OTP.

        connection.commit()

        return (
            True,
            "Credentials verified.",
            {
                "user_id": user_id,
                "email": user["email"],
                "username": user["username"],
            },
        )

    except Exception:

        logging.exception(
            "GreenStock login authentication error"
        )

        if connection:
            connection.rollback()

        return (
            False,
            "Unable to process login.",
            None,
        )

    finally:

        if cursor:
            cursor.close()

        if (
            connection
            and connection.is_connected()
        ):
            connection.close()


# ==========================================
# COMPLETE LOGIN AFTER OTP VERIFICATION
# ==========================================

def complete_authenticated_login(user_id):
    """
    Called only after successful login OTP.

    Resets:
    - Failed login attempts
    - Previous account lockout

    The Flask route creates the
    authenticated session afterward.
    """

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                user_id,
                is_verified,
                lockout_until
            FROM users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,),
        )

        user = cursor.fetchone()

        if not user:
            connection.rollback()
            return False

        if not user["is_verified"]:
            connection.rollback()
            return False

        # Prevent completing login OTP
        # while the account is locked.

        lockout_until = user["lockout_until"]

        if (
            lockout_until is not None
            and lockout_until > datetime.now()
        ):
            connection.rollback()
            return False

        # ==================================
        # RESET FAILURE COUNTER
        # ==================================

        cursor.execute(
            """
            UPDATE users
            SET
                failed_login_attempts = 0,
                lockout_until = NULL
            WHERE user_id = %s
            """,
            (user_id,),
        )

        connection.commit()

        # app.py creates the authenticated
        # session and records LOGIN_SUCCESS.

        return True

    except Exception:

        logging.exception(
            "GreenStock login completion error"
        )

        if connection:
            connection.rollback()

        return False

    finally:

        if cursor:
            cursor.close()

        if (
            connection
            and connection.is_connected()
        ):
            connection.close()


# ==========================================
# SEND LOGIN OTP
# ==========================================

def send_login_otp(user_id, email):
    """
    Preserve GreenStock's existing
    login email OTP flow.
    """

    return request_otp(
        user_id,
        email,
        "LOGIN",
    )
