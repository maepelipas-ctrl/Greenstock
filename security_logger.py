
import json
import logging

from flask import has_request_context, request

from db import get_db_connection


# ==========================================
# GREENSTOCK SECURITY EVENT TYPES
# ==========================================

SECURITY_EVENTS = {
    "REGISTERED",
    "ACCOUNT_VERIFIED",
    "LOGIN_SUCCESS",
    "LOGIN_FAILED",
    "OTP_SENT",
    "OTP_FAILED",
    "LOCKOUT_TIER_1",
    "LOCKOUT_TIER_2",
    "LOCKOUT_TIER_3",
    "IP_BLOCKED",
    "ALERT_EMAIL_SENT",
    "RESET_REQUESTED",
    "PASSWORD_CHANGED",
    "CAPTCHA_FAILED",
    "CSRF_REJECTED",
    "HONEYPOT_TRIGGERED",
    "ADMIN_VIEWED_DASHBOARD",
    "ADMIN_ACCESS_DENIED",
}


# ==========================================
# SAFE REQUEST INFORMATION
# ==========================================

def get_request_ip():
    """
    Retrieve the client's IP address.

    Use Flask's remote_addr instead of trusting
    user-supplied forwarding headers.
    """

    if not has_request_context():
        return None

    return request.remote_addr


def get_request_user_agent():
    """
    Retrieve browser or device information.
    """

    if not has_request_context():
        return None

    return request.headers.get(
        "User-Agent",
        ""
    )[:2000]


# ==========================================
# FORMAT EVENT DETAILS
# ==========================================

def format_event_details(details):
    """
    Convert event details into a database-safe
    string.

    Callers must never include passwords,
    OTP codes, session tokens, or secrets.
    """

    if details is None:
        return None

    if isinstance(details, dict):
        return json.dumps(
            details,
            ensure_ascii=False,
            default=str
        )[:5000]

    return str(details)[:5000]


# ==========================================
# SAVE SECURITY EVENT
# ==========================================

def log_security_event(
    event_type,
    username_typed=None,
    user_id=None,
    details=None,
    ip_address=None,
    user_agent=None
):
    """
    Insert a security event into activity_logs.

    Returns True when saved successfully.

    Uses parameterized queries to prevent
    SQL injection.

    Existing events are never updated
    or deleted by this module.
    """

    connection = None
    cursor = None

    try:

        event_type = str(event_type).upper().strip()

        if event_type not in SECURITY_EVENTS:
            logging.error(
                "Unsupported GreenStock security event"
            )
            return False

        # Preserve the exact entered username.
        # Do not trim or normalize it.

        if username_typed is not None:
            username_typed = str(username_typed)[:255]

        # Read request information when available.

        if ip_address is None:
            ip_address = get_request_ip()

        if user_agent is None:
            user_agent = get_request_user_agent()

        if ip_address is not None:
            ip_address = str(ip_address)[:45]

        if user_agent is not None:
            user_agent = str(user_agent)[:2000]

        formatted_details = format_event_details(
            details
        )

        connection = get_db_connection()

        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO activity_logs (
                user_id,
                event_type,
                username_typed,
                details,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                NOW()
            )
            """,
            (
                user_id,
                event_type,
                username_typed,
                formatted_details,
                ip_address,
                user_agent
            )
        )

        connection.commit()

        return True

    except Exception:

        if connection is not None:
            connection.rollback()

        logging.exception(
            "Unable to save GreenStock security event"
        )

        return False

    finally:

        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ==========================================
# READ RECENT SECURITY EVENTS
# ==========================================

def get_recent_security_events(limit=50):
    """
    Return recent activity for future
    administrator monitoring.

    This function is database-only.
    Any route using it must separately
    enforce administrator authorization.
    """

    connection = None
    cursor = None

    try:

        limit = max(1, min(int(limit), 50))

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                log_id,
                user_id,
                event_type,
                username_typed,
                details,
                ip_address,
                user_agent,
                created_at
            FROM activity_logs
            ORDER BY created_at DESC, log_id DESC
            LIMIT %s
            """,
            (limit,)
        )

        return cursor.fetchall()

    except Exception:

        logging.exception(
            "Unable to retrieve GreenStock events"
        )

        return []

    finally:

        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
