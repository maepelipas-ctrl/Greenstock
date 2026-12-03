
"""
GreenStock - Secure Password Change Service

IT 107 - Updated Instructor Security Requirements

- Minimum password length: 8 characters
- Maximum password length: 64 characters
- Server-side password validation
- Scrypt password hashing
- Password history protection
- Database transaction
- Password change security email
- Security activity logging

IMPORTANT:
This module must only be called after the Flask
route verifies password-reset authorization.
"""

import logging
import re

from flask import has_request_context, request

from db import get_db_connection

from security import (
    hash_password,
    verify_password,
)

from email_alerts import send_password_change_alert

from security_logger import log_security_event


logger = logging.getLogger(__name__)

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64
PASSWORD_HISTORY_LIMIT = 3


# ==========================================
# UNIFORM PASSWORD LENGTH
# ==========================================

def get_min_password_length():
    """
    Updated instructor requirement:
    Minimum password length = 8 characters.

    No D1, D2, seed, or modulo calculation.
    """

    return MIN_PASSWORD_LENGTH


# ==========================================
# PASSWORD STRENGTH
# ==========================================

def get_password_strength(password):
    """
    Match password_strength.js.

    Weak:
        Invalid length or fewer than
        three character categories.

    Medium:
        Three character categories.

    Strong:
        Four character categories.
    """

    password = str(password or "")

    min_length = get_min_password_length()

    if not (
        min_length <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        return "Weak"

    categories = [
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ]

    score = sum(categories)

    if score == 4:
        return "Strong"

    if score >= 3:
        return "Medium"

    return "Weak"


# ==========================================
# PASSWORD VALIDATION
# ==========================================

def validate_new_password(
    password,
    confirm_password
):
    """
    Validate the new password on the server.

    JavaScript validation alone is not trusted.
    """

    password = str(password or "")
    confirm_password = str(
        confirm_password or ""
    )

    minimum = get_min_password_length()

    if len(password) < minimum:
        return (
            False,
            f"Password must contain at least "
            f"{minimum} characters."
        )

    if len(password) > MAX_PASSWORD_LENGTH:
        return (
            False,
            "Password must not exceed "
            "64 characters."
        )

    if password != confirm_password:
        return (
            False,
            "Mismatch Password."
        )

    strength = get_password_strength(password)

    if strength == "Weak":
        return (
            False,
            "Password is too weak. "
            "Use uppercase, lowercase, "
            "numbers, and symbols."
        )

    return True, "Password is valid."


# ==========================================
# CLIENT INFORMATION
# ==========================================

def get_client_information():

    if not has_request_context():
        return "Unknown", "Unknown"

    ip_address = (
        request.remote_addr or "Unknown"
    )

    user_agent = request.headers.get(
        "User-Agent",
        "Unknown"
    )

    return ip_address, user_agent


# ==========================================
# AUDIT HELPER
# ==========================================

def record_password_event(
    event_type,
    username,
    user_id,
    details
):

    try:

        saved = log_security_event(
            event_type=event_type,
            username_typed=username,
            user_id=user_id,
            details=details,
        )

        if not saved:
            logger.error(
                "Unable to save security event: %s",
                event_type
            )

        return bool(saved)

    except Exception:

        logger.exception(
            "Password event logging failed."
        )

        return False


# ==========================================
# SECURE PASSWORD CHANGE
# ==========================================

def change_account_password(
    user_id,
    new_password,
    confirm_password
):
    """
    Update a password after the Flask route
    has verified reset OTP authorization.

    This service does not grant authorization.

    Returns:
        (success, message)

    When successful:
        - New password is hashed
        - Current password cannot be reused
        - Previous password hashes are checked
        - Old password hash is saved to history
        - New password hash is committed
        - Account failure counter is reset
        - Password change is logged
        - Email notification is attempted
    """

    # ======================================
    # VALIDATE USER ID
    # ======================================

    if (
        isinstance(user_id, bool)
        or not isinstance(user_id, int)
        or user_id <= 0
    ):

        return (
            False,
            "Invalid password recovery session."
        )

    # ======================================
    # VALIDATE PASSWORD
    # ======================================

    valid, message = validate_new_password(
        new_password,
        confirm_password
    )

    if not valid:
        return False, message

    connection = None
    cursor = None

    user = None

    # ======================================
    # DATABASE TRANSACTION
    # ======================================

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # Lock the account row so simultaneous
        # password changes cannot bypass the
        # password history check.

        cursor.execute(
            """
            SELECT
                user_id,
                username,
                email,
                password_hash,
                is_verified
            FROM users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            connection.rollback()

            return (
                False,
                "Unable to change password."
            )

        if not user["is_verified"]:

            connection.rollback()

            return (
                False,
                "Account is not verified."
            )

        # ==================================
        # CHECK CURRENT PASSWORD
        # ==================================

        current_hash = user[
            "password_hash"
        ]

        if verify_password(
            new_password,
            current_hash
        ):

            connection.rollback()

            return (
                False,
                "You cannot reuse a recent password."
            )

        # ==================================
        # CHECK PREVIOUS PASSWORDS
        # ==================================

        cursor.execute(
            """
            SELECT
                password_hash
            FROM password_history
            WHERE user_id = %s
            ORDER BY
                created_at DESC,
                history_id DESC
            LIMIT 3
            """,
            (user_id,)
        )

        previous_passwords = (
            cursor.fetchall()
        )

        for previous in previous_passwords:

            if verify_password(
                new_password,
                previous["password_hash"]
            ):

                connection.rollback()

                return (
                    False,
                    "You cannot reuse a recent password."
                )

        # ==================================
        # GENERATE NEW PASSWORD HASH
        # ==================================

        new_hash = hash_password(
            new_password
        )

        # ==================================
        # SAVE OLD PASSWORD TO HISTORY
        # ==================================

        cursor.execute(
            """
            INSERT INTO password_history
                (
                    user_id,
                    password_hash
                )
            VALUES (%s, %s)
            """,
            (
                user_id,
                current_hash
            )
        )

        # ==================================
        # UPDATE ACCOUNT PASSWORD
        # ==================================

        cursor.execute(
            """
            UPDATE users
            SET
                password_hash = %s,
                failed_login_attempts = 0,
                lockout_until = NULL
            WHERE user_id = %s
            """,
            (
                new_hash,
                user_id
            )
        )

        # Password update and history insertion
        # must succeed together.

        connection.commit()

    except Exception:

        if connection:
            connection.rollback()

        logger.exception(
            "GreenStock password update failed."
        )

        return (
            False,
            "Unable to change password. "
            "Please try again."
        )

    finally:

        if cursor:
            cursor.close()

        if (
            connection
            and connection.is_connected()
        ):
            connection.close()

    # ======================================
    # PASSWORD CHANGE AUDIT
    # ======================================

    record_password_event(
        event_type="PASSWORD_CHANGED",
        username=user["username"],
        user_id=user_id,
        details={
            "method": "SECURITY_QUESTION_AND_EMAIL_OTP",
            "result": "SUCCESS",
        }
    )

    # ======================================
    # SEND SECURITY NOTIFICATION
    # ======================================

    ip_address, user_agent = (
        get_client_information()
    )

    try:

        email_sent = send_password_change_alert(
            receiver_email=user["email"],
            username=user["username"],
            ip_address=ip_address,
            user_agent=user_agent,
        )

        if email_sent:

            record_password_event(
                event_type="ALERT_EMAIL_SENT",
                username=user["username"],
                user_id=user_id,
                details={
                    "alert_type": "PASSWORD_CHANGED",
                    "result": "SENT",
                }
            )

        else:

            logger.error(
                "Password changed but notification "
                "email was not delivered."
            )

    except Exception:

        logger.exception(
            "Password change notification failed."
        )

    # Password change remains successful
    # even if the email service is unavailable.
    # The Flask route must now consume its
    # one-time reset authorization.

    return (
        True,
        "Successfully Change Password."
    )
