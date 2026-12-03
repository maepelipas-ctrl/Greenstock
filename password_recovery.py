
"""
GreenStock - Password Recovery Security Service

IT 107 Sections 8, 9, 10 and 11.

Features:
- Three seeded authentication questions
- Hashed security-answer verification
- Shared account login/recovery lockout
- Progressive lockout tiers at 3, 6 and 9 failures
- Security alert emails at lockout thresholds
- Email password-reset OTP
- Security activity logging

This module does not change account passwords.

The Flask routes must enforce:
- CSRF protection
- CAPTCHA verification
- Recovery session authorization
- One-time password-reset authorization
"""

import logging
import re

from datetime import datetime, timedelta

from flask import has_request_context, request

from db import get_db_connection

from login import (
    get_lockout_seconds,
    get_lockout_tier,
)

from otp import (
    request_otp,
    verify_saved_otp,
)

from security import verify_security_answer

from security_logger import log_security_event

from email_alerts import send_lockout_alert


logger = logging.getLogger(__name__)


# ==========================================
# GREENSTOCK SECURITY QUESTIONS
# ==========================================

QUESTIONS = {
    2: "Who was your best friend in elementary school?",
    5: "What street did you live on in Grade 1?",
    7: "What was the name of your elementary school?",
}

GENERIC_FAILURE = "Unable to verify recovery details."

ANSWER_PATTERN = re.compile(
    r"^[A-Za-z]+(?: [A-Za-z]+)*$"
)

OTP_PATTERN = re.compile(r"^[0-9]{6}$")


# ==========================================
# SECURITY QUESTION CHOICES
# ==========================================

def recovery_question_choices():
    """
    Return the three questions required by
    GreenStock's D2 = 9 seed.

    Display the same questions even when
    the submitted username does not exist.
    """

    return dict(QUESTIONS)


# ==========================================
# SECURITY AUDIT LOGGING
# ==========================================

def _audit(
    event_type,
    username,
    user_id=None,
    details=None,
):
    """
    Record security events without storing
    passwords, OTPs or security answers.
    """

    try:

        saved = log_security_event(
            event_type=event_type,
            username_typed=username,
            user_id=user_id,
            details=details or {},
        )

        if not saved:

            logger.error(
                "GreenStock audit event "
                "was not saved: %s",
                event_type,
            )

        return bool(saved)

    except Exception:

        logger.exception(
            "Password recovery audit failed."
        )

        return False


# ==========================================
# REQUEST INFORMATION
# ==========================================

def _client_details():
    """
    Use the actual connecting IP address.

    Do not trust arbitrary forwarded headers
    provided by the client.
    """

    if not has_request_context():

        return "Unknown", "Unknown"

    ip_address = (
        request.remote_addr or "Unknown"
    )

    user_agent = request.headers.get(
        "User-Agent",
        "Unknown",
    )

    return ip_address, user_agent


# ==========================================
# LOCKOUT ALERT EMAIL
# ==========================================

def _send_tier_alert(
    user,
    username_typed,
    tier,
    failures,
    seconds,
):
    """
    Send a security alert after the database
    transaction has committed.

    Never send email while holding the
    user's database row lock.
    """

    ip_address, user_agent = (
        _client_details()
    )

    try:

        sent = send_lockout_alert(
            receiver_email=user["email"],
            username=user["username"],
            tier=tier,
            failed_attempts=failures,
            ip_address=ip_address,
            user_agent=user_agent,
            lockout_seconds=seconds,
        )

        if sent:

            _audit(
                event_type="ALERT_EMAIL_SENT",
                username=username_typed,
                user_id=user["user_id"],
                details={
                    "alert_type": "ACCOUNT_LOCKOUT",
                    "tier": tier,
                    "failed_attempts": failures,
                    "lockout_seconds": seconds,
                    "source": "PASSWORD_RECOVERY",
                },
            )

        else:

            logger.error(
                "Recovery lockout email "
                "was not delivered."
            )

        return bool(sent)

    except Exception:

        logger.exception(
            "Recovery lockout notification failed."
        )

        return False


# ==========================================
# VALIDATE SECURITY ANSWER FORMAT
# ==========================================

def _valid_security_answer(
    question_number,
    answer,
    reentered_answer,
):
    """
    Check the format before comparing
    the submitted answer with its hash.
    """

    if question_number not in QUESTIONS:
        return False

    if not (
        2 <= len(answer) <= 50
    ):
        return False

    if not ANSWER_PATTERN.fullmatch(answer):
        return False

    if answer != reentered_answer:
        return False

    return True


# ==========================================
# SECURITY QUESTION + PASSWORD RESET OTP
# ==========================================

def verify_question_and_request_reset(
    username,
    question_number,
    answer,
    reentered_answer,
):
    """
    Verify a security answer and request
    a password-reset OTP.

    Returns:
        success, message, user_id

    Incorrect answers for existing users
    increment the shared failed-login counter.

    The three progressive account lockouts
    are enforced at 3, 6 and 9 failures.

    IMPORTANT:
    The Flask route must verify CAPTCHA
    before calling this function.
    """

    username_typed = str(
        username or ""
    )

    lookup_username = (
        username_typed.strip()
    )

    answer = str(
        answer or ""
    ).strip()

    reentered_answer = str(
        reentered_answer or ""
    ).strip()

    try:

        question_number = int(
            question_number
        )

    except (TypeError, ValueError):

        question_number = -1

    valid_input = _valid_security_answer(
        question_number,
        answer,
        reentered_answer,
    )

    connection = None
    cursor = None

    user = None

    accepted = False
    unknown_user = False
    account_locked = False

    failed_attempts = 0
    lockout_seconds = 0

    tier_alert = None
    tier_event = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # ==================================
        # LOOK UP AND LOCK ACCOUNT ROW
        # ==================================

        cursor.execute(
            """
            SELECT
                user_id,
                username,
                email,
                is_verified,
                failed_login_attempts,
                lockout_until
            FROM users
            WHERE username = %s
            FOR UPDATE
            """,
            (lookup_username,),
        )

        user = cursor.fetchone()

        if not user:

            unknown_user = True

            connection.rollback()

        else:

            now = datetime.now()

            # ==============================
            # CHECK EXISTING ACCOUNT LOCKOUT
            # ==============================

            locked_until = user[
                "lockout_until"
            ]

            if (
                locked_until is not None
                and locked_until > now
            ):

                account_locked = True

                connection.rollback()

            else:

                # ==========================
                # CHECK HASHED ANSWER
                # ==========================

                if (
                    valid_input
                    and bool(user["is_verified"])
                ):

                    cursor.execute(
                        """
                        SELECT
                            answer_hash
                        FROM security_answers
                        WHERE user_id = %s
                          AND question_number = %s
                        LIMIT 1
                        """,
                        (
                            user["user_id"],
                            question_number,
                        ),
                    )

                    record = cursor.fetchone()

                    if record:

                        accepted = (
                            verify_security_answer(
                                answer,
                                record["answer_hash"],
                            )
                        )

                # ==========================
                # CORRECT SECURITY ANSWER
                # ==========================

                if accepted:

                    connection.commit()

                else:

                    # ======================
                    # SHARED FAILURE COUNTER
                    # ======================

                    failed_attempts = (
                        int(
                            user[
                                "failed_login_attempts"
                            ] or 0
                        ) + 1
                    )

                    lockout_seconds = (
                        get_lockout_seconds(
                            failed_attempts
                        )
                    )

                    new_lockout_until = None

                    if lockout_seconds > 0:

                        new_lockout_until = (
                            now + timedelta(
                                seconds=lockout_seconds
                            )
                        )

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
                            user["user_id"],
                        ),
                    )

                    connection.commit()

                    # ======================
                    # IDENTIFY LOCKOUT TIER
                    # ======================

                    tier_info = (
                        get_lockout_tier(
                            failed_attempts
                        )
                    )

                    if tier_info:

                        tier, tier_event = tier_info

                        tier_alert = (
                            tier,
                            failed_attempts,
                            lockout_seconds,
                        )

    except Exception:

        if connection:

            connection.rollback()

        logger.exception(
            "Security question verification failed."
        )

        return (
            False,
            "Unable to process password recovery.",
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

    # ======================================
    # UNKNOWN USERNAME
    # ======================================

    if unknown_user:

        _audit(
            event_type="LOGIN_FAILED",
            username=username_typed,
            details={
                "reason": "Recovery answer rejected",
                "source": "PASSWORD_RECOVERY",
            },
        )

        return (
            False,
            GENERIC_FAILURE,
            None,
        )

    # ======================================
    # ACCOUNT ALREADY LOCKED
    # ======================================

    if account_locked:

        return (
            False,
            GENERIC_FAILURE,
            None,
        )

    # ======================================
    # INCORRECT SECURITY ANSWER
    # ======================================

    if not accepted:

        _audit(
            event_type="LOGIN_FAILED",
            username=username_typed,
            user_id=user["user_id"],
            details={
                "reason": "Recovery answer rejected",
                "failed_attempts": failed_attempts,
                "source": "PASSWORD_RECOVERY",
            },
        )

        # ==================================
        # LOCKOUT EVENT AND EMAIL
        # ==================================

        if tier_alert:

            tier, failures, seconds = (
                tier_alert
            )

            _audit(
                event_type=tier_event,
                username=username_typed,
                user_id=user["user_id"],
                details={
                    "failed_attempts": failures,
                    "lockout_seconds": seconds,
                    "source": "PASSWORD_RECOVERY",
                },
            )

            # Email occurs after the
            # database lock is released.

            _send_tier_alert(
                user=user,
                username_typed=username_typed,
                tier=tier,
                failures=failures,
                seconds=seconds,
            )

        return (
            False,
            GENERIC_FAILURE,
            None,
        )

    # ======================================
    # CORRECT ANSWER - REQUEST RESET OTP
    # ======================================

    try:

        sent, message = request_otp(
            user["user_id"],
            user["email"],
            "PASSWORD_RESET",
        )

        if not sent:

            logger.warning(
                "Password reset OTP was not issued."
            )

            return (
                False,
                message,
                None,
            )

        _audit(
            event_type="RESET_REQUESTED",
            username=username_typed,
            user_id=user["user_id"],
            details={
                "stage": "SECURITY_ANSWER_VERIFIED",
                "otp_purpose": "PASSWORD_RESET",
            },
        )

        return (
            True,
            "Password reset code sent to your email.",
            user["user_id"],
        )

    except Exception:

        logger.exception(
            "Unable to issue password reset OTP."
        )

        return (
            False,
            "Unable to send password reset code.",
            None,
        )


# ==========================================
# VERIFY PASSWORD RESET OTP
# ==========================================

def verify_password_reset_otp(
    user_id,
    entered_otp,
):
    """
    Verify and consume the password-reset OTP.

    Flask must independently verify the
    recovery session before calling this.

    A successful OTP verification does not
    change the password automatically.
    """

    if (
        isinstance(user_id, bool)
        or not isinstance(user_id, int)
        or user_id <= 0
    ):

        return (
            False,
            "Password recovery session is invalid.",
        )

    entered_otp = str(
        entered_otp or ""
    ).strip()

    # ======================================
    # OTP FORMAT VALIDATION
    # ======================================

    if not OTP_PATTERN.fullmatch(
        entered_otp
    ):

        _audit(
            event_type="OTP_FAILED",
            username="",
            user_id=user_id,
            details={
                "otp_purpose": "PASSWORD_RESET",
                "reason": "Invalid OTP format",
            },
        )

        return (
            False,
            "Please enter a valid 6-digit code.",
        )

    # ======================================
    # VERIFY DATABASE OTP
    # ======================================

    try:

        success, message = verify_saved_otp(
            user_id,
            entered_otp,
            "PASSWORD_RESET",
        )

        if not success:

            _audit(
                event_type="OTP_FAILED",
                username="",
                user_id=user_id,
                details={
                    "otp_purpose": "PASSWORD_RESET",
                    "reason": "OTP verification rejected",
                },
            )

        return success, message

    except Exception:

        logger.exception(
            "Password reset OTP verification failed."
        )

        return (
            False,
            "Unable to verify reset code.",
        )

"""
GreenStock - Password Recovery Security Service

IT 107 Uniform Security Requirements

- Three user-selected questions from Q1-Q8
- Hashed security-answer verification
- Shared login/recovery failure counter
- Progressive lockouts: 15, 30, 60 seconds
- Email alerts at lockout thresholds
- Five-minute password-reset OTP
- Security activity logging

This module does not change account passwords.

The Flask routes enforce CAPTCHA, CSRF,
recovery-session authorization, and one-time
password-reset authorization.
"""

import logging
import re

from datetime import datetime, timedelta

from flask import (
    has_request_context,
    request,
    session,
)

from db import get_db_connection

from login import (
    get_lockout_seconds,
    get_lockout_tier,
)

from otp import (
    request_otp,
    verify_saved_otp,
)

from security import verify_security_answer
from security_logger import log_security_event
from email_alerts import send_lockout_alert


logger = logging.getLogger(__name__)


# ==========================================
# COMPLETE SECURITY QUESTION BANK
# ==========================================

QUESTIONS = {
    1: "What was the name of your first pet?",
    2: "Who was your best friend in elementary school?",
    3: "Who was your favorite teacher in high school?",
    4: "What is your mother's maiden first name?",
    5: "What street did you live on in Grade 1?",
    6: "What was the first song you learned by heart?",
    7: "What was the name of your elementary school?",
    8: "What dish did you cook for the first time?",
}

# Used for existing accounts and as a fallback
# when no registered questions can be retrieved.
LEGACY_QUESTIONS = (2, 5, 7)

GENERIC_FAILURE = (
    "Unable to verify recovery details."
)

ANSWER_PATTERN = re.compile(
    r"^[A-Za-z]+(?: [A-Za-z]+)*$"
)

OTP_PATTERN = re.compile(
    r"^[0-9]{6}$"
)


# ==========================================
# REGISTERED QUESTION LOOKUP
# ==========================================

def _registered_question_numbers(username):
    """
    Read the question numbers actually saved
    for a registered account.

    Return None for an unknown account or
    database lookup failure.

    Do not retrieve security-answer hashes.
    """

    connection = None
    cursor = None

    try:
        username = str(username or "").strip()

        if not username:
            return None

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT sa.question_number
            FROM security_answers AS sa
            INNER JOIN users AS u
                ON sa.user_id = u.user_id
            WHERE u.username = %s
              AND u.is_verified = 1
            ORDER BY sa.question_number
            """,
            (username,),
        )

        rows = cursor.fetchall()

        numbers = [
            int(row["question_number"])
            for row in rows
        ]

        if (
            len(numbers) != 3
            or len(set(numbers)) != 3
            or any(
                number not in QUESTIONS
                for number in numbers
            )
        ):
            return None

        return tuple(numbers)

    except Exception:
        logger.exception(
            "Unable to retrieve recovery questions."
        )
        return None

    finally:
        if cursor:
            cursor.close()

        if (
            connection
            and connection.is_connected()
        ):
            connection.close()


def recovery_question_choices(username=None):
    """
    Return only the three registered questions.

    Existing app.py calls this function with
    no arguments, so we also support reading
    recovery_username from the Flask session.

    Unknown accounts receive fallback choices.
    No answer hashes are exposed.
    """

    if username is None and has_request_context():
        username = session.get(
            "recovery_username", ""
        )

    numbers = _registered_question_numbers(
        username
    )

    if numbers is None:
        numbers = LEGACY_QUESTIONS

    return {
        number: QUESTIONS[number]
        for number in numbers
    }


# ==========================================
# SECURITY AUDIT
# ==========================================

def _audit(
    event_type,
    username,
    user_id=None,
    details=None,
):
    """
    Never log passwords, OTP codes,
    security answers, or their hashes.
    """

    try:
        saved = log_security_event(
            event_type=event_type,
            username_typed=username,
            user_id=user_id,
            details=details or {},
        )

        if not saved:
            logger.error(
                "Security audit event not saved: %s",
                event_type,
            )

        return bool(saved)

    except Exception:
        logger.exception(
            "Password recovery audit failed."
        )
        return False


# ==========================================
# CLIENT INFORMATION
# ==========================================

def _client_details():
    if not has_request_context():
        return "Unknown", "Unknown"

    ip_address = (
        request.remote_addr or "Unknown"
    )

    user_agent = request.headers.get(
        "User-Agent",
        "Unknown",
    )

    return ip_address, user_agent


# ==========================================
# LOCKOUT EMAIL ALERT
# ==========================================

def _send_tier_alert(
    user,
    username_typed,
    tier,
    failures,
    seconds,
):
    """
    Send alerts after the account transaction
    commits and releases its row lock.
    """

    ip_address, user_agent = (
        _client_details()
    )

    try:
        sent = send_lockout_alert(
            receiver_email=user["email"],
            username=user["username"],
            tier=tier,
            failed_attempts=failures,
            ip_address=ip_address,
            user_agent=user_agent,
            lockout_seconds=seconds,
        )

        if sent:
            _audit(
                event_type="ALERT_EMAIL_SENT",
                username=username_typed,
                user_id=user["user_id"],
                details={
                    "alert_type": "ACCOUNT_LOCKOUT",
                    "tier": tier,
                    "failed_attempts": failures,
                    "lockout_seconds": seconds,
                    "source": "PASSWORD_RECOVERY",
                },
            )
        else:
            logger.error(
                "Recovery lockout email not delivered."
            )

        return bool(sent)

    except Exception:
        logger.exception(
            "Recovery lockout notification failed."
        )
        return False


# ==========================================
# SECURITY ANSWER VALIDATION
# ==========================================

def _valid_security_answer(
    question_number,
    answer,
    reentered_answer,
):
    """
    Require a valid Q1-Q8 selection.

    Answers:
    - 2-50 characters
    - Letters and single spaces only
    - Case-insensitive confirmation
    """

    if question_number not in QUESTIONS:
        return False

    if not isinstance(answer, str):
        return False

    if not isinstance(reentered_answer, str):
        return False

    if not 2 <= len(answer) <= 50:
        return False

    if not ANSWER_PATTERN.fullmatch(answer):
        return False

    if not ANSWER_PATTERN.fullmatch(
        reentered_answer
    ):
        return False

    if answer.lower() != reentered_answer.lower():
        return False

    return True


# ==========================================
# VERIFY ANSWER AND REQUEST RESET OTP
# ==========================================

def verify_question_and_request_reset(
    username,
    question_number,
    answer,
    reentered_answer,
):
    """
    Returns:
        (success, message, user_id)

    Incorrect answers increment the same
    failure counter used by login.py.

    The Flask route must verify CAPTCHA
    during the identification step.
    """

    username_typed = str(
        username or ""
    )

    lookup_username = (
        username_typed.strip()
    )

    answer = str(
        answer or ""
    ).strip()

    reentered_answer = str(
        reentered_answer or ""
    ).strip()

    try:
        question_number = int(
            question_number
        )
    except (TypeError, ValueError):
        question_number = -1

    valid_input = _valid_security_answer(
        question_number,
        answer,
        reentered_answer,
    )

    connection = None
    cursor = None

    user = None
    accepted = False
    unknown_user = False
    account_locked = False

    failed_attempts = 0
    lockout_seconds = 0

    tier_alert = None
    tier_event = None

    try:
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
                is_verified,
                failed_login_attempts,
                lockout_until
            FROM users
            WHERE username = %s
            FOR UPDATE
            """,
            (lookup_username,),
        )

        user = cursor.fetchone()

        if not user:
            unknown_user = True
            connection.rollback()

        else:
            now = datetime.now()

            locked_until = user[
                "lockout_until"
            ]

            # ==============================
            # EXISTING ACCOUNT LOCKOUT
            # ==============================

            if (
                locked_until is not None
                and locked_until > now
            ):
                account_locked = True
                connection.rollback()

            else:
                # ==========================
                # CHECK REGISTERED QUESTION
                # ==========================

                if (
                    valid_input
                    and bool(user["is_verified"])
                ):
                    cursor.execute(
                        """
                        SELECT answer_hash
                        FROM security_answers
                        WHERE user_id = %s
                          AND question_number = %s
                        LIMIT 1
                        """,
                        (
                            user["user_id"],
                            question_number,
                        ),
                    )

                    record = cursor.fetchone()

                    if record:
                        accepted = (
                            verify_security_answer(
                                answer,
                                record["answer_hash"],
                            )
                        )

                # ==========================
                # CORRECT ANSWER
                # ==========================

                if accepted:
                    connection.commit()

                else:
                    # ======================
                    # SHARED FAILURE COUNTER
                    # ======================

                    failed_attempts = (
                        int(
                            user[
                                "failed_login_attempts"
                            ] or 0
                        ) + 1
                    )

                    lockout_seconds = (
                        get_lockout_seconds(
                            failed_attempts
                        )
                    )

                    new_lockout_until = None

                    if lockout_seconds > 0:
                        new_lockout_until = (
                            now + timedelta(
                                seconds=lockout_seconds
                            )
                        )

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
                            user["user_id"],
                        ),
                    )

                    connection.commit()

                    # ======================
                    # LOCKOUT TIER
                    # ======================

                    tier_info = (
                        get_lockout_tier(
                            failed_attempts
                        )
                    )

                    if tier_info:
                        tier, tier_event = (
                            tier_info
                        )

                        tier_alert = (
                            tier,
                            failed_attempts,
                            lockout_seconds,
                        )

    except Exception:
        if connection:
            connection.rollback()

        logger.exception(
            "Security question verification failed."
        )

        return (
            False,
            "Unable to process password recovery.",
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

    # ======================================
    # UNKNOWN ACCOUNT
    # ======================================

    if unknown_user:
        _audit(
            event_type="LOGIN_FAILED",
            username=username_typed,
            details={
                "reason": "Recovery answer rejected",
                "source": "PASSWORD_RECOVERY",
            },
        )

        return False, GENERIC_FAILURE, None

    # ======================================
    # ACCOUNT CURRENTLY LOCKED
    # ======================================

    if account_locked:
        return False, GENERIC_FAILURE, None

    # ======================================
    # INCORRECT SECURITY ANSWER
    # ======================================

    if not accepted:
        _audit(
            event_type="LOGIN_FAILED",
            username=username_typed,
            user_id=user["user_id"],
            details={
                "reason": "Recovery answer rejected",
                "failed_attempts": failed_attempts,
                "source": "PASSWORD_RECOVERY",
            },
        )

        if tier_alert:
            tier, failures, seconds = (
                tier_alert
            )

            _audit(
                event_type=tier_event,
                username=username_typed,
                user_id=user["user_id"],
                details={
                    "failed_attempts": failures,
                    "lockout_seconds": seconds,
                    "source": "PASSWORD_RECOVERY",
                },
            )

            _send_tier_alert(
                user=user,
                username_typed=username_typed,
                tier=tier,
                failures=failures,
                seconds=seconds,
            )

        return False, GENERIC_FAILURE, None

    # ======================================
    # CORRECT ANSWER: SEND RESET OTP
    # ======================================

    try:
        sent, message = request_otp(
            user["user_id"],
            user["email"],
            "PASSWORD_RESET",
        )

        if not sent:
            logger.warning(
                "Password reset OTP was not issued."
            )

            return False, message, None

        _audit(
            event_type="RESET_REQUESTED",
            username=username_typed,
            user_id=user["user_id"],
            details={
                "stage": "SECURITY_ANSWER_VERIFIED",
                "otp_purpose": "PASSWORD_RESET",
            },
        )

        return (
            True,
            "Password reset code sent to your email.",
            user["user_id"],
        )

    except Exception:
        logger.exception(
            "Unable to issue password reset OTP."
        )

        return (
            False,
            "Unable to send password reset code.",
            None,
        )


# ==========================================
# VERIFY PASSWORD RESET OTP
# ==========================================

def verify_password_reset_otp(
    user_id,
    entered_otp,
):
    """
    Verify and consume the password-reset OTP.

    The Flask route must enforce the
    recovery-session requirements.
    """

    if (
        isinstance(user_id, bool)
        or not isinstance(user_id, int)
        or user_id <= 0
    ):
        return (
            False,
            "Password recovery session is invalid.",
        )

    entered_otp = str(
        entered_otp or ""
    ).strip()

    if not OTP_PATTERN.fullmatch(
        entered_otp
    ):
        _audit(
            event_type="OTP_FAILED",
            username="",
            user_id=user_id,
            details={
                "otp_purpose": "PASSWORD_RESET",
                "reason": "Invalid OTP format",
            },
        )

        return (
            False,
            "Please enter a valid 6-digit code.",
        )

    try:
        success, message = verify_saved_otp(
            user_id,
            entered_otp,
            "PASSWORD_RESET",
        )

        if not success:
            _audit(
                event_type="OTP_FAILED",
                username="",
                user_id=user_id,
                details={
                    "otp_purpose": "PASSWORD_RESET",
                    "reason": "OTP verification rejected",
                },
            )

        return success, message

    except Exception:
        logger.exception(
            "Password reset OTP verification failed."
        )

        return (
            False,
            "Unable to verify reset code.",
        )
