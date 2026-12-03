
"""GreenStock OTP handling for registration, login, and password reset.

Works with existing tables:
- otps
- otp_resend_logs
- pending_registrations
- pending_otp_resend_logs

Updated IT 107 requirements:
- OTP expiration: 5 minutes
- 3 incorrect OTP attempts maximum
- 60-second resend cooldown
- 3 resends within 15 minutes
- Support 3 distinct security questions from Q1-Q8
"""

import base64
import json
import os
import re
import secrets
import smtplib

from datetime import datetime, timedelta
from email.message import EmailMessage

from dotenv import load_dotenv
from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

from db import get_db_connection
from security import (
    encrypt_address,
    hash_password,
    hash_security_answer,
)

load_dotenv()

OTP_PATTERN = re.compile(r"^[0-9]{6}$")
ANSWER_PATTERN = re.compile(r"^[A-Za-z]+(?: [A-Za-z]+)*$")

OTP_MAX_ATTEMPTS = 3
RESEND_COOLDOWN_SECONDS = 60
RESEND_WINDOW_MINUTES = 15
RESEND_LIMIT = 3

OTP_EXPIRY_MINUTES = 5

VALID_SECURITY_QUESTIONS = frozenset(range(1, 9))


# ==========================================
# OTP EXPIRATION
# ==========================================

def _expiry_minutes():
    """Uniform instructor requirement: 5 minutes."""
    return OTP_EXPIRY_MINUTES


# ==========================================
# OTP PURPOSE
# ==========================================

def _normalize_purpose(purpose):
    """Normalize OTP purposes to database values."""

    normalized = str(purpose).strip().upper()

    aliases = {
        "RESET": "PASSWORD_RESET",
        "REGISTER": "REGISTRATION",
    }

    normalized = aliases.get(
        normalized,
        normalized,
    )

    if normalized not in {
        "LOGIN",
        "PASSWORD_RESET",
        "REGISTRATION",
    }:
        raise ValueError("Unsupported OTP purpose")

    return normalized


# ==========================================
# OTP GENERATION AND HASHING
# ==========================================

def generate_otp():
    """Generate a cryptographically secure 6-digit OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp):
    return generate_password_hash(
        str(otp),
        method="scrypt",
    )


def verify_otp(otp, otp_hash):
    return bool(
        otp_hash
        and OTP_PATTERN.fullmatch(str(otp))
        and check_password_hash(
            otp_hash,
            str(otp),
        )
    )


def get_otp_expiration():
    return datetime.now() + timedelta(
        minutes=_expiry_minutes()
    )


# ==========================================
# EMAIL OTP DELIVERY
# ==========================================

def send_otp_email(
    receiver_email,
    otp,
    purpose="register",
):
    sender = os.getenv("MAIL_USERNAME")
    password = os.getenv("MAIL_PASSWORD")

    if not sender or not password:
        raise RuntimeError(
            "MAIL_USERNAME and MAIL_PASSWORD "
            "must be set in .env"
        )

    subjects = {
        "register": "GreenStock - Verify your account",
        "login": "GreenStock - Your log-in code",
        "reset": "GreenStock - Password reset code",
    }

    message = EmailMessage()

    message["Subject"] = subjects.get(
        purpose,
        "GreenStock - Verification code",
    )

    message["From"] = sender
    message["To"] = receiver_email

    message.set_content(
        f"Your GreenStock {purpose} verification "
        f"code is: {otp}\n\n"
        f"This code expires in "
        f"{_expiry_minutes()} minutes.\n\n"
        "If you did not request this code, "
        "ignore this email and consider "
        "changing your password.\n\n"
        "GreenStock Team"
    )

    with smtplib.SMTP(
        "smtp.gmail.com",
        587,
        timeout=20,
    ) as server:
        server.starttls()
        server.login(sender, password)
        server.send_message(message)

    return True


# ==========================================
# DATABASE CONNECTION CLEANUP
# ==========================================

def _close(connection, cursor):
    if cursor is not None:
        cursor.close()

    if connection is not None and connection.is_connected():
        connection.close()


# ==========================================
# SAVE OTP
# ==========================================

def save_otp(user_id, otp, purpose):
    purpose = _normalize_purpose(purpose)
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        # Cancel previously active OTPs.
        cursor.execute(
            "UPDATE otps SET used_at = NOW() "
            "WHERE user_id = %s "
            "AND purpose = %s "
            "AND used_at IS NULL",
            (user_id, purpose),
        )

        cursor.execute(
            "INSERT INTO otps "
            "(user_id, otp_hash, purpose, expires_at) "
            "VALUES (%s, %s, %s, %s)",
            (
                user_id,
                hash_otp(otp),
                purpose,
                get_otp_expiration(),
            ),
        )

        connection.commit()
        return True

    except Exception:
        if connection:
            connection.rollback()
        return False

    finally:
        _close(connection, cursor)


# ==========================================
# VERIFY SAVED OTP
# ==========================================

def verify_saved_otp(
    user_id,
    entered_otp,
    purpose,
):
    purpose = _normalize_purpose(purpose)
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT otp_id, otp_hash, expires_at, "
            "attempts FROM otps "
            "WHERE user_id = %s "
            "AND purpose = %s "
            "AND used_at IS NULL "
            "ORDER BY created_at DESC "
            "LIMIT 1 FOR UPDATE",
            (user_id, purpose),
        )

        record = cursor.fetchone()

        if not record:
            connection.rollback()
            return False, "No active OTP found."

        if record["attempts"] >= OTP_MAX_ATTEMPTS:
            connection.rollback()
            return False, "Maximum OTP attempts reached."

        if record["expires_at"] <= datetime.now():
            cursor.execute(
                "UPDATE otps SET used_at = NOW() "
                "WHERE otp_id = %s",
                (record["otp_id"],),
            )

            connection.commit()
            return False, "OTP has expired."

        if not verify_otp(
            entered_otp,
            record["otp_hash"],
        ):
            new_attempts = record["attempts"] + 1

            cursor.execute(
                "UPDATE otps SET attempts = %s, "
                "used_at = CASE WHEN %s >= %s "
                "THEN NOW() ELSE used_at END "
                "WHERE otp_id = %s",
                (
                    new_attempts,
                    new_attempts,
                    OTP_MAX_ATTEMPTS,
                    record["otp_id"],
                ),
            )

            connection.commit()

            if new_attempts >= OTP_MAX_ATTEMPTS:
                return (
                    False,
                    "Maximum OTP attempts reached.",
                )

            return False, "Incorrect OTP."

        cursor.execute(
            "UPDATE otps SET used_at = NOW() "
            "WHERE otp_id = %s",
            (record["otp_id"],),
        )

        connection.commit()

        return True, "OTP verified successfully."

    except Exception:
        if connection:
            connection.rollback()
        return False, "OTP verification failed."

    finally:
        _close(connection, cursor)


# ==========================================
# OTP RESEND LIMIT
# ==========================================

def can_resend_otp(user_id, purpose):
    purpose = _normalize_purpose(purpose)
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT requested_at "
            "FROM otp_resend_logs "
            "WHERE user_id = %s "
            "AND purpose = %s "
            "AND requested_at >= %s "
            "ORDER BY requested_at DESC",
            (
                user_id,
                purpose,
                datetime.now() - timedelta(
                    minutes=RESEND_WINDOW_MINUTES
                ),
            ),
        )

        records = cursor.fetchall()

        if records:
            seconds_since_last = (
                datetime.now()
                - records[0]["requested_at"]
            ).total_seconds()

            if seconds_since_last < RESEND_COOLDOWN_SECONDS:
                return (
                    False,
                    "Please wait 60 seconds before "
                    "requesting another OTP.",
                )

        if len(records) >= RESEND_LIMIT:
            return (
                False,
                "You can only request 3 OTPs "
                "within 15 minutes.",
            )

        return True, "OTP request allowed."

    except Exception:
        return (
            False,
            "Unable to check OTP resend limit.",
        )

    finally:
        _close(connection, cursor)


# ==========================================
# RECORD OTP REQUEST
# ==========================================

def record_otp_request(user_id, purpose):
    purpose = _normalize_purpose(purpose)
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            "INSERT INTO otp_resend_logs "
            "(user_id, purpose) "
            "VALUES (%s, %s)",
            (user_id, purpose),
        )

        connection.commit()
        return True

    except Exception:
        if connection:
            connection.rollback()
        return False

    finally:
        _close(connection, cursor)


# ==========================================
# REQUEST OTP
# ==========================================

def request_otp(
    user_id,
    receiver_email,
    purpose,
):
    purpose = _normalize_purpose(purpose)

    allowed, message = can_resend_otp(
        user_id,
        purpose,
    )

    if not allowed:
        return False, message

    otp = generate_otp()

    if not save_otp(user_id, otp, purpose):
        return (
            False,
            "Could not save OTP. Please try again.",
        )

    if not record_otp_request(user_id, purpose):
        return (
            False,
            "Could not record OTP request.",
        )

    try:
        send_otp_email(
            receiver_email,
            otp,
            {
                "LOGIN": "login",
                "PASSWORD_RESET": "reset",
                "REGISTRATION": "register",
            }[purpose],
        )

        return True, "OTP sent successfully."

    except Exception:
        return (
            False,
            "Could not send OTP email. Please try again.",
        )


# ==========================================
# SECURITY QUESTION VALIDATION
# ==========================================

def _validate_question_selection(questions):
    """
    Require exactly three different questions,
    each numbered from 1 to 8.
    """
    if len(questions) != 3:
        return False

    if len(set(questions)) != 3:
        return False

    return all(
        isinstance(number, int)
        and number in VALID_SECURITY_QUESTIONS
        for number in questions
    )


def _normalize_security_answer(answer):
    """
    Instructor requirements:
    - 2 to 50 characters
    - Letters and single spaces only
    - No double spaces
    - Case-insensitive matching
    """
    if not isinstance(answer, str):
        raise ValueError("Invalid security answer.")

    normalized = answer.strip()

    if not 2 <= len(normalized) <= 50:
        raise ValueError(
            "Security answer must contain "
            "2 to 50 characters."
        )

    if not ANSWER_PATTERN.fullmatch(normalized):
        raise ValueError(
            "Security answer must contain "
            "letters and single spaces only."
        )

    return normalized.lower()


# ==========================================
# SAVE PENDING REGISTRATION
# ==========================================

def save_pending_registration(
    registration_data,
    email,
):
    """
    Save a registration awaiting email OTP.

    Supports the existing registration fields:
        answer_2, answer_5, answer_7

    Also supports future selectable fields:
        security_question_1
        security_question_2
        security_question_3

        security_answer_1
        security_answer_2
        security_answer_3

    Selected question numbers and answer hashes
    are kept in pending registration JSON.

    registration.py must subsequently store
    these hashes in security_answers.
    """
    connection = cursor = None

    try:
        safe_data = (
            registration_data.to_dict()
            if hasattr(registration_data, "to_dict")
            else dict(registration_data)
        )

        safe_data = dict(safe_data)

        password = safe_data.pop("password")
        safe_data.pop("confirm_password", None)

        safe_data["password_hash"] = (
            hash_password(password)
        )

        question_fields = (
            "security_question_1",
            "security_question_2",
            "security_question_3",
        )

        answer_fields = (
            "security_answer_1",
            "security_answer_2",
            "security_answer_3",
        )

        has_selection_fields = any(
            field in safe_data
            for field in question_fields + answer_fields
        )

        if has_selection_fields:
            # Reject incomplete question submissions.
            if not all(
                field in safe_data
                for field in question_fields + answer_fields
            ):
                return None

            try:
                questions = [
                    int(safe_data.pop(field))
                    for field in question_fields
                ]
            except (TypeError, ValueError):
                return None

            if not _validate_question_selection(questions):
                return None

            safe_data["selected_questions"] = questions

            for index, question_number in enumerate(
                questions,
                start=1,
            ):
                answer = safe_data.pop(
                    f"security_answer_{index}"
                )

                normalized = _normalize_security_answer(
                    answer
                )

                safe_data[
                    f"answer_{question_number}_hash"
                ] = hash_security_answer(normalized)

            # Do not retain unnecessary legacy
            # plaintext answers if present.
            for number in range(1, 9):
                safe_data.pop(f"answer_{number}", None)

        else:
            # Backward compatibility with GreenStock's
            # existing Q2, Q5 and Q7 registration.
            questions = [2, 5, 7]

            safe_data["selected_questions"] = questions

            for number in questions:
                answer = safe_data.pop(
                    f"answer_{number}"
                )

                normalized = _normalize_security_answer(
                    answer
                )

                safe_data[
                    f"answer_{number}_hash"
                ] = hash_security_answer(normalized)

        # Preserve existing encrypted address format.
        address = safe_data.pop("address")

        safe_data["encrypted_address"] = (
            base64.b64encode(
                encrypt_address(address)
            ).decode("ascii")
        )

        email = email.strip().lower()

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM pending_registrations "
            "WHERE email = %s",
            (email,),
        )

        cursor.execute(
            "INSERT INTO pending_registrations "
            "(registration_data, email) "
            "VALUES (%s, %s)",
            (
                json.dumps(safe_data),
                email,
            ),
        )

        pending_id = cursor.lastrowid

        connection.commit()
        return pending_id

    except Exception:
        if connection:
            connection.rollback()
        return None

    finally:
        _close(connection, cursor)


# ==========================================
# GET PENDING REGISTRATION
# ==========================================

def get_pending_registration(email):
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT pending_id, registration_data, "
            "email, otp_hash, expires_at, "
            "attempts, verified_at "
            "FROM pending_registrations "
            "WHERE email = %s "
            "ORDER BY created_at DESC LIMIT 1",
            (email.strip().lower(),),
        )

        record = cursor.fetchone()

        if record:
            record["registration_data"] = json.loads(
                record["registration_data"]
            )

        return record

    except Exception:
        return None

    finally:
        _close(connection, cursor)


# ==========================================
# DELETE PENDING REGISTRATION
# ==========================================

def delete_pending_registration(pending_id):
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM pending_registrations "
            "WHERE pending_id = %s",
            (pending_id,),
        )

        deleted = cursor.rowcount > 0

        connection.commit()
        return deleted

    except Exception:
        if connection:
            connection.rollback()
        return False

    finally:
        _close(connection, cursor)


# ==========================================
# ISSUE REGISTRATION OTP
# ==========================================

def issue_pending_otp(email):
    """Issue first registration OTP or rate-limited resend."""
    connection = cursor = None

    try:
        email = email.strip().lower()

        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT pending_id, otp_hash, "
            "expires_at, verified_at "
            "FROM pending_registrations "
            "WHERE email = %s "
            "ORDER BY created_at DESC "
            "LIMIT 1 FOR UPDATE",
            (email,),
        )

        record = cursor.fetchone()

        if not record:
            connection.rollback()
            return (
                False,
                "No pending registration found.",
            )

        if record["verified_at"] is not None:
            connection.rollback()
            return (
                False,
                "Email has already been verified.",
            )

        is_resend = record["otp_hash"] is not None

        if is_resend:
            cursor.execute(
                "SELECT requested_at "
                "FROM pending_otp_resend_logs "
                "WHERE pending_id = %s "
                "AND requested_at >= %s "
                "ORDER BY requested_at DESC",
                (
                    record["pending_id"],
                    datetime.now() - timedelta(
                        minutes=RESEND_WINDOW_MINUTES
                    ),
                ),
            )

            recent = cursor.fetchall()

            if len(recent) >= RESEND_LIMIT:
                connection.rollback()
                return (
                    False,
                    "You can only resend 3 OTPs "
                    "within 15 minutes.",
                )

            if recent and (
                datetime.now()
                - recent[0]["requested_at"]
            ).total_seconds() < RESEND_COOLDOWN_SECONDS:
                connection.rollback()
                return (
                    False,
                    "Please wait 60 seconds before "
                    "requesting another OTP.",
                )

            if record["expires_at"] is not None:
                last_issued = (
                    record["expires_at"]
                    - timedelta(
                        minutes=_expiry_minutes()
                    )
                )

                if (
                    datetime.now() - last_issued
                ).total_seconds() < RESEND_COOLDOWN_SECONDS:
                    connection.rollback()
                    return (
                        False,
                        "Please wait 60 seconds before "
                        "requesting another OTP.",
                    )

        otp = generate_otp()

        cursor.execute(
            "UPDATE pending_registrations "
            "SET otp_hash = %s, "
            "expires_at = %s, "
            "attempts = 0, "
            "verified_at = NULL "
            "WHERE pending_id = %s",
            (
                hash_otp(otp),
                get_otp_expiration(),
                record["pending_id"],
            ),
        )

        if is_resend:
            cursor.execute(
                "INSERT INTO pending_otp_resend_logs "
                "(pending_id) VALUES (%s)",
                (record["pending_id"],),
            )

        connection.commit()

        send_otp_email(
            email,
            otp,
            "register",
        )

        return (
            True,
            "Verification code sent successfully.",
        )

    except Exception:
        if connection:
            connection.rollback()
        return (
            False,
            "Could not send verification code.",
        )

    finally:
        _close(connection, cursor)


# ==========================================
# VERIFY REGISTRATION OTP
# ==========================================

def verify_pending_otp(email, entered_otp):
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT pending_id, otp_hash, "
            "expires_at, attempts, verified_at "
            "FROM pending_registrations "
            "WHERE email = %s "
            "ORDER BY created_at DESC "
            "LIMIT 1 FOR UPDATE",
            (email.strip().lower(),),
        )

        record = cursor.fetchone()

        if not record:
            connection.rollback()
            return (
                False,
                "No pending registration found.",
            )

        if record["verified_at"] is not None:
            connection.rollback()
            return (
                False,
                "Email has already been verified.",
            )

        if not record["otp_hash"] or not record["expires_at"]:
            connection.rollback()
            return (
                False,
                "No OTP has been issued.",
            )

        if record["attempts"] >= OTP_MAX_ATTEMPTS:
            connection.rollback()
            return (
                False,
                "Maximum OTP attempts reached.",
            )

        if record["expires_at"] <= datetime.now():
            cursor.execute(
                "UPDATE pending_registrations "
                "SET expires_at = NULL "
                "WHERE pending_id = %s",
                (record["pending_id"],),
            )

            connection.commit()
            return False, "OTP has expired."

        if not verify_otp(
            entered_otp,
            record["otp_hash"],
        ):
            attempts = record["attempts"] + 1

            cursor.execute(
                "UPDATE pending_registrations "
                "SET attempts = %s, "
                "expires_at = CASE "
                "WHEN %s >= %s "
                "THEN NULL ELSE expires_at END "
                "WHERE pending_id = %s",
                (
                    attempts,
                    attempts,
                    OTP_MAX_ATTEMPTS,
                    record["pending_id"],
                ),
            )

            connection.commit()

            if attempts >= OTP_MAX_ATTEMPTS:
                return (
                    False,
                    "Maximum OTP attempts reached.",
                )

            return False, "Incorrect OTP."

        cursor.execute(
            "UPDATE pending_registrations "
            "SET verified_at = NOW(), "
            "otp_hash = NULL, "
            "expires_at = NULL "
            "WHERE pending_id = %s",
            (record["pending_id"],),
        )

        connection.commit()

        return (
            True,
            "OTP verified successfully.",
        )

    except Exception:
        if connection:
            connection.rollback()
        return False, "OTP verification failed."

    finally:
        _close(connection, cursor)


# ==========================================
# CLEANUP EXPIRED REGISTRATIONS
# ==========================================

def cleanup_expired_registrations():
    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM pending_registrations "
            "WHERE created_at < NOW() "
            "- INTERVAL 24 HOUR"
        )

        deleted = cursor.rowcount

        connection.commit()
        return deleted

    except Exception:
        if connection:
            connection.rollback()
        return 0

    finally:
        _close(connection, cursor)
