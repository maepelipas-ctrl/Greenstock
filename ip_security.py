
"""
GreenStock - IP-Based Login Protection

IT 107 Uniform Security Requirements:
- Track failed login attempts across all usernames.
- Count failures in a rolling 10-minute window.
- Block an IP after 10 failed attempts.
- Keep the IP blocked for 10 minutes.
- Record IP_BLOCKED security events.

This module does not authenticate passwords or OTPs.
"""

import hashlib
import ipaddress
import logging

from db import get_db_connection
from security_logger import log_security_event


logger = logging.getLogger(__name__)

WINDOW_MINUTES = 10
BLOCK_MINUTES = 10
IP_FAILURE_THRESHOLD = 10


# ==========================================
# UNIFORM IP BLOCK THRESHOLD
# ==========================================

def get_ip_failure_threshold():
    """
    Instructor requirement:
    10 failed attempts within 10 minutes,
    across any usernames/accounts.
    """
    return IP_FAILURE_THRESHOLD


# ==========================================
# IP VALIDATION
# ==========================================

def normalize_ip_address(ip_address):
    """
    Validate IPv4 or IPv6 addresses.

    Only pass an IP obtained from a trusted
    server request source.
    """
    try:
        return str(
            ipaddress.ip_address(str(ip_address))
        )
    except ValueError as error:
        raise ValueError(
            "Invalid client IP address."
        ) from error


# ==========================================
# CHECK WHETHER IP IS BLOCKED
# ==========================================

def check_ip_block(ip_address):
    """
    Returns:
        (is_blocked, remaining_seconds)
    """
    ip_address = normalize_ip_address(ip_address)

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                block_id,
                GREATEST(
                    0,
                    TIMESTAMPDIFF(
                        SECOND,
                        NOW(),
                        blocked_until
                    )
                ) AS remaining_seconds
            FROM ip_blocks
            WHERE ip_address = %s
              AND blocked_until > NOW()
            ORDER BY blocked_until DESC
            LIMIT 1
            """,
            (ip_address,)
        )

        row = cursor.fetchone()

        if not row:
            return False, 0

        remaining = max(
            1,
            int(row["remaining_seconds"] or 0)
        )

        return True, remaining

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ==========================================
# RECORD LOGIN ATTEMPT
# ==========================================

def record_login_attempt(
    username,
    ip_address,
    successful=False
):
    """
    Record a completed login attempt.

    Failures count across ALL usernames
    from the same IP address.

    successful=True must only be used
    after password AND OTP verification.

    Returns:
        {
            "blocked": bool,
            "remaining_seconds": int,
            "failure_count": int or None,
            "newly_blocked": bool
        }
    """
    username = str(username or "").strip()
    ip_address = normalize_ip_address(ip_address)

    threshold = get_ip_failure_threshold()

    connection = None
    cursor = None

    lock_acquired = False
    new_block = False
    failure_count = 0
    remaining_seconds = 0

    # Serialize attempts from the same IP.
    lock_name = "gs_ip_" + hashlib.sha256(
        ip_address.encode("utf-8")
    ).hexdigest()[:48]

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            "SELECT GET_LOCK(%s, 5) AS acquired",
            (lock_name,)
        )

        lock_row = cursor.fetchone()

        if not lock_row or lock_row["acquired"] != 1:
            raise RuntimeError(
                "Unable to acquire IP security lock."
            )

        lock_acquired = True

        # ==================================
        # CHECK EXISTING ACTIVE IP BLOCK
        # ==================================

        cursor.execute(
            """
            SELECT
                GREATEST(
                    0,
                    TIMESTAMPDIFF(
                        SECOND,
                        NOW(),
                        blocked_until
                    )
                ) AS remaining_seconds
            FROM ip_blocks
            WHERE ip_address = %s
              AND blocked_until > NOW()
            ORDER BY blocked_until DESC
            LIMIT 1
            """,
            (ip_address,)
        )

        existing_block = cursor.fetchone()

        if existing_block:
            remaining_seconds = max(
                1,
                int(
                    existing_block["remaining_seconds"]
                    or 0
                )
            )

            return {
                "blocked": True,
                "remaining_seconds": remaining_seconds,
                "failure_count": None,
                "newly_blocked": False
            }

        # ==================================
        # INSERT LOGIN ATTEMPT
        # ==================================

        cursor.execute(
            """
            INSERT INTO login_attempts
                (
                    username,
                    ip_address,
                    successful,
                    attempted_at
                )
            VALUES (%s, %s, %s, NOW())
            """,
            (
                username,
                ip_address,
                1 if successful else 0
            )
        )

        if successful:
            connection.commit()

            return {
                "blocked": False,
                "remaining_seconds": 0,
                "failure_count": 0,
                "newly_blocked": False
            }

        # ==================================
        # COUNT FAILED LOGINS IN 10 MINUTES
        # ==================================

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE ip_address = %s
              AND successful = 0
              AND attempted_at >=
                  NOW() - INTERVAL 10 MINUTE
            """,
            (ip_address,)
        )

        row = cursor.fetchone()
        failure_count = int(row["total"])

        # ==================================
        # BLOCK WHEN FAILURES REACH 10
        # ==================================

        if failure_count >= threshold:
            cursor.execute(
                """
                INSERT INTO ip_blocks
                    (
                        ip_address,
                        reason,
                        blocked_until
                    )
                VALUES (
                    %s,
                    %s,
                    DATE_ADD(
                        NOW(),
                        INTERVAL 10 MINUTE
                    )
                )
                """,
                (
                    ip_address,
                    (
                        "IP failure threshold reached: "
                        f"{failure_count} failed attempts "
                        f"within {WINDOW_MINUTES} minutes"
                    )
                )
            )

            new_block = True
            remaining_seconds = BLOCK_MINUTES * 60

        connection.commit()

    except Exception:
        if connection:
            connection.rollback()

        logger.exception(
            "IP login protection failed."
        )
        raise

    finally:
        if cursor and lock_acquired:
            try:
                cursor.execute(
                    "SELECT RELEASE_LOCK(%s)",
                    (lock_name,)
                )
                cursor.fetchone()
            except Exception:
                logger.exception(
                    "Unable to release IP security lock."
                )

        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

    # ==================================
    # RECORD IP BLOCK SECURITY EVENT
    # ==================================

    if new_block:
        try:
            event_saved = log_security_event(
                event_type="IP_BLOCKED",
                username_typed=username,
                details={
                    "ip_address": ip_address,
                    "failed_attempts": failure_count,
                    "threshold": threshold,
                    "window_minutes": WINDOW_MINUTES,
                    "block_minutes": BLOCK_MINUTES
                }
            )

            if not event_saved:
                logger.error(
                    "IP_BLOCKED audit event was not saved."
                )

        except Exception:
            logger.exception(
                "Unable to record IP_BLOCKED event."
            )

    return {
        "blocked": new_block,
        "remaining_seconds": remaining_seconds,
        "failure_count": failure_count,
        "newly_blocked": new_block
    }
