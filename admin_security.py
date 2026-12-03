
"""GreenStock IT 107 - read-only administrator security data service.

Step 48.8: summary, per-hour failures, top five IPs, filtered events,
security flags, and existing dashboard compatibility.

Authentication and HTTP response handling remain in app.py.
"""

import logging
from datetime import date, datetime, time, timedelta

from db import get_db_connection
from security_logger import SECURITY_EVENTS

logger = logging.getLogger(__name__)
DEFAULT_EVENT_LIMIT = 50
MAX_EVENT_LIMIT = 100
MAX_FLAG_LIMIT = 50
MAX_FILTER_LENGTH = 100


def close_database(connection, cursor):
    if cursor is not None:
        try:
            cursor.close()
        except Exception:
            logger.exception("Unable to close monitoring cursor")
    if connection is not None:
        try:
            connection.close()
        except Exception:
            logger.exception("Unable to close monitoring connection")


def valid_user_id(user_id):
    return type(user_id) is int and user_id > 0


def is_verified_admin(user_id):
    """Check the current DB role, not a role stored in the Flask session."""
    if not valid_user_id(user_id):
        return False
    connection = cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT user_id FROM users WHERE user_id = %s "
            "AND is_admin = 1 AND is_verified = 1 LIMIT 1",
            (user_id,),
        )
        return cursor.fetchone() is not None
    except Exception:
        logger.exception("Administrator authorization failed")
        return False
    finally:
        close_database(connection, cursor)


def normalize_event_filter(event_type):
    if event_type is None:
        return None
    event_type = str(event_type).strip().upper()
    if event_type in ("", "ALL"):
        return None
    if event_type not in SECURITY_EVENTS:
        raise ValueError("Invalid event type")
    return event_type


def normalize_limit(value, maximum=MAX_EVENT_LIMIT):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return DEFAULT_EVENT_LIMIT
    return max(1, min(number, maximum))


def normalize_text_filter(value, label):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Invalid " + label)
    value = value.strip()
    if len(value) > MAX_FILTER_LENGTH or "\x00" in value:
        raise ValueError("Invalid " + label)
    return value or None


def normalize_date_filter(value, label):
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ValueError("Invalid " + label)
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Invalid " + label) from exc
    if parsed.isoformat() != value:
        raise ValueError("Invalid " + label)
    return parsed


def empty_dashboard_data():
    return {
        "statistics": {
            "total_events": 0,
            "events_last_24_hours": 0,
            "failed_logins": 0,
            "successful_logins": 0,
            "account_lockouts": 0,
            "ip_blocks": 0,
            "captcha_failures": 0,
            "csrf_rejections": 0,
            "honeypot_triggers": 0,
            "otp_failures": 0,
            "password_changes": 0,
            "alert_emails": 0,
        },
        "users": {
            "total_users": 0,
            "verified_users": 0,
            "admin_users": 0,
            "currently_locked_users": 0,
        },
        "today_summary": {},
        "failed_logins_per_hour": [],
        "top_failing_ips": [],
        "events": [],
        "flags": [],
        "event_filter": None,
        "available_filters": sorted(SECURITY_EVENTS),
        "filters": {},
    }


def _blocked_ip_info(cursor):
    """Return blocked IPs when the ip_blocks schema supports it.

    Unknown status is represented by None, not an inaccurate zero.
    Column identifiers are chosen from a fixed allowlist.
    """
    cursor.execute("SHOW COLUMNS FROM ip_blocks")
    names = {row["Field"] for row in cursor.fetchall()}

    ip_col = next(
        (n for n in ("ip_address", "ip") if n in names),
        None,
    )
    until_col = next(
        (
            n for n in (
                "blocked_until",
                "block_until",
                "expires_at",
                "blocked_to",
            ) if n in names
        ),
        None,
    )
    if not ip_col or not until_col:
        return None

    cursor.execute(
        f"SELECT DISTINCT `{ip_col}` AS ip_address "
        f"FROM ip_blocks WHERE `{until_col}` > NOW()"
    )
    return {
        str(row["ip_address"])
        for row in cursor.fetchall()
    }


def get_admin_security_dashboard(
    user_id,
    event_type=None,
    limit=DEFAULT_EVENT_LIMIT,
    date_from=None,
    date_to=None,
    username=None,
    ip_address=None,
):
    """Return (success, message, data) using read-only queries.

    The Flask route must independently require a completed
    authenticated login session.
    """
    if not valid_user_id(user_id):
        return False, "Administrator access denied.", None

    try:
        selected_event = normalize_event_filter(event_type)
        event_limit = normalize_limit(limit)
        start_date = normalize_date_filter(date_from, "start date")
        end_date = normalize_date_filter(date_to, "end date")
        selected_username = normalize_text_filter(username, "username")
        selected_ip = normalize_text_filter(ip_address, "IP address")

        if start_date and end_date and start_date > end_date:
            raise ValueError("Date range is reversed")

    except ValueError:
        return False, "Invalid security activity filter.", None

    connection = cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            "SELECT user_id, username FROM users WHERE user_id = %s "
            "AND is_admin = 1 AND is_verified = 1 LIMIT 1",
            (user_id,),
        )
        administrator = cursor.fetchone()

        if administrator is None:
            return False, "Administrator access denied.", None

        dashboard = empty_dashboard_data()
        dashboard["administrator"] = administrator
        dashboard["event_filter"] = selected_event

        dashboard["filters"] = {
            "event_type": selected_event or "ALL",
            "date_from": start_date.isoformat() if start_date else "",
            "date_to": end_date.isoformat() if end_date else "",
            "username": selected_username or "",
            "ip_address": selected_ip or "",
            "limit": event_limit,
        }

        # Existing overall statistics remain available
        # to the current admin_security.html template.
        cursor.execute("""
            SELECT
                COUNT(*) AS total_events,
                COALESCE(
                    SUM(created_at >= NOW() - INTERVAL 24 HOUR), 0
                ) AS events_last_24_hours,
                COALESCE(
                    SUM(event_type = 'LOGIN_FAILED'), 0
                ) AS failed_logins,
                COALESCE(
                    SUM(event_type = 'LOGIN_SUCCESS'), 0
                ) AS successful_logins,
                COALESCE(
                    SUM(event_type IN (
                        'LOCKOUT_TIER_1',
                        'LOCKOUT_TIER_2',
                        'LOCKOUT_TIER_3'
                    )), 0
                ) AS account_lockouts,
                COALESCE(
                    SUM(event_type = 'IP_BLOCKED'), 0
                ) AS ip_blocks,
                COALESCE(
                    SUM(event_type = 'CAPTCHA_FAILED'), 0
                ) AS captcha_failures,
                COALESCE(
                    SUM(event_type = 'CSRF_REJECTED'), 0
                ) AS csrf_rejections,
                COALESCE(
                    SUM(event_type = 'HONEYPOT_TRIGGERED'), 0
                ) AS honeypot_triggers,
                COALESCE(
                    SUM(event_type = 'OTP_FAILED'), 0
                ) AS otp_failures,
                COALESCE(
                    SUM(event_type = 'PASSWORD_CHANGED'), 0
                ) AS password_changes,
                COALESCE(
                    SUM(event_type = 'ALERT_EMAIL_SENT'), 0
                ) AS alert_emails
            FROM activity_logs
        """)

        row = cursor.fetchone() or {}
        dashboard["statistics"] = {
            key: int(value or 0)
            for key, value in row.items()
        }

        # Current account statistics.
        cursor.execute("""
            SELECT
                COUNT(*) AS total_users,
                COALESCE(
                    SUM(is_verified = 1), 0
                ) AS verified_users,
                COALESCE(
                    SUM(is_admin = 1), 0
                ) AS admin_users,
                COALESCE(
                    SUM(lockout_until > NOW()), 0
                ) AS currently_locked_users
            FROM users
        """)

        dashboard["users"] = {
            key: int(value or 0)
            for key, value in (cursor.fetchone() or {}).items()
        }

        blocked_ips = _blocked_ip_info(cursor)

        blocked_count = (
            len(blocked_ips)
            if blocked_ips is not None
            else None
        )

        # Today's required security summary.
        cursor.execute("""
            SELECT
                COALESCE(
                    SUM(event_type = 'LOGIN_SUCCESS'), 0
                ) AS successful_logins,
                COALESCE(
                    SUM(event_type = 'LOGIN_FAILED'), 0
                ) AS failed_logins,
                COALESCE(
                    SUM(event_type = 'OTP_SENT'), 0
                ) AS otps_sent,
                COALESCE(
                    SUM(event_type = 'OTP_FAILED'), 0
                ) AS otps_failed,
                COALESCE(
                    SUM(event_type = 'ALERT_EMAIL_SENT'), 0
                ) AS alert_emails_sent
            FROM activity_logs
            WHERE created_at >= CURDATE()
              AND created_at < CURDATE() + INTERVAL 1 DAY
        """)

        today = {
            key: int(value or 0)
            for key, value in (cursor.fetchone() or {}).items()
        }

        today["accounts_locked_now"] = dashboard["users"][
            "currently_locked_users"
        ]
        today["ips_blocked_now"] = blocked_count
        dashboard["today_summary"] = today

        # Failed logins grouped into 24 hourly buckets.
        now_hour = datetime.now().replace(
            minute=0,
            second=0,
            microsecond=0,
        )
        first_hour = now_hour - timedelta(hours=23)

        cursor.execute("""
            SELECT
                DATE_FORMAT(
                    created_at, '%Y-%m-%d %H:00:00'
                ) AS hour_label,
                COUNT(*) AS failure_count
            FROM activity_logs
            WHERE event_type = 'LOGIN_FAILED'
              AND created_at >= %s
              AND created_at < %s
            GROUP BY DATE_FORMAT(
                created_at, '%Y-%m-%d %H:00:00'
            )
        """, (
            first_hour,
            now_hour + timedelta(hours=1),
        ))

        hourly_counts = {
            row["hour_label"]: int(row["failure_count"])
            for row in cursor.fetchall()
        }

        dashboard["failed_logins_per_hour"] = [
            {
                "hour": (
                    first_hour + timedelta(hours=i)
                ).strftime("%Y-%m-%d %H:00:00"),
                "count": hourly_counts.get(
                    (
                        first_hour + timedelta(hours=i)
                    ).strftime("%Y-%m-%d %H:00:00"),
                    0,
                ),
            }
            for i in range(24)
        ]

        # Five highest-failing IP addresses.
        cursor.execute("""
            SELECT
                ip_address,
                COUNT(*) AS failed_logins
            FROM activity_logs
            WHERE event_type = 'LOGIN_FAILED'
              AND created_at >= NOW() - INTERVAL 24 HOUR
              AND ip_address IS NOT NULL
              AND ip_address <> ''
            GROUP BY ip_address
            ORDER BY failed_logins DESC, ip_address
            LIMIT 5
        """)

        dashboard["top_failing_ips"] = [
            {
                "ip_address": row["ip_address"],
                "failed_logins": int(row["failed_logins"]),
                "is_blocked": (
                    str(row["ip_address"]) in blocked_ips
                    if blocked_ips is not None
                    else None
                ),
            }
            for row in cursor.fetchall()
        ]

        # Parameterized activity history filters.
        conditions = []
        params = []

        if selected_event:
            conditions.append("event_type = %s")
            params.append(selected_event)

        if start_date:
            conditions.append("created_at >= %s")
            params.append(
                datetime.combine(start_date, time.min)
            )

        if end_date:
            conditions.append("created_at < %s")
            params.append(
                datetime.combine(
                    end_date + timedelta(days=1),
                    time.min,
                )
            )

        if selected_username:
            conditions.append("username_typed = %s")
            params.append(selected_username)

        if selected_ip:
            conditions.append("ip_address = %s")
            params.append(selected_ip)

        where_clause = (
            " WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        cursor.execute(
            "SELECT log_id, user_id, event_type, "
            "username_typed, details, ip_address, "
            "user_agent, created_at "
            "FROM activity_logs"
            + where_clause
            + " ORDER BY log_id DESC LIMIT %s",
            tuple(params + [event_limit]),
        )

        dashboard["events"] = cursor.fetchall()

        # Read-only security flags table.
        cursor.execute("""
            SELECT
                flag_id,
                flag_type,
                target,
                description,
                detected_at
            FROM security_flags
            ORDER BY detected_at DESC, flag_id DESC
            LIMIT %s
        """, (MAX_FLAG_LIMIT,))

        dashboard["flags"] = cursor.fetchall()

        return (
            True,
            "Administrator security data retrieved.",
            dashboard,
        )

    except Exception:
        logger.exception(
            "Unable to retrieve administrator security data"
        )
        return (
            False,
            "Security monitoring is temporarily unavailable.",
            None,
        )

    finally:
        close_database(connection, cursor)
