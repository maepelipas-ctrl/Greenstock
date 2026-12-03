
"""
GreenStock - IT 107 Security Monitoring Script
Step 48.1

Implements the four monitoring patterns required
by Section 14 of the IT 107 Student Handout.

Usage:
    python security_monitor.py --dry-run
    python security_monitor.py --apply
"""

import argparse
import logging
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv
from db import get_db_connection


load_dotenv(Path(__file__).resolve().parent / ".env")

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s",
)

logger = logging.getLogger(__name__)

PHT = timezone(timedelta(hours=8))


def seeded_ip_threshold():
    raw = os.getenv("GREENSTOCK_D2")

    if (
        raw is None
        or not raw.isdecimal()
        or not 0 <= int(raw) <= 9
    ):
        raise ValueError(
            "Set GREENSTOCK_D2 to your seed's "
            "last digit (0-9) in .env"
        )

    return 8 + int(raw)


def finding(flag_type, target, description):
    return {
        "flag_type": flag_type,
        "target": str(target)[:100],
        "description": description,
    }


def detect_patterns(events, threshold):
    results = []

    failures_by_ip = defaultdict(list)
    failures_by_username = defaultdict(list)
    otp_by_account = defaultdict(list)
    off_hours_by_user = defaultdict(list)

    for event in events:
        kind = event["event_type"]

        ip = (
            event.get("ip_address") or ""
        ).strip()

        username = (
            event.get("username_typed") or ""
        ).strip()

        user_id = event.get("user_id")
        when = event["created_at"]

        if kind == "LOGIN_FAILED":
            if ip:
                failures_by_ip[ip].append(event)

            if username and ip:
                failures_by_username[username].append(ip)

        elif kind == "OTP_FAILED":
            account = (
                f"user_id:{user_id}"
                if user_id is not None
                else username
            )

            if account:
                otp_by_account[account].append(when)

        elif (
            kind == "LOGIN_SUCCESS"
            and 0 <= when.hour < 5
        ):
            account = (
                f"user_id:{user_id}"
                if user_id is not None
                else username
            )

            if account:
                off_hours_by_user[account].append(when)

    # RULE 1: IP OVER THRESHOLD

    for ip, matches in failures_by_ip.items():
        if len(matches) >= threshold:
            usernames = {
                (
                    e.get("username_typed") or ""
                ).strip()
                for e in matches
                if (
                    e.get("username_typed") or ""
                ).strip()
            }

            results.append(
                finding(
                    "IP_OVER_THRESHOLD",
                    ip,
                    f"{len(matches)} failed logins "
                    f"across {len(usernames)} usernames "
                    f"in 24 hours "
                    f"(seeded threshold: {threshold}).",
                )
            )

    # RULE 2: ACCOUNT TARGETED

    for username, ips in failures_by_username.items():
        distinct_ips = set(ips)

        if len(distinct_ips) >= 3:
            results.append(
                finding(
                    "ACCOUNT_TARGETED",
                    username,
                    "Failed logins from "
                    f"{len(distinct_ips)} different "
                    "IP addresses in the last 24 hours.",
                )
            )

    # RULE 3: OTP GUESSING

    for account, times in otp_by_account.items():
        times.sort()

        left = 0
        max_count = 0

        for right, current in enumerate(times):
            while (
                current - times[left]
                > timedelta(minutes=10)
            ):
                left += 1

            max_count = max(
                max_count,
                right - left + 1,
            )

        if max_count >= 5:
            results.append(
                finding(
                    "OTP_GUESSING",
                    account,
                    f"{max_count} OTP failures "
                    "within a 10-minute window.",
                )
            )

    # RULE 4: OFF-HOURS LOGIN

    for account, times in off_hours_by_user.items():
        results.append(
            finding(
                "OFF_HOURS_LOGIN",
                account,
                f"{len(times)} successful login(s) "
                "between 00:00 and 04:59 "
                "Philippine time in the last 24 hours.",
            )
        )

    return sorted(
        results,
        key=lambda item: (
            item["flag_type"],
            item["target"],
        ),
    )


def run_monitor(dry_run=True):
    connection = None
    cursor = None

    try:
        threshold = seeded_ip_threshold()

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                log_id,
                event_type,
                username_typed,
                user_id,
                ip_address,
                created_at
            FROM activity_logs
            WHERE created_at >=
                NOW() - INTERVAL 24 HOUR
            ORDER BY created_at, log_id
            """
        )

        events = cursor.fetchall()

        results = detect_patterns(
            events,
            threshold,
        )

        today = datetime.now(PHT).date()

        new = []
        existing = 0

        # Prevent duplicates for the same threat,
        # target and Philippine calendar day.

        for item in results:
            cursor.execute(
                """
                SELECT flag_id
                FROM security_flags
                WHERE flag_type = %s
                  AND target = %s
                  AND DATE(detected_at) = %s
                LIMIT 1
                """,
                (
                    item["flag_type"],
                    item["target"],
                    today,
                ),
            )

            if cursor.fetchone() is None:
                new.append(item)
            else:
                existing += 1

        print(
            "IT 107 Monitoring Report — "
            f"{datetime.now(PHT):%Y-%m-%d %H:%M} PHT"
        )

        print(
            "Mode:",
            "DRY RUN (no writes)"
            if dry_run else "APPLY",
        )

        print(
            "Scanned:",
            len(events),
            "events (last 24 hours)",
        )

        print(
            "Seeded IP failure threshold:",
            threshold,
        )

        print(
            "Detected patterns:",
            len(results),
        )

        for item in results:
            state = (
                "already flagged today"
                if item not in new
                else "new"
            )

            print(
                f"[{state}] "
                f"{item['flag_type']} | "
                f"{item['target']} | "
                f"{item['description']}"
            )

        if not dry_run:
            for item in new:
                cursor.execute(
                    """
                    INSERT INTO security_flags
                        (
                            flag_type,
                            target,
                            description
                        )
                    VALUES (%s, %s, %s)
                    """,
                    (
                        item["flag_type"],
                        item["target"],
                        item["description"],
                    ),
                )

            connection.commit()

        print(
            "New flags written:",
            0 if dry_run else len(new),
        )

        print(
            "Already flagged today:",
            existing,
        )

        if dry_run:
            print(
                "Potential new flags:",
                len(new),
            )

            print(
                "No database records were modified."
            )

        print(
            "Security monitoring completed."
        )

        return True

    except Exception:
        logger.exception(
            "Security monitoring failed"
        )

        if connection is not None:
            connection.rollback()

        return False

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "GreenStock IT 107 security monitor"
        )
    )

    mode = parser.add_mutually_exclusive_group(
        required=True
    )

    mode.add_argument(
        "--dry-run",
        action="store_true",
    )

    mode.add_argument(
        "--apply",
        action="store_true",
    )

    args = parser.parse_args()

    sys.exit(
        0 if run_monitor(
            dry_run=not args.apply
        ) else 1
    )
