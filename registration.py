
import json
import base64
import logging
import re
from datetime import datetime

from db import get_db_connection

from validation import (
    validate_name,
    validate_birthdate,
    validate_username,
    validate_password,
    validate_security_answer,
    validate_email,
    validate_date_hired,
    calculate_age,
)

from otp import (
    save_pending_registration,
    issue_pending_otp,
)

from security_logger import log_security_event


logger = logging.getLogger(__name__)

HONEYPOT_FIELD = "website_url"
GENERIC_HONEYPOT_FAILURE = "Unable to process registration."

VALID_QUESTION_NUMBERS = frozenset(range(1, 9))

SECURITY_QUESTION_BANK = {
    1: "What was the name of your first pet?",
    2: "Who was your best friend in elementary school?",
    3: "Who was your favorite teacher in high school?",
    4: "What is your mother's maiden first name?",
    5: "What street did you live on in Grade 1?",
    6: "What was the first song you learned by heart?",
    7: "What was the name of your elementary school?",
    8: "What dish did you cook for the first time?",
}


# ==========================================
# HONEYPOT SECURITY
# ==========================================

def verify_registration_honeypot(data):
    """
    Require the hidden website_url field
    to be present and empty.

    Never log passwords, security answers,
    or other sensitive registration data.
    """

    try:
        present = HONEYPOT_FIELD in data
        value = data.get(HONEYPOT_FIELD, "")

        if (
            present
            and isinstance(value, str)
            and value == ""
        ):
            return True

        username = str(
            data.get("username", "") or ""
        )[:20]

        reason = (
            "HONEYPOT_FILLED"
            if present
            else "HONEYPOT_MISSING"
        )

        try:
            saved = log_security_event(
                event_type="HONEYPOT_TRIGGERED",
                username_typed=username,
                details={
                    "purpose": "REGISTRATION",
                    "reason": reason,
                    "result": "REJECTED",
                },
            )

            if not saved:
                logger.error(
                    "Unable to save honeypot event."
                )

        except Exception:
            logger.exception(
                "Honeypot audit logging failed."
            )

        return False

    except Exception:
        logger.exception(
            "Honeypot validation failed."
        )
        return False


# ==========================================
# SECURITY QUESTION SELECTION
# ==========================================

def validate_question_numbers(numbers):
    """
    Instructor requirement:

    The user selects exactly three
    different questions from Q1-Q8.
    """

    if not isinstance(numbers, (list, tuple)):
        return False

    if len(numbers) != 3:
        return False

    if len(set(numbers)) != 3:
        return False

    return all(
        type(number) is int
        and number in VALID_QUESTION_NUMBERS
        for number in numbers
    )


def validate_selected_answer(answer):
    """
    Security answer rules:

    - Required
    - 2 to 50 characters
    - Letters and spaces only
    - No double spaces
    - Normalized to lowercase for hashing
    """

    if not isinstance(answer, str):
        return False

    answer = answer.strip()

    if not validate_security_answer(answer):
        return False

    if "  " in answer:
        return False

    return bool(
        re.fullmatch(
            r"[A-Za-z]+(?: [A-Za-z]+)*",
            answer,
        )
    )


def extract_security_questions(data):
    """
    Return:
        (success, message, questions, answers, is_new)

    New registration format:

        security_question_1
        security_question_2
        security_question_3

        security_answer_1
        security_answer_2
        security_answer_3

    Legacy registration format:

        answer_2
        answer_5
        answer_7

    Legacy support remains until
    register.html is updated.
    """

    question_fields = [
        "security_question_1",
        "security_question_2",
        "security_question_3",
    ]

    answer_fields = [
        "security_answer_1",
        "security_answer_2",
        "security_answer_3",
    ]

    new_fields = question_fields + answer_fields

    uses_new_format = any(
        field in data
        for field in new_fields
    )

    if uses_new_format:

        raw_numbers = [
            str(data.get(field, "") or "").strip()
            for field in question_fields
        ]

        raw_answers = [
            str(data.get(field, "") or "").strip()
            for field in answer_fields
        ]

        if not all(raw_numbers):
            return (
                False,
                "Please select three security questions.",
                None,
                None,
                True,
            )

        if not all(raw_answers):
            return (
                False,
                "Please answer all three security questions.",
                None,
                None,
                True,
            )

        if not all(
            re.fullmatch(r"[1-8]", number)
            for number in raw_numbers
        ):
            return (
                False,
                "Please select valid questions from Q1-Q8.",
                None,
                None,
                True,
            )

        questions = [
            int(number)
            for number in raw_numbers
        ]

        if not validate_question_numbers(questions):
            return (
                False,
                "Please select three different security questions.",
                None,
                None,
                True,
            )

        answers = raw_answers

    else:

        # Backward compatibility with
        # the existing GreenStock form.

        questions = [2, 5, 7]

        answers = [
            str(data.get("answer_2", "") or "").strip(),
            str(data.get("answer_5", "") or "").strip(),
            str(data.get("answer_7", "") or "").strip(),
        ]

        if not all(answers):
            return (
                False,
                "Please answer all three security questions.",
                None,
                None,
                False,
            )

    for index, answer in enumerate(answers, start=1):

        if not validate_selected_answer(answer):
            return (
                False,
                (
                    f"Security answer {index} must contain "
                    "2-50 letters and single spaces only."
                ),
                None,
                None,
                uses_new_format,
            )

    # Do not return or log normalized answers.
    # otp.py performs lowercase hashing.

    return (
        True,
        "Security questions are valid.",
        questions,
        answers,
        uses_new_format,
    )


# ==========================================
# REGISTRATION
# ==========================================

def register_user(data):

    # Check honeypot first.

    if not verify_registration_honeypot(data):
        return False, GENERIC_HONEYPOT_FAILURE

    id_number = str(
        data.get("id_number", "") or ""
    ).strip()

    first_name = str(
        data.get("first_name", "") or ""
    ).strip()

    middle_name = str(
        data.get("middle_name", "") or ""
    ).strip()

    family_name = str(
        data.get("family_name", "") or ""
    ).strip()

    name_extension = str(
        data.get("name_extension", "") or ""
    ).strip()

    birthdate_text = str(
        data.get("birthdate", "") or ""
    ).strip()

    address = str(
        data.get("address", "") or ""
    ).strip()

    email = str(
        data.get("email", "") or ""
    ).strip().lower()

    employee_id = str(
        data.get("employee_id", "") or ""
    ).strip()

    contact_number = str(
        data.get("contact_number", "") or ""
    ).strip()

    job_position = str(
        data.get("job_position", "") or ""
    ).strip()

    date_hired_text = str(
        data.get("date_hired", "") or ""
    ).strip()

    username = str(
        data.get("username", "") or ""
    ).strip()

    password = data.get("password", "") or ""
    confirm_password = (
        data.get("confirm_password", "") or ""
    )

    consent = data.get("consent")

    # ======================================
    # REQUIRED FIELDS
    # ======================================

    required_fields = [
        id_number,
        first_name,
        family_name,
        birthdate_text,
        address,
        email,
        employee_id,
        contact_number,
        job_position,
        date_hired_text,
        username,
        password,
        confirm_password,
    ]

    if not all(required_fields):
        return (
            False,
            "Please complete all required fields.",
        )

    if consent != "yes":
        return (
            False,
            "You must agree to the privacy notice.",
        )

    # ======================================
    # NAME VALIDATION
    # ======================================

    if not validate_name(first_name):
        return False, "Invalid first name."

    if middle_name and not validate_name(
        middle_name,
        required=False,
    ):
        return False, "Invalid middle name."

    if not validate_name(family_name):
        return False, "Invalid family name."

    # ======================================
    # DATE VALIDATION
    # ======================================

    try:
        birthdate = datetime.strptime(
            birthdate_text,
            "%Y-%m-%d",
        ).date()

        date_hired = datetime.strptime(
            date_hired_text,
            "%Y-%m-%d",
        ).date()

    except ValueError:
        return False, "Please enter valid dates."

    if not validate_birthdate(birthdate):
        return (
            False,
            "You must be at least 18 years old.",
        )

    if not validate_date_hired(date_hired):
        return (
            False,
            "Date hired cannot be in the future.",
        )

    age = calculate_age(birthdate)

    # ======================================
    # ACCOUNT VALIDATION
    # ======================================

    if not validate_email(email):
        return False, "Invalid email address."

    if len(email) > 100:
        return False, "Email address is too long."

    if not validate_username(username):
        return (
            False,
            "Username must be 6-20 characters "
            "and start with a letter.",
        )

    if not validate_password(password):
        return (
            False,
            "Password must be 8-64 characters.",
        )

    if password != confirm_password:
        return False, "Passwords do not match."

    # ======================================
    # SECURITY QUESTIONS
    # ======================================

    (
        questions_valid,
        questions_message,
        selected_questions,
        selected_answers,
        uses_new_questions,
    ) = extract_security_questions(data)

    if not questions_valid:
        return False, questions_message

    # ======================================
    # CONTACT VALIDATION
    # ======================================

    if (
        not contact_number.isdigit()
        or not 10 <= len(contact_number) <= 15
    ):
        return False, "Invalid contact number."

    if (
        len(id_number) > 20
        or len(employee_id) > 30
    ):
        return (
            False,
            "ID number or employee ID is too long.",
        )

    if len(address) > 1000:
        return False, "Address is too long."

    # ======================================
    # CHECK EXISTING ACCOUNTS
    # ======================================

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT id_number, email, employee_id, username
            FROM users
            WHERE id_number = %s
               OR email = %s
               OR employee_id = %s
               OR username = %s
            """,
            (
                id_number,
                email,
                employee_id,
                username,
            ),
        )

        existing_user = cursor.fetchone()

        if existing_user:

            if existing_user[0] == id_number:
                return (
                    False,
                    "ID number is already registered.",
                )

            if existing_user[1] == email:
                return (
                    False,
                    "Email is already registered.",
                )

            if existing_user[2] == employee_id:
                return (
                    False,
                    "Employee ID is already registered.",
                )

            return False, "Username is already taken."

    except Exception:
        logger.exception(
            "Registration duplicate check failed."
        )
        return (
            False,
            "Could not check existing accounts.",
        )

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

    # ======================================
    # PREPARE REGISTRATION DATA
    # ======================================

    registration_data = {
        "id_number": id_number,
        "first_name": first_name,
        "middle_name": middle_name,
        "family_name": family_name,
        "name_extension": name_extension,
        "birthdate": birthdate_text,
        "age": age,
        "address": address,
        "email": email,
        "employee_id": employee_id,
        "contact_number": contact_number,
        "job_position": job_position,
        "date_hired": date_hired_text,
        "username": username,
        "password": password,
        "confirm_password": confirm_password,
    }

    if uses_new_questions:

        for index in range(3):
            position = index + 1

            registration_data[
                f"security_question_{position}"
            ] = selected_questions[index]

            registration_data[
                f"security_answer_{position}"
            ] = selected_answers[index]

    else:

        # Preserve the existing registration
        # form until register.html is updated.

        for number, answer in zip(
            selected_questions,
            selected_answers,
        ):
            registration_data[
                f"answer_{number}"
            ] = answer

    # ======================================
    # SAVE PENDING REGISTRATION
    # ======================================

    pending_id = save_pending_registration(
        registration_data,
        email,
    )

    if not pending_id:
        return (
            False,
            "Could not save registration. "
            "Please try again.",
        )

    # ======================================
    # SEND EMAIL VERIFICATION OTP
    # ======================================

    success, message = issue_pending_otp(email)

    if not success:
        return False, message

    return (
        True,
        "Registration details saved. "
        "Please check your email "
        "for the verification code.",
    )


# ==========================================
# FINALIZE VERIFIED REGISTRATION
# ==========================================

def finalize_verified_registration(email):

    connection = None
    cursor = None

    try:
        email = email.strip().lower()

        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        # ==================================
        # LOCK PENDING REGISTRATION
        # ==================================

        cursor.execute(
            """
            SELECT
                pending_id,
                registration_data,
                verified_at
            FROM pending_registrations
            WHERE email = %s
            ORDER BY created_at DESC
            LIMIT 1
            FOR UPDATE
            """,
            (email,),
        )

        pending = cursor.fetchone()

        if not pending:
            connection.rollback()
            return (
                False,
                "No pending registration found.",
            )

        if pending["verified_at"] is None:
            connection.rollback()
            return (
                False,
                "Please verify your email first.",
            )

        data = json.loads(
            pending["registration_data"]
        )

        # ==================================
        # VALIDATE STORED QUESTIONS
        # ==================================

        selected_questions = data.get(
            "selected_questions",
            [2, 5, 7],
        )

        if not validate_question_numbers(
            selected_questions
        ):
            connection.rollback()
            return (
                False,
                "Invalid registered security questions.",
            )

        answers = []

        for number in selected_questions:

            answer_hash = data.get(
                f"answer_{number}_hash"
            )

            if not isinstance(answer_hash, str):
                connection.rollback()
                return (
                    False,
                    "Missing security answer.",
                )

            if not answer_hash:
                connection.rollback()
                return (
                    False,
                    "Missing security answer.",
                )

            answers.append(
                (
                    None,
                    number,
                    answer_hash,
                )
            )

        # ==================================
        # CHECK DUPLICATE ACCOUNT DETAILS
        # ==================================

        cursor.execute(
            """
            SELECT user_id
            FROM users
            WHERE id_number = %s
               OR email = %s
               OR employee_id = %s
               OR username = %s
            """,
            (
                data["id_number"],
                email,
                data["employee_id"],
                data["username"],
            ),
        )

        if cursor.fetchone():
            connection.rollback()

            return (
                False,
                "An account with these details "
                "already exists.",
            )

        # ==================================
        # DECODE ENCRYPTED ADDRESS
        # ==================================

        encrypted_address = (
            base64.b64decode(
                data["encrypted_address"],
                validate=True,
            )
        )

        # ==================================
        # CREATE VERIFIED USER ACCOUNT
        # ==================================

        cursor.execute(
            """
            INSERT INTO users (
                id_number,
                first_name,
                middle_name,
                family_name,
                name_extension,
                birthdate,
                age,
                address,
                email,
                employee_id,
                contact_number,
                job_position,
                date_hired,
                username,
                password_hash,
                consent_at,
                encrypted_address,
                is_verified
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s, '',
                %s, %s, %s, %s, %s, %s, %s,
                NOW(), %s, 1
            )
            """,
            (
                data["id_number"],
                data["first_name"],
                data["middle_name"] or None,
                data["family_name"],
                data["name_extension"] or None,
                data["birthdate"],
                data["age"],
                email,
                data["employee_id"],
                data["contact_number"],
                data["job_position"],
                data["date_hired"] or None,
                data["username"],
                data["password_hash"],
                encrypted_address,
            ),
        )

        user_id = cursor.lastrowid

        # ==================================
        # SAVE HASHED SECURITY ANSWERS
        # ==================================

        final_answers = [
            (
                user_id,
                number,
                answer_hash,
            )
            for _, number, answer_hash in answers
        ]

        cursor.executemany(
            """
            INSERT INTO security_answers (
                user_id,
                question_number,
                answer_hash
            )
            VALUES (%s, %s, %s)
            """,
            final_answers,
        )

        # ==================================
        # DELETE PENDING REGISTRATION
        # ==================================

        cursor.execute(
            """
            DELETE FROM pending_registrations
            WHERE pending_id = %s
            """,
            (pending["pending_id"],),
        )

        # The account and all three answers
        # are committed together.

        connection.commit()

        return (
            True,
            "Your GreenStock account "
            "has been created successfully.",
        )

    except Exception:
        logger.exception(
            "Final registration transaction failed."
        )

        if connection:
            connection.rollback()

        return (
            False,
            "Could not complete registration. "
            "Please try again.",
        )

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()
