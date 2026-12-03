
import re
from datetime import date


# ==========================================
# GREENSTOCK UNIFORM SECURITY SETTINGS
# IT 107 - UPDATED INSTRUCTOR REQUIREMENTS
# ==========================================

MIN_USERNAME_LENGTH = 6
MAX_USERNAME_LENGTH = 20

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64

MAX_NAME_LENGTH = 50


# ==========================================
# NAME VALIDATION
# ==========================================

def validate_name(name, required=True):
    """
    Validate first, middle, and family names.
    Maximum length of each name field = 50.
    """

    if not isinstance(name, str):
        return False

    name = name.strip()

    if not name:
        return not required

    if len(name) < 2 or len(name) > MAX_NAME_LENGTH:
        return False

    if not re.fullmatch(
        r"[A-Za-z]+(?: [A-Za-z]+)*",
        name
    ):
        return False

    if name.isupper():
        return False

    if re.search(
        r"(.)\1\1",
        name,
        re.IGNORECASE
    ):
        return False

    return True


# ==========================================
# AGE CALCULATION
# ==========================================

def calculate_age(birthdate):
    today = date.today()

    return today.year - birthdate.year - (
        (today.month, today.day)
        <
        (birthdate.month, birthdate.day)
    )


# ==========================================
# BIRTHDATE VALIDATION
# ==========================================

def validate_birthdate(birthdate):

    if not isinstance(birthdate, date):
        return False

    today = date.today()

    if birthdate >= today:
        return False

    age = calculate_age(birthdate)

    return age >= 18


# ==========================================
# USERNAME VALIDATION
# ==========================================

def validate_username(username):
    """
    Minimum = 6 characters
    Maximum = 20 characters

    - Starts with a letter
    - Letters and numbers only
    """

    if not isinstance(username, str):
        return False

    if not (
        MIN_USERNAME_LENGTH
        <= len(username)
        <= MAX_USERNAME_LENGTH
    ):
        return False

    return bool(
        re.fullmatch(
            r"[A-Za-z][A-Za-z0-9]{5,19}",
            username
        )
    )


# ==========================================
# PASSWORD STRENGTH EVALUATION
# IT 107 - SECTION 4.9 AND SECTION 11
# ==========================================

COMMON_PASSWORDS = {
    "password",
    "password123",
    "12345678",
    "123456789",
    "qwerty123",
    "admin123",
    "admin1234",
    "letmein123",
    "welcome123",
}


def get_password_strength(password):
    """
    Return:
        Weak
        Medium
        Strong

    Weak:
        - Invalid length
        - Contains whitespace
        - Common password
        - Missing uppercase, lowercase, or digit

    Medium:
        - 8 to 64 characters
        - Uppercase and lowercase letters
        - At least one digit

    Strong:
        - At least 12 characters
        - Uppercase and lowercase letters
        - At least one digit
        - At least one special character
    """

    if not isinstance(password, str):
        return "Weak"

    if not (
        MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        return "Weak"

    if any(char.isspace() for char in password):
        return "Weak"

    lowered = password.lower()

    if lowered in COMMON_PASSWORDS:
        return "Weak"

    # Reject obvious password-based combinations.
    if "password" in lowered:
        return "Weak"

    has_uppercase = bool(
        re.search(r"[A-Z]", password)
    )

    has_lowercase = bool(
        re.search(r"[a-z]", password)
    )

    has_number = bool(
        re.search(r"[0-9]", password)
    )

    has_special = bool(
        re.search(r"[^A-Za-z0-9\s]", password)
    )

    if not (
        has_uppercase
        and has_lowercase
        and has_number
    ):
        return "Weak"

    if (
        len(password) >= 12
        and has_special
    ):
        return "Strong"

    return "Medium"


# ==========================================
# PASSWORD VALIDATION
# ==========================================

def validate_password(password):
    """
    Weak passwords are rejected.

    Medium and Strong passwords are accepted.

    Used for registration and password changes.
    """

    strength = get_password_strength(password)

    return strength in ("Medium", "Strong")


# ==========================================
# SECURITY ANSWER VALIDATION
# ==========================================

def validate_security_answer(answer):

    if not isinstance(answer, str):
        return False

    answer = answer.strip()

    if not 2 <= len(answer) <= 50:
        return False

    if not re.fullmatch(
        r"[A-Za-z]+(?: [A-Za-z]+)*",
        answer
    ):
        return False

    return True


# ==========================================
# EMAIL VALIDATION
# ==========================================

def validate_email(email):

    if not isinstance(email, str):
        return False

    email = email.strip().lower()

    return bool(
        re.fullmatch(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            email
        )
    )


# ==========================================
# DATE HIRED VALIDATION
# ==========================================

def validate_date_hired(date_hired):

    if date_hired is None:
        return True

    if not isinstance(date_hired, date):
        return False

    return date_hired <= date.today()
