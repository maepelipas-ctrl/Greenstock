
import os
import time
import json
import logging
import urllib.parse
import urllib.request

from dotenv import load_dotenv
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify,
)
from flask_wtf.csrf import CSRFProtect, CSRFError

from db import get_db_connection
from sales import (
    record_sale,
    get_sales_history,
    get_sales_summary,
)
from stock import (
    add_stock,
    get_stock_history,
    get_stock_summary,
)
from products import (
    add_product,
    get_all_products,
    search_products,
    update_product,
    delete_product,
)
from registration import (
    register_user,
    finalize_verified_registration,
)
from login import (
    authenticate_user,
    send_login_otp,
    complete_authenticated_login,
)
from otp import (
    verify_pending_otp,
    issue_pending_otp,
    verify_saved_otp,
)
from security_logger import log_security_event
from ip_security import (
    check_ip_block,
    record_login_attempt,
)
from password_recovery import (
    recovery_question_choices,
    verify_question_and_request_reset,
    verify_password_reset_otp,
)
from password_change import (
    change_account_password,
    get_min_password_length,
)
from admin_security import (
    is_verified_admin,
    get_admin_security_dashboard,
    normalize_event_filter,
)


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

load_dotenv()

app = Flask(__name__)

secret_key = os.getenv("FLASK_SECRET_KEY")

if not secret_key:
    raise RuntimeError(
        "FLASK_SECRET_KEY must be configured in .env"
    )

app.config["SECRET_KEY"] = secret_key
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("GREENSTOCK_HTTPS", "false").lower()
    == "true"
)

csrf = CSRFProtect(app)
logger = logging.getLogger(__name__)

RECAPTCHA_SITE_KEY = os.getenv(
    "RECAPTCHA_SITE_KEY", ""
).strip()

RECAPTCHA_SECRET_KEY = os.getenv(
    "RECAPTCHA_SECRET_KEY", ""
).strip()


# ==========================================
# SECURITY EVENT HELPERS
# ==========================================

def log_captcha_failure(username, purpose):
    try:
        saved = log_security_event(
            event_type="CAPTCHA_FAILED",
            username_typed=str(username or "")[:20],
            details={
                "purpose": purpose,
                "result": "FAILED",
            },
        )

        if not saved:
            logger.error(
                "CAPTCHA_FAILED audit was not saved"
            )

    except Exception:
        logger.exception("CAPTCHA audit failed")


# ==========================================
# CSRF REJECTION HANDLER
# ==========================================

@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    username = str(
        request.form.get("username", "") or ""
    )[:20]

    try:
        saved = log_security_event(
            event_type="CSRF_REJECTED",
            username_typed=username,
            details={
                "result": "REJECTED",
                "method": request.method,
                "endpoint": request.endpoint or "unknown",
                "reason": "CSRF_VALIDATION_FAILED",
            },
        )

        if not saved:
            logger.error(
                "CSRF_REJECTED security event not saved"
            )

    except Exception:
        logger.exception(
            "Failed to record CSRF rejection"
        )

    return (
        "Invalid or expired security token. "
        "Please refresh the page and try again.",
        400,
    )


# ==========================================
# SESSION SECURITY
# ==========================================

def get_idle_timeout_seconds():
    """
    Instructor requirement:
    15-minute idle session timeout.
    """
    return 15 * 60


@app.before_request
def enforce_session_timeout():

    if request.endpoint == "static":
        return None

    if not session.get("logged_in"):
        return None

    now = time.time()
    last_activity = session.get("last_activity")

    if last_activity is None:
        session.clear()
        flash(
            "Your session expired. Please log in again.",
            "error",
        )
        return redirect(url_for("login"))

    try:
        elapsed = now - float(last_activity)
    except (ValueError, TypeError):
        elapsed = get_idle_timeout_seconds()

    if elapsed >= get_idle_timeout_seconds():
        session.clear()
        flash(
            "Your session expired due to inactivity. "
            "Please log in again.",
            "error",
        )
        return redirect(url_for("login"))

    session["last_activity"] = now
    return None


# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def apply_security_headers(response):

    response.headers["X-Frame-Options"] = "DENY"
    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"
    response.headers[
        "Referrer-Policy"
    ] = "strict-origin-when-cross-origin"

    protected_endpoints = {
        "login",
        "register",
        "verify_login_otp",
        "verify_otp",
        "forgot_password",
        "change_password",
        "dashboard",
        "products_page",
        "stock_page",
        "sales_page",
        "edit_product_page",
        "delete_product_page",
        "resend_login_otp",
        "resend_otp",
        "logout",
        "admin_security_page",
        "admin_security_summary_api",
    }

    if (
        session.get("logged_in")
        or request.endpoint in protected_endpoints
    ):
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, private"
        )
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


# ==========================================
# IP SECURITY HELPERS
# ==========================================

def get_client_ip():
    return request.remote_addr


def ip_login_allowed():
    try:
        blocked, remaining = check_ip_block(
            get_client_ip()
        )

        if blocked:
            return (
                False,
                "Too many failed login attempts "
                "from this IP address. "
                f"Try again in {remaining} seconds.",
            )

        return True, ""

    except Exception:
        logger.exception(
            "IP security verification failed"
        )

        return (
            False,
            "Unable to verify login security. "
            "Please try again.",
        )


def record_failed_ip_login(username_typed):
    try:
        result = record_login_attempt(
            username=str(username_typed or "")[:20],
            ip_address=get_client_ip(),
            successful=False,
        )

        if result["blocked"]:
            return (
                False,
                "Too many failed login attempts "
                "from this IP address. "
                f"Try again in "
                f"{result['remaining_seconds']} seconds.",
            )

        return True, ""

    except Exception:
        logger.exception(
            "Failed to record IP login attempt"
        )

        return (
            False,
            "Unable to verify login security. "
            "Please try again.",
        )


def record_successful_ip_login(username):
    try:
        result = record_login_attempt(
            username=str(username or "")[:20],
            ip_address=get_client_ip(),
            successful=True,
        )
        return not result["blocked"]

    except Exception:
        logger.exception(
            "Failed to record successful IP login"
        )
        return False


# ==========================================
# GOOGLE RECAPTCHA SERVER VERIFICATION
# ==========================================

def verify_captcha_response():

    token = request.form.get(
        "g-recaptcha-response", ""
    ).strip()

    if not (
        RECAPTCHA_SITE_KEY
        and RECAPTCHA_SECRET_KEY
        and token
    ):
        return False

    payload = urllib.parse.urlencode({
        "secret": RECAPTCHA_SECRET_KEY,
        "response": token,
        "remoteip": get_client_ip() or "",
    }).encode("utf-8")

    try:
        captcha_request = urllib.request.Request(
            "https://www.google.com/recaptcha/api/siteverify",
            data=payload,
            method="POST",
        )

        with urllib.request.urlopen(
            captcha_request,
            timeout=8,
        ) as response:
            result = json.loads(
                response.read().decode("utf-8")
            )

        return result.get("success") is True

    except Exception:
        logger.exception(
            "Google reCAPTCHA verification failed"
        )
        return False


# ==========================================
# OTP FAILURE AUDIT
# ==========================================

def record_otp_failure(user_id, username, reason):

    saved = log_security_event(
        event_type="OTP_FAILED",
        username_typed=username,
        user_id=user_id,
        details={
            "otp_purpose": "LOGIN",
            "reason": reason,
            "result": "FAILED",
        },
    )

    if not saved:
        logger.error(
            "OTP_FAILED audit not saved for user_id=%s",
            user_id,
        )

    return saved


# ==========================================
# HOME
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================
# LOGIN WITH GOOGLE RECAPTCHA
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        # Check IP blocking before authentication.
        allowed, ip_message = ip_login_allowed()

        if not allowed:
            flash(ip_message, "error")
            return redirect(url_for("login"))

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if not verify_captcha_response():

            log_captcha_failure(username, "LOGIN")

            flash(
                "Please complete the CAPTCHA verification.",
                "error",
            )
            return redirect(url_for("login"))

        success, message, user = authenticate_user(
            username,
            password,
        )

        # ==================================
        # FAILED LOGIN INTEGRATION
        # ==================================

        if not success:

            # A normal incorrect password or
            # a newly activated lockout both
            # represent a failed password attempt.

            invalid_password = (
                message == "Invalid username or password."
            )

            newly_locked = (
                message.startswith(
                    "Account temporarily locked for "
                )
            )

            if invalid_password or newly_locked:

                # Keep the link visible after two
                # failed attempts. This session
                # counter is for display only.

                session["login_failed_count"] = min(
                    int(
                        session.get(
                            "login_failed_count", 0
                        )
                    ) + 1,
                    2,
                )

                # Record the failed login for
                # the rolling 10-minute IP limit.
                #
                # The triggering attempt must
                # be counted even when it also
                # activates an account lockout.

                ip_allowed, ip_message = (
                    record_failed_ip_login(username)
                )

                if not ip_allowed:
                    flash(ip_message, "error")
                    return redirect(url_for("login"))

            # IMPORTANT:
            # Preserve lockout messages.
            # Attempts during an existing
            # lockout are not counted again.

            flash(message, "error")
            return redirect(url_for("login"))

        # ==================================
        # VALID PASSWORD: SEND LOGIN OTP
        # ==================================

        otp_success, otp_message = send_login_otp(
            user["user_id"],
            user["email"],
        )

        if not otp_success:
            flash(otp_message, "error")
            return redirect(url_for("login"))

        session.clear()

        session["pending_login_user_id"] = (
            user["user_id"]
        )
        session["pending_login_email"] = (
            user["email"]
        )
        session["pending_login_username"] = (
            user["username"]
        )

        flash(
            "Login code sent to your registered email.",
            "success",
        )

        return redirect(
            url_for("verify_login_otp")
        )

    # ======================================
    # GET: DISPLAY LOGIN PAGE
    # ======================================

    return render_template(
        "login.html",
        recaptcha_site_key=RECAPTCHA_SITE_KEY,
        show_forgot_password=(
            int(
                session.get(
                    "login_failed_count", 0
                )
            ) >= 2
        ),
    )


# ==========================================
# LOGIN OTP VERIFICATION
# ==========================================

@app.route(
    "/verify-login-otp",
    methods=["GET", "POST"],
)
def verify_login_otp():

    user_id = session.get("pending_login_user_id")

    if not user_id:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    allowed, ip_message = ip_login_allowed()

    if not allowed:
        session.clear()
        flash(ip_message, "error")
        return redirect(url_for("login"))

    if request.method == "POST":

        entered_otp = request.form.get(
            "otp", ""
        ).strip()

        username = session.get(
            "pending_login_username"
        )

        if (
            len(entered_otp) != 6
            or not entered_otp.isascii()
            or not entered_otp.isdigit()
        ):
            record_otp_failure(
                user_id=user_id,
                username=username,
                reason="Invalid OTP format",
            )

            flash(
                "Please enter a valid 6-digit code.",
                "error",
            )
            return redirect(
                url_for("verify_login_otp")
            )

        success, message = verify_saved_otp(
            user_id,
            entered_otp,
            "LOGIN",
        )

        if not success:
            record_otp_failure(
                user_id=user_id,
                username=username,
                reason="OTP verification rejected",
            )

            flash(message, "error")
            return redirect(
                url_for("verify_login_otp")
            )

        if not complete_authenticated_login(user_id):
            session.clear()

            flash(
                "Unable to complete login. "
                "Please try again.",
                "error",
            )

            return redirect(url_for("login"))

        email = session.get(
            "pending_login_email"
        )

        username = session.get(
            "pending_login_username"
        )

        if not record_successful_ip_login(username):
            session.clear()

            flash(
                "Unable to complete secure login. "
                "Please try again.",
                "error",
            )

            return redirect(url_for("login"))

        event_saved = log_security_event(
            event_type="LOGIN_SUCCESS",
            username_typed=username,
            user_id=user_id,
            details={
                "authentication_method": (
                    "PASSWORD_AND_EMAIL_OTP"
                ),
                "result": "SUCCESS",
            },
        )

        if not event_saved:
            session.clear()

            logger.error(
                "LOGIN_SUCCESS audit failed for user_id=%s",
                user_id,
            )

            flash(
                "Unable to complete secure login. "
                "Please try again.",
                "error",
            )

            return redirect(url_for("login"))

        session.clear()

        session["user_id"] = user_id
        session["user_email"] = email
        session["username"] = username
        session["logged_in"] = True
        session["last_activity"] = time.time()

        flash("Login successful!", "success")

        return redirect(url_for("dashboard"))

    return render_template("verify_login_otp.html")


# ==========================================
# RESEND LOGIN OTP
# ==========================================

@app.route(
    "/resend-login-otp",
    methods=["POST"],
)
def resend_login_otp():

    user_id = session.get(
        "pending_login_user_id"
    )

    email = session.get(
        "pending_login_email"
    )

    if not user_id or not email:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    allowed, ip_message = ip_login_allowed()

    if not allowed:
        session.clear()
        flash(ip_message, "error")
        return redirect(url_for("login"))

    success, message = send_login_otp(
        user_id,
        email,
    )

    flash(
        message,
        "success" if success else "error",
    )

    return redirect(
        url_for("verify_login_otp")
    )


# ==========================================
# REGISTRATION WITH GOOGLE RECAPTCHA
# ==========================================

@app.route(
    "/register",
    methods=["GET", "POST"],
)
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        if not verify_captcha_response():
            log_captcha_failure(
                username,
                "REGISTRATION",
            )

            flash(
                "Please complete the CAPTCHA verification.",
                "error",
            )

            return redirect(url_for("register"))

        success, message = register_user(
            request.form
        )

        if success:

            session["pending_email"] = (
                request.form.get(
                    "email", ""
                ).strip().lower()
            )

            flash(message, "success")
            return redirect(url_for("verify_otp"))

        flash(message, "error")

    return render_template(
        "register.html",
        recaptcha_site_key=RECAPTCHA_SITE_KEY,
    )


# ==========================================
# REGISTRATION OTP VERIFICATION
# ==========================================

@app.route(
    "/verify-otp",
    methods=["GET", "POST"],
)
def verify_otp():

    email = session.get("pending_email")

    if not email:
        flash("Please register first.", "error")
        return redirect(url_for("register"))

    if request.method == "POST":

        entered_otp = request.form.get(
            "otp", ""
        ).strip()

        if (
            not entered_otp.isascii()
            or not entered_otp.isdigit()
            or len(entered_otp) != 6
        ):
            flash(
                "Please enter a valid 6-digit code.",
                "error",
            )
            return redirect(url_for("verify_otp"))

        success, message = verify_pending_otp(
            email,
            entered_otp,
        )

        if not success:
            flash(message, "error")
            return redirect(url_for("verify_otp"))

        account_created, creation_message = (
            finalize_verified_registration(email)
        )

        if not account_created:
            flash(creation_message, "error")
            return redirect(url_for("verify_otp"))

        session.pop("pending_email", None)

        flash(creation_message, "success")
        return redirect(url_for("login"))

    return render_template(
        "verify_otp.html",
        email=email,
    )


# ==========================================
# RESEND REGISTRATION OTP
# ==========================================

@app.route(
    "/resend-otp",
    methods=["POST"],
)
def resend_otp():

    email = session.get("pending_email")

    if not email:
        flash("Please register first.", "error")
        return redirect(url_for("register"))

    success, message = issue_pending_otp(email)

    flash(
        message,
        "success" if success else "error",
    )

    return redirect(url_for("verify_otp"))


# ==========================================
# PASSWORD RECOVERY CONFIGURATION
# ==========================================

RECOVERY_TIMEOUT_SECONDS = 15 * 60
RESET_AUTHORIZATION_SECONDS = 5 * 60


# ==========================================
# PASSWORD RECOVERY SESSION HELPERS
# ==========================================

def clear_recovery_session():

    recovery_keys = (
        "recovery_username",
        "recovery_stage",
        "recovery_started_at",
        "recovery_user_id",
        "recovery_reset_authorized_at",
    )

    for key in recovery_keys:
        session.pop(key, None)


def recovery_session_valid():

    started_at = session.get(
        "recovery_started_at"
    )

    try:
        elapsed = time.time() - float(started_at)

        return (
            0 <= elapsed < RECOVERY_TIMEOUT_SECONDS
        )

    except (TypeError, ValueError):
        return False


def reset_authorization_valid():

    user_id = session.get("recovery_user_id")

    authorized_at = session.get(
        "recovery_reset_authorized_at"
    )

    if (
        isinstance(user_id, bool)
        or not isinstance(user_id, int)
        or user_id <= 0
    ):
        return False

    if not recovery_session_valid():
        return False

    try:
        elapsed = time.time() - float(
            authorized_at
        )

        return (
            0 <= elapsed < RESET_AUTHORIZATION_SECONDS
        )

    except (TypeError, ValueError):
        return False


# ==========================================
# PASSWORD RECOVERY CAPTCHA
# ==========================================

def verify_recovery_captcha():
    return verify_captcha_response()


# ==========================================
# RENDER PASSWORD RECOVERY PAGE
# ==========================================

def render_recovery_page():

    stage = session.get(
        "recovery_stage", "identify"
    )

    if stage not in (
        "identify",
        "question",
        "otp",
    ):
        stage = "identify"

    return render_template(
        "forgot_password.html",
        stage=stage,
        questions=recovery_question_choices(),
        recaptcha_site_key=RECAPTCHA_SITE_KEY,
    )


# ==========================================
# FORGOT PASSWORD
# ==========================================

@app.route(
    "/forgot-password",
    methods=["GET", "POST"],
)
def forgot_password():

    if (
        session.get("recovery_stage")
        and not recovery_session_valid()
    ):
        clear_recovery_session()

    if reset_authorization_valid():
        return redirect(url_for("change_password"))

    if session.get(
        "recovery_reset_authorized_at"
    ):
        clear_recovery_session()

    if request.method == "GET":
        return render_recovery_page()

    submitted_stage = request.form.get(
        "stage", ""
    ).strip()

    current_stage = session.get(
        "recovery_stage", "identify"
    )

    if submitted_stage != current_stage:
        clear_recovery_session()

        flash(
            "Invalid recovery step. "
            "Please start again.",
            "error",
        )

        return redirect(
            url_for("forgot_password")
        )

    # ======================================
    # STEP 1: USERNAME AND CAPTCHA
    # ======================================

    if current_stage == "identify":

        username = request.form.get(
            "username", ""
        ).strip()

        if not verify_recovery_captcha():

            log_captcha_failure(
                username,
                "PASSWORD_RECOVERY",
            )

            flash(
                "Please complete the CAPTCHA verification.",
                "error",
            )

            return redirect(
                url_for("forgot_password")
            )

        if not username:
            flash(
                "Please enter your username.",
                "error",
            )
            return redirect(
                url_for("forgot_password")
            )

        clear_recovery_session()

        session["recovery_username"] = username
        session["recovery_stage"] = "question"
        session["recovery_started_at"] = time.time()

        return redirect(
            url_for("forgot_password")
        )

    # ======================================
    # STEP 2: SECURITY QUESTION
    # ======================================

    if current_stage == "question":

        username = session.get(
            "recovery_username", ""
        )

        if not username:
            clear_recovery_session()

            return redirect(
                url_for("forgot_password")
            )

        question_number = request.form.get(
            "question_number", ""
        )

        answer = request.form.get(
            "answer", ""
        )

        repeated_answer = request.form.get(
            "reentered_answer", ""
        )

        success, message, user_id = (
            verify_question_and_request_reset(
                username,
                question_number,
                answer,
                repeated_answer,
            )
        )

        if not success:
            flash(message, "error")
            return redirect(
                url_for("forgot_password")
            )

        session["recovery_user_id"] = int(user_id)
        session["recovery_stage"] = "otp"

        flash(
            "A password reset code was sent to your email.",
            "success",
        )

        return redirect(
            url_for("forgot_password")
        )

    # ======================================
    # STEP 3: RESET OTP
    # ======================================

    if current_stage == "otp":

        user_id = session.get(
            "recovery_user_id"
        )

        if (
            isinstance(user_id, bool)
            or not isinstance(user_id, int)
            or user_id <= 0
        ):
            clear_recovery_session()

            flash(
                "Invalid recovery session.",
                "error",
            )

            return redirect(
                url_for("forgot_password")
            )

        entered_otp = request.form.get(
            "otp", ""
        ).strip()

        success, message = (
            verify_password_reset_otp(
                user_id,
                entered_otp,
            )
        )

        if not success:
            flash(message, "error")
            return redirect(
                url_for("forgot_password")
            )

        session.pop("recovery_stage", None)

        session[
            "recovery_reset_authorized_at"
        ] = time.time()

        flash(
            "Reset OTP verified successfully.",
            "success",
        )

        return redirect(
            url_for("change_password")
        )

    clear_recovery_session()

    return redirect(url_for("forgot_password"))


# ==========================================
# CHANGE PASSWORD
# ==========================================

@app.route(
    "/change-password",
    methods=["GET", "POST"],
)
def change_password():

    if not reset_authorization_valid():

        clear_recovery_session()

        flash(
            "Please complete password recovery first.",
            "error",
        )

        return redirect(
            url_for("forgot_password")
        )

    if request.method == "GET":

        return render_template(
            "change_password.html",
            min_password_length=(
                get_min_password_length()
            ),
        )

    new_password = request.form.get(
        "password", ""
    )

    confirm_password = request.form.get(
        "confirm_password", ""
    )

    user_id = session.get("recovery_user_id")

    success, message = change_account_password(
        user_id,
        new_password,
        confirm_password,
    )

    if not success:
        flash(message, "error")

        return redirect(
            url_for("change_password")
        )

    clear_recovery_session()
    session.clear()

    flash(
        "Successfully Change Password. "
        "Please log in using your new password.",
        "success",
    )

    return redirect(url_for("login"))


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    connection = None
    cursor = None

    # Administrator navigation remains
    # visible only to a verified admin.

    admin_access = is_verified_admin(
        session.get("user_id")
    )

    try:
        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            "SELECT COUNT(*) AS total FROM products"
        )
        total_products = cursor.fetchone()["total"]

        cursor.execute(
            "SELECT COUNT(*) AS total FROM categories"
        )
        total_categories = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COALESCE(SUM(quantity), 0) AS total
            FROM products
            """
        )
        total_stock = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM products
            WHERE quantity <= low_stock_level
            """
        )
        low_stock = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COALESCE(SUM(total_amount), 0) AS total
            FROM sales
            """
        )
        total_sales = cursor.fetchone()["total"]

        return render_template(
            "dashboard.html",
            total_products=total_products,
            total_categories=total_categories,
            total_stock=total_stock,
            low_stock=low_stock,
            total_sales=total_sales,
            is_admin=admin_access,
        )

    except Exception:
        logger.exception("Dashboard query failed")

        flash(
            "Unable to load dashboard information.",
            "error",
        )

        return render_template(
            "dashboard.html",
            total_products=0,
            total_categories=0,
            total_stock=0,
            low_stock=0,
            total_sales=0,
            is_admin=admin_access,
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
# PRODUCT MANAGEMENT
# ==========================================

@app.route(
    "/products",
    methods=["GET", "POST"],
)
def products_page():

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":

        success, message = add_product(
            category_id=(
                request.form.get("category_id") or None
            ),
            product_name=request.form.get(
                "product_name", ""
            ),
            description=request.form.get(
                "description", ""
            ),
            price=request.form.get(
                "price", ""
            ),
            quantity=request.form.get(
                "quantity", ""
            ),
            low_stock_level=request.form.get(
                "low_stock_level", "5"
            ),
        )

        flash(
            message,
            "success" if success else "error",
        )

        return redirect(
            url_for("products_page")
        )

    keyword = request.args.get(
        "search", ""
    ).strip()

    if len(keyword) > 100:
        flash(
            "Search text is too long.",
            "error",
        )
        return redirect(
            url_for("products_page")
        )

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT category_id, category_name
            FROM categories
            ORDER BY category_name
            """
        )

        categories = cursor.fetchall()

        if keyword:
            products = search_products(keyword)
        else:
            products = get_all_products()

        return render_template(
            "products.html",
            categories=categories,
            products=products,
            search_keyword=keyword,
        )

    except Exception:
        logger.exception(
            "Product page query failed"
        )

        flash(
            "Unable to load product information.",
            "error",
        )

        return redirect(
            url_for("dashboard")
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ==========================================
# EDIT PRODUCT
# ==========================================

@app.route(
    "/products/<int:product_id>/edit",
    methods=["POST"],
)
def edit_product_page(product_id):

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    success, message = update_product(
        product_id=product_id,
        category_id=(
            request.form.get("category_id") or None
        ),
        product_name=request.form.get(
            "product_name", ""
        ),
        description=request.form.get(
            "description", ""
        ),
        price=request.form.get(
            "price", ""
        ),
        quantity=request.form.get(
            "quantity", ""
        ),
        low_stock_level=request.form.get(
            "low_stock_level", "5"
        ),
    )

    flash(
        message,
        "success" if success else "error",
    )

    return redirect(
        url_for("products_page")
    )


# ==========================================
# DELETE PRODUCT
# ==========================================

@app.route(
    "/products/<int:product_id>/delete",
    methods=["POST"],
)
def delete_product_page(product_id):

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    success, message = delete_product(
        product_id
    )

    flash(
        message,
        "success" if success else "error",
    )

    return redirect(
        url_for("products_page")
    )


# ==========================================
# STOCK MANAGEMENT
# ==========================================

@app.route(
    "/stock",
    methods=["GET", "POST"],
)
def stock_page():

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":

        product_id = request.form.get(
            "product_id", ""
        )

        quantity = request.form.get(
            "quantity", ""
        )

        notes = request.form.get(
            "notes", ""
        )

        user_id = session.get("user_id")

        if not user_id:
            session.clear()

            flash(
                "Your session is invalid. "
                "Please log in again.",
                "error",
            )

            return redirect(url_for("login"))

        success, message = add_stock(
            product_id=product_id,
            user_id=user_id,
            quantity=quantity,
            notes=notes,
        )

        flash(
            message,
            "success" if success else "error",
        )

        return redirect(
            url_for("stock_page")
        )

    try:
        products = get_all_products()
        history = get_stock_history(limit=50)
        summary = get_stock_summary()

        return render_template(
            "stock.html",
            products=products,
            stock_history=history,
            stock_summary=summary,
        )

    except Exception:
        logger.exception(
            "Stock page loading failed"
        )

        flash(
            "Unable to load stock management.",
            "error",
        )

        return redirect(url_for("dashboard"))


# ==========================================
# SALES MANAGEMENT
# ==========================================

@app.route(
    "/sales",
    methods=["GET", "POST"],
)
def sales_page():

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":

        user_id = session.get("user_id")

        if not user_id:
            session.clear()

            flash(
                "Your session is invalid. "
                "Please log in again.",
                "error",
            )

            return redirect(url_for("login"))

        product_id = request.form.get(
            "product_id", ""
        )

        quantity = request.form.get(
            "quantity", ""
        )

        success, message = record_sale(
            product_id=product_id,
            user_id=user_id,
            quantity=quantity,
        )

        flash(
            message,
            "success" if success else "error",
        )

        return redirect(
            url_for("sales_page")
        )

    try:
        products = get_all_products()
        history = get_sales_history(limit=50)
        summary = get_sales_summary()

        return render_template(
            "sales.html",
            products=products,
            sales_history=history,
            sales_summary=summary,
        )

    except Exception:
        logger.exception(
            "Sales Management page failed to load"
        )

        flash(
            "Unable to load Sales Management.",
            "error",
        )

        return redirect(url_for("dashboard"))


# ==========================================
# ADMIN SECURITY MONITORING
# ==========================================

@app.route(
    "/admin/security",
    methods=["GET"],
)
def admin_security_page():

    if not session.get("logged_in"):
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    user_id = session.get("user_id")

    if not is_verified_admin(user_id):

        log_security_event(
            event_type="ADMIN_ACCESS_DENIED",
            username_typed=session.get(
                "username", ""
            ),
            user_id=None,
            details={
                "resource": "ADMIN_SECURITY_DASHBOARD",
                "result": "DENIED",
                "claimed_user_id": str(user_id)[:40],
            },
        )

        return (
            "Administrator access denied.",
            403,
        )

    try:
        options = admin_security_request_filters()
    except ValueError:
        return (
            "Invalid security activity filter.",
            400,
        )

    success, message, dashboard_data = (
        get_admin_security_dashboard(
            user_id=user_id,
            **options,
        )
    )

    if not success or dashboard_data is None:
        logger.error(
            "Admin dashboard query failed: %s",
            message,
        )

        return (
            "Security monitoring is "
            "temporarily unavailable.",
            503,
        )

    log_security_event(
        event_type="ADMIN_VIEWED_DASHBOARD",
        username_typed=session.get(
            "username", ""
        ),
        user_id=user_id,
        details={
            "resource": "ADMIN_SECURITY_DASHBOARD",
            "event_filter": (
                dashboard_data["event_filter"]
                or "ALL"
            ),
            "result": "SUCCESS",
        },
    )

    return render_template(
        "admin_security.html",
        dashboard=dashboard_data,
    )


# ==========================================
# ADMIN SECURITY FILTER VALIDATION
# ==========================================

def admin_security_request_filters():

    from admin_security import (
        normalize_date_filter,
        normalize_text_filter,
        normalize_limit,
    )

    event_type = request.args.get(
        "event_type", "ALL"
    )

    date_from = request.args.get(
        "date_from", ""
    )

    date_to = request.args.get(
        "date_to", ""
    )

    username = request.args.get(
        "username", ""
    )

    ip_address = request.args.get(
        "ip_address", ""
    )

    limit = request.args.get(
        "limit", "50"
    )

    normalize_event_filter(event_type)

    start_date = normalize_date_filter(
        date_from,
        "start date",
    )

    end_date = normalize_date_filter(
        date_to,
        "end date",
    )

    if (
        start_date
        and end_date
        and start_date > end_date
    ):
        raise ValueError(
            "Invalid date range"
        )

    normalize_text_filter(
        username,
        "username",
    )

    normalize_text_filter(
        ip_address,
        "IP address",
    )

    return {
        "event_type": event_type,
        "date_from": date_from,
        "date_to": date_to,
        "username": username,
        "ip_address": ip_address,
        "limit": normalize_limit(limit),
    }


# ==========================================
# ADMIN SECURITY SUMMARY API
# ==========================================

@app.route(
    "/api/admin/security-summary",
    methods=["GET"],
)
def admin_security_summary_api():

    if not session.get("logged_in"):
        return jsonify({
            "error": "Authentication required."
        }), 401

    user_id = session.get("user_id")

    if not is_verified_admin(user_id):

        log_security_event(
            event_type="ADMIN_ACCESS_DENIED",
            username_typed=session.get(
                "username", ""
            ),
            user_id=None,
            details={
                "resource": "ADMIN_SECURITY_SUMMARY_API",
                "result": "DENIED",
                "claimed_user_id": str(user_id)[:40],
            },
        )

        return jsonify({
            "error": "Administrator access denied."
        }), 403

    try:
        options = admin_security_request_filters()
    except ValueError:
        return jsonify({
            "error": "Invalid filter."
        }), 400

    success, message, data = (
        get_admin_security_dashboard(
            user_id=user_id,
            **options,
        )
    )

    if not success or data is None:
        return jsonify({
            "error": "Security monitoring unavailable."
        }), 503

    return jsonify({
        "today_summary": data["today_summary"],
        "statistics": data["statistics"],
        "users": data["users"],
        "failed_logins_per_hour": (
            data["failed_logins_per_hour"]
        ),
        "top_failing_ips": data["top_failing_ips"],
        "events": data["events"],
        "flags": data["flags"],
        "filters": data["filters"],
    })


# ==========================================
# LOGOUT
# ==========================================

@app.route(
    "/logout",
    methods=["POST"],
)
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success",
    )

    return redirect(url_for("login"))


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(
        debug=False,
        host="localhost",
        port=5000,
    )
