
"use strict";

/*
 * GreenStock - Password Strength Validation
 *
 * IT 107 - Change Password
 *
 * Client-side validation only.
 * All rules must also be enforced by Flask.
 */

document.addEventListener("DOMContentLoaded", function () {

    const form = document.getElementById(
        "change-password-form"
    );

    if (!form) {
        return;
    }

    const passwordInput = document.getElementById(
        "password"
    );

    const confirmInput = document.getElementById(
        "confirm_password"
    );

    const strengthDisplay = document.getElementById(
        "password-strength"
    );

    const matchDisplay = document.getElementById(
        "password-match"
    );

    const showPasswords = document.getElementById(
        "show-passwords"
    );

    const submitButton = document.getElementById(
        "change-password-button"
    );

    if (
        !passwordInput ||
        !confirmInput ||
        !strengthDisplay ||
        !matchDisplay ||
        !showPasswords ||
        !submitButton
    ) {
        return;
    }

    const minimumLength = Number(
        passwordInput.getAttribute("minlength") || 9
    );

    const maximumLength = 64;

    // =====================================
    // PASSWORD STRENGTH
    // =====================================

    function getPasswordStrength(password) {

        if (!password) {
            return "Not entered";
        }

        const lengthValid =
            password.length >= minimumLength &&
            password.length <= maximumLength;

        const hasUppercase = /[A-Z]/.test(password);
        const hasLowercase = /[a-z]/.test(password);
        const hasNumber = /[0-9]/.test(password);
        const hasSymbol = /[^A-Za-z0-9]/.test(password);

        if (!lengthValid) {
            return "Weak";
        }

        const requirementsMet = [
            hasUppercase,
            hasLowercase,
            hasNumber,
            hasSymbol
        ].filter(Boolean).length;

        if (requirementsMet === 4) {
            return "Strong";
        }

        if (requirementsMet >= 3) {
            return "Medium";
        }

        return "Weak";
    }

    // =====================================
    // VALIDATE FORM
    // =====================================

    function validatePasswordForm() {

        const password = passwordInput.value;
        const confirmation = confirmInput.value;

        const strength = getPasswordStrength(password);

        strengthDisplay.textContent =
            "Password Strength: " + strength;

        strengthDisplay.style.color = "";

        if (strength === "Weak") {
            strengthDisplay.style.color = "#c62828";
        }

        if (strength === "Medium") {
            strengthDisplay.style.color = "#b36b00";
        }

        if (strength === "Strong") {
            strengthDisplay.style.color = "#2e7d32";
        }

        // =================================
        // PASSWORD CONFIRMATION
        // =================================

        let passwordsMatch = false;

        if (!confirmation) {

            matchDisplay.textContent = "";

        } else if (password === confirmation) {

            passwordsMatch = true;

            matchDisplay.textContent =
                "Passwords match.";

            matchDisplay.style.color = "#2e7d32";

        } else {

            matchDisplay.textContent =
                "Passwords do not match.";

            matchDisplay.style.color = "#c62828";
        }

        // =================================
        // BUTTON STATE
        // =================================

        const validLength =
            password.length >= minimumLength &&
            password.length <= maximumLength;

        const validStrength =
            strength === "Medium" ||
            strength === "Strong";

        const formValid =
            validLength &&
            validStrength &&
            passwordsMatch;

        submitButton.disabled = !formValid;

        return formValid;
    }

    // =====================================
    // LIVE VALIDATION EVENTS
    // =====================================

    passwordInput.addEventListener(
        "input",
        validatePasswordForm
    );

    confirmInput.addEventListener(
        "input",
        validatePasswordForm
    );

    // =====================================
    // SHOW / HIDE PASSWORDS
    // =====================================

    showPasswords.addEventListener(
        "change",
        function () {

            const inputType =
                showPasswords.checked
                    ? "text"
                    : "password";

            passwordInput.type = inputType;
            confirmInput.type = inputType;
        }
    );

    // =====================================
    // FORM SUBMISSION
    // =====================================

    form.addEventListener(
        "submit",
        function (event) {

            if (!validatePasswordForm()) {
                event.preventDefault();
            }
        }
    );

    // =====================================
    // INITIAL VALIDATION
    // =====================================

    validatePasswordForm();

});
