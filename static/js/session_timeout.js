
"use strict";

// GreenStock IT 107 Session Timeout
// Frontend warning and automatic logout.
// The Flask backend remains responsible
// for enforcing the actual session timeout.

document.addEventListener("DOMContentLoaded", () => {
    const config = document.getElementById(
        "session-timeout-config"
    );

    const warning = document.getElementById(
        "session-warning"
    );

    const countdown = document.getElementById(
        "session-countdown"
    );

    const logoutForm = document.getElementById(
        "logout-form"
    );

    if (!config || !warning || !countdown || !logoutForm) {
        return;
    }

    const timeoutSeconds = Number(
        config.dataset.timeoutSeconds
    );

    if (
        !Number.isFinite(timeoutSeconds) ||
        timeoutSeconds <= 60
    ) {
        return;
    }

    // Set the initial activity time using the
    // most recent server-recorded activity.
    // Flask stores its timestamp in seconds.
    const serverActivitySeconds = Number(
        config.dataset.lastActivity
    );

    let lastActivity;

    if (
        Number.isFinite(serverActivitySeconds) &&
        serverActivitySeconds > 0
    ) {
        lastActivity = serverActivitySeconds * 1000;
    } else {
        lastActivity = Date.now();
    }

    const timeoutMilliseconds = timeoutSeconds * 1000;
    const warningMilliseconds = 60 * 1000;

    let logoutStarted = false;

    function checkSessionTimeout() {
        if (logoutStarted) {
            return;
        }

        const elapsed = Date.now() - lastActivity;
        const remaining = Math.max(
            0,
            timeoutMilliseconds - elapsed
        );

        if (remaining <= 0) {
            logoutStarted = true;

            warning.hidden = false;
            countdown.textContent =
                "Your session has expired. Logging out...";

            // Submit the existing logout form.
            // The hidden CSRF token is included.
            logoutForm.submit();
            return;
        }

        if (remaining <= warningMilliseconds) {
            warning.hidden = false;

            const seconds = Math.ceil(
                remaining / 1000
            );

            countdown.textContent =
                `Time remaining: ${seconds} seconds`;
        } else {
            warning.hidden = true;
        }
    }

    // Run immediately, then update the warning
    // every second.
    checkSessionTimeout();

    window.setInterval(
        checkSessionTimeout,
        1000
    );

    // Recheck immediately when the browser tab
    // becomes visible, because background tabs
    // may delay JavaScript timers.
    document.addEventListener(
        "visibilitychange",
        () => {
            if (!document.hidden) {
                checkSessionTimeout();
            }
        }
    );
});
