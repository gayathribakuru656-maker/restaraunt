function localDateString(date) {
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return `${year}-${month}-${day}`;
}

document.querySelectorAll("#booking-date").forEach((dateInput) => {
    dateInput.min = localDateString(new Date());
});

function updateAccountNavigation(user) {
    document.querySelectorAll("[data-auth-link]").forEach((link) => {
        link.hidden = Boolean(user);
    });
    document.querySelectorAll("[data-account-greeting]").forEach((greeting) => {
        greeting.hidden = !user;
        greeting.textContent = user ? `Hi, ${user.name}` : "";
    });
    document.querySelectorAll("[data-account-logout]").forEach((button) => {
        button.hidden = !user;
    });
}

async function loadAccountNavigation() {
    if (window.location.protocol === "file:") {
        return;
    }

    try {
        const response = await fetch("/api/auth/me");
        if (!response.ok) {
            throw new Error("Unable to check the signed-in account.");
        }
        const result = await response.json();
        updateAccountNavigation(result.user);
    } catch (error) {
        console.error("Unable to load account status:", error);
    }
}

loadAccountNavigation();

document.querySelectorAll("[data-account-logout]").forEach((button) => {
    button.addEventListener("click", async () => {
        button.disabled = true;
        try {
            const response = await fetch("/api/auth/logout", { method: "POST" });
            const result = await response.json();
            if (!response.ok) {
                throw new Error(result.error || "Unable to sign out.");
            }
            updateAccountNavigation(null);
            window.location.href = "signin.html";
        } catch (error) {
            console.error("Unable to sign out:", error);
            document.querySelectorAll("[data-account-greeting]").forEach((greeting) => {
                greeting.hidden = false;
                greeting.classList.add("is-error");
                greeting.textContent = "Unable to sign out. Please try again.";
            });
            button.disabled = false;
        }
    });
});

document.querySelectorAll("[data-api-form]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
        event.preventDefault();

        const status = form.querySelector(".form-status");
        const submitButton = form.querySelector('button[type="submit"]');
        const originalButtonText = submitButton.textContent;
        const formType = form.dataset.apiForm;
        const endpoints = {
            booking: "/api/bookings",
            message: "/api/messages",
            signup: "/api/auth/signup",
            login: "/api/auth/login"
        };
        const endpoint = endpoints[formType];

        if (formType === "signup") {
            const password = form.elements.password.value;
            const confirmation = form.elements.confirmPassword.value;
            if (password !== confirmation) {
                status.textContent = "Passwords do not match.";
                status.classList.add("is-error");
                form.elements.confirmPassword.focus();
                return;
            }
        }

        status.textContent = "";
        status.classList.remove("is-error");
        submitButton.disabled = true;
        submitButton.textContent = "Sending...";

        try {
            const response = await fetch(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(Object.fromEntries(
                    [...new FormData(form)].filter(([name]) => name !== "confirmPassword")
                ))
            });
            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.error || "We couldn't send your request. Please try again.");
            }

            status.textContent = result.message;
            if (formType === "signup" || formType === "login") {
                updateAccountNavigation(result.user);
                form.reset();
            } else {
                form.reset();
                form.querySelectorAll("#booking-date").forEach((dateInput) => {
                    dateInput.min = localDateString(new Date());
                });
            }
        } catch (error) {
            status.textContent = error instanceof TypeError
                ? "Unable to reach the restaurant server. Please try again in a moment."
                : error.message;
            status.classList.add("is-error");
        } finally {
            submitButton.disabled = false;
            submitButton.textContent = originalButtonText;
        }
    });
});
