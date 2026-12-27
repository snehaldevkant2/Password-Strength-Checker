const passwordInput = document.getElementById("password");
const toggleButton = document.getElementById("toggle-password");
const analyzeButton = document.getElementById("analyze-button");
const clearButton = document.getElementById("clear-button");
const generateButton = document.getElementById("generate-button");
const results = document.getElementById("results");
const errorMessage = document.getElementById("error-message");
const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 25;
const PASSWORD_HISTORY_KEY = "password-checker-history";
const SESSION_KEY = "password-checker-session";

if (localStorage.getItem("password-checker-theme") === "dark") {
    document.body.classList.add("dark-theme");
}

if (localStorage.getItem("password-checker-enable-generator") === "false"
    && generateButton) {
    generateButton.hidden = true;
}

function getSessionId() {
    let sessionId = localStorage.getItem(SESSION_KEY);
    if (!sessionId) {
        sessionId = crypto.randomUUID
            ? crypto.randomUUID()
            : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
        localStorage.setItem(SESSION_KEY, sessionId);
    }
    return sessionId;
}

async function sha256(value) {
    const data = new TextEncoder().encode(value);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest))
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");
}

function getPasswordHistory() {
    try {
        const history = JSON.parse(localStorage.getItem(PASSWORD_HISTORY_KEY));
        return Array.isArray(history) ? history.slice(0, 3) : [];
    } catch {
        return [];
    }
}

function rememberPassword(passwordHash) {
    const history = getPasswordHistory()
        .filter(hash => hash !== passwordHash);
    localStorage.setItem(
        PASSWORD_HISTORY_KEY,
        JSON.stringify([passwordHash, ...history].slice(0, 3))
    );
}

function setError(message) {
    errorMessage.textContent = message;
    errorMessage.classList.toggle("d-none", !message);
    errorMessage.className = message ? "text-danger mt-3 mb-0" : "d-none";
}

function setWarning(message) {
    errorMessage.textContent = message;
    errorMessage.classList.toggle("d-none", !message);
    errorMessage.className = message ? "text-warning mt-3 mb-0" : "d-none";
}

function yesOrNo(value) {
    return value ? "Yes" : "No";
}

async function analyzePassword() {
    const password = passwordInput.value;
    setError("");

    if (!password) {
        results.classList.add("d-none");
        setError("Enter a password to analyze.");
        return;
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
        results.classList.add("d-none");
        setError(`Password must contain at least ${MIN_PASSWORD_LENGTH} characters.`);
        return;
    }

    if (password.length > MAX_PASSWORD_LENGTH) {
        results.classList.add("d-none");
        setWarning("Password exceeds the limit! As a human being, it is hard to remember such a long password.");
        return;
    }

    try {
        const passwordHash = await sha256(password);
        if (getPasswordHistory().includes(passwordHash)) {
            results.classList.add("d-none");
            setError("This password is already used. Please choose another password.");
            return;
        }

        const response = await fetch("/analyze", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                password: password,
                previous_password_hashes: getPasswordHistory(),
                session_id: getSessionId()
            })
        });

        if (!response.ok) {
            const payload = await response.json();
            if (payload.warning) {
                setWarning(payload.warning);
                return;
            }
            if (payload.error) {
                setError(payload.error);
                return;
            }
            throw new Error(payload.error || "Unable to analyze password.");
        }

        const result = await response.json();
        rememberPassword(passwordHash);
        renderResult(result);
    } catch (error) {
        setError(error.message);
    }
}

function renderResult(result) {
    results.classList.remove("d-none");

    const strengthLabel = document.getElementById("strength-label");
    const strengthMeter = document.getElementById("strength-meter");

    strengthLabel.textContent = result.strength;
    strengthLabel.className = `badge ${result.strength_class}`;
    strengthMeter.className = `progress-bar ${result.strength_class}`;
    const lengthPercent = Math.min(100, Math.round((result.length / 20) * 100));
    strengthMeter.style.width = `${lengthPercent}%`;
    strengthMeter.setAttribute("aria-valuenow", lengthPercent);
    strengthMeter.textContent = "";

    const analysisItems = [
        `Length: ${result.length}`,
        `Uppercase: ${yesOrNo(result.has_uppercase)}`,
        `Lowercase: ${yesOrNo(result.has_lowercase)}`,
        `Numbers: ${yesOrNo(result.has_number)}`,
        `Special characters: ${yesOrNo(result.has_special_character)}`,
        `Common password: ${yesOrNo(result.is_common)}`,
        `Previously used: ${yesOrNo(result.was_previously_used)}`,
        `Patterns: ${result.patterns.length ? result.patterns.join(", ") : "None detected"}`
    ];

    document.getElementById("analysis-list").innerHTML =
        analysisItems.map(item => `<li>${escapeHtml(item)}</li>`).join("");
    document.getElementById("suggestions-list").innerHTML =
        result.suggestions.map(item => `<li>${escapeHtml(item)}</li>`).join("");
    const suggestionsSection = document
        .getElementById("suggestions-list")
        .closest(".col-md-6");
    suggestionsSection.hidden =
        localStorage.getItem("password-checker-show-suggestions") === "false";
}

function escapeHtml(value) {
    const element = document.createElement("div");
    element.textContent = value;
    return element.innerHTML;
}

function generatePassword() {
    const letters = "abcdefghijklmnopqrstuvwxyz";
    const capitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const numbers = "0123456789";
    const symbols = "!@#$%^&*_-+=?";
    const groups = [letters, capitals, numbers, symbols];
    const allCharacters = groups.join("");
    const randomValues = new Uint32Array(16);
    crypto.getRandomValues(randomValues);

    const passwordCharacters = groups.map((group, index) =>
        group[randomValues[index] % group.length]
    );

    for (let index = passwordCharacters.length; index < 16; index++) {
        passwordCharacters.push(allCharacters[randomValues[index] % allCharacters.length]);
    }

    for (let index = passwordCharacters.length - 1; index > 0; index--) {
        const swapIndex = randomValues[index] % (index + 1);
        [passwordCharacters[index], passwordCharacters[swapIndex]] =
            [passwordCharacters[swapIndex], passwordCharacters[index]];
    }

    passwordInput.value = passwordCharacters.join("");
    passwordInput.type = "text";
    toggleButton.textContent = "Hide";
    analyzePassword();
}

toggleButton.addEventListener("click", () => {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";
    toggleButton.textContent = isHidden ? "Hide" : "Show";
});

analyzeButton.addEventListener("click", analyzePassword);
clearButton.addEventListener("click", () => {
    passwordInput.value = "";
    results.classList.add("d-none");
    setError("");
    passwordInput.focus();
});
generateButton.addEventListener("click", generatePassword);
