// ----------------------------
// Grab elements from the HTML
// ----------------------------
const passwordInput = document.getElementById("password");
const strengthFill = document.getElementById("strengthFill");
const strengthLabel = document.getElementById("strengthLabel");
const strengthScore = document.getElementById("strengthScore");

const reqLength = document.getElementById("reqLength");
const reqLower = document.getElementById("reqLower");
const reqUpper = document.getElementById("reqUpper");
const reqNumber = document.getElementById("reqNumber");
const reqSymbol = document.getElementById("reqSymbol");
const reqNoCommon = document.getElementById("reqNoCommon");

const lengthSlider = document.getElementById("lengthSlider");
const lengthValue = document.getElementById("lengthValue");

const includeLower = document.getElementById("includeLower");
const includeUpper = document.getElementById("includeUpper");
const includeNumbers = document.getElementById("includeNumbers");
const includeSymbols = document.getElementById("includeSymbols");

const generateBtn = document.getElementById("generateBtn");
const copyBtn = document.getElementById("copyBtn");
const toggleVisibility = document.getElementById("toggleVisibility");
const copyMsg = document.getElementById("copyMsg");

// New: entropy + analysis elements
const entropyText = document.getElementById("entropyText");
const analysisList = document.getElementById("analysisList");

// List of extremely common passwords
const commonPasswords = [
    "password", "123456", "123456789",
    "qwerty", "111111", "abc123",
    "password1", "12345678", "iloveyou", "admin"
];

// ----------------------------
// Helper: toggle requirement colour
// ----------------------------
function toggleReq(element, condition) {
    if (condition) element.classList.add("ok");
    else element.classList.remove("ok");
}

// ----------------------------
// Entropy calculation
// ----------------------------
// Estimate entropy assuming:
// - 26 lowercase
// - 26 uppercase
// - 10 digits
// - ~33 symbols (rough)
// Entropy ≈ length * log2(poolSize)
function estimateEntropy(pwd) {
    if (!pwd) return 0;

    let pool = 0;
    if (/[a-z]/.test(pwd)) pool += 26;
    if (/[A-Z]/.test(pwd)) pool += 26;
    if (/[0-9]/.test(pwd)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pwd)) pool += 33;

    if (pool === 0) return 0;

    const entropy = pwd.length * Math.log2(pool);
    return Math.round(entropy);
}

function entropyCategory(entropy) {
    if (entropy === 0) return "–";
    if (entropy < 40) return "Weak";
    if (entropy < 60) return "Medium";
    return "Strong";
}

// ----------------------------
// Attack pattern detection
// ----------------------------

// Detects sequences like abc, 123, cba, 4321 etc.
function hasSequentialChars(pwd) {
    let run = 1;
    for (let i = 1; i < pwd.length; i++) {
        const diff = pwd.charCodeAt(i) - pwd.charCodeAt(i - 1);
        if (diff === 1 || diff === -1) {
            run++;
            if (run >= 3) return true;
        } else {
            run = 1;
        }
    }
    return false;
}

// Detect repeated characters like aaa, 1111, etc.
function hasRepeatedChars(pwd) {
    return /([A-Za-z0-9])\1{2,}/.test(pwd);
}

// Detect common keyboard patterns
function hasKeyboardPattern(pwd) {
    return /(qwerty|asdf|zxcv|wasd)/i.test(pwd);
}

// ----------------------------
// Analysis messages
// ----------------------------
function updateAnalysis(pwd, lengthValue, lengthOk, hasLower, hasUpper, hasNumber, hasSymbol, notCommon, entropy) {
    analysisList.innerHTML = "";

    if (!pwd) {
        entropyText.textContent = "–";
        return;
    }

    const messages = [];

    // Length
    if (!lengthOk) {
        messages.push({ type: "negative", text: "Too short: aim for at least 12 characters." });
    } else {
        messages.push({ type: "positive", text: "Good length: 12 or more characters." });
    }

    // Character variety
    if (!(hasLower && hasUpper && hasNumber && hasSymbol)) {
        messages.push({
            type: "negative",
            text: "Consider mixing upper/lowercase letters, numbers and symbols for better resistance to brute-force attacks."
        });
    } else {
        messages.push({
            type: "positive",
            text: "Good variety of character types, which increases the search space for attackers."
        });
    }

    // Common password
    if (!notCommon) {
        messages.push({
            type: "negative",
            text: "This looks similar to a very common password. These are usually the first tried in credential stuffing and brute-force attacks."
        });
    }

    // Attack patterns
    if (hasSequentialChars(pwd)) {
        messages.push({
            type: "negative",
            text: "Contains sequential characters (e.g. abc or 123). These are easy to guess and often appear in cracking wordlists."
        });
    }

    if (hasRepeatedChars(pwd)) {
        messages.push({
            type: "negative",
            text: "Contains repeated characters like aaa or 1111, which reduces actual complexity."
        });
    }

    if (hasKeyboardPattern(pwd)) {
        messages.push({
            type: "negative",
            text: "Contains common keyboard patterns (qwerty, asdf, etc.) that attackers frequently target."
        });
    }

    // Entropy
    const category = entropyCategory(entropy);
    if (entropy === 0) {
        entropyText.textContent = "–";
    } else {
        entropyText.textContent = `${entropy} bits (${category})`;
    }

    if (entropy > 0 && entropy < 40) {
        messages.push({
            type: "negative",
            text: "Entropy is relatively low. This password could be cracked quickly with modern hardware."
        });
    } else if (entropy >= 60) {
        messages.push({
            type: "positive",
            text: "Entropy is high enough that this password should withstand typical online guessing attacks (offline attacks still depend on other factors)."
        });
    }

    // Overall summary if it's pretty strong
    if (
        lengthOk &&
        hasLower && hasUpper && hasNumber && hasSymbol &&
        notCommon &&
        !hasSequentialChars(pwd) &&
        !hasRepeatedChars(pwd) &&
        !hasKeyboardPattern(pwd) &&
        entropy >= 60
    ) {
        messages.push({
            type: "positive",
            text: "Overall this is a strong password suitable for most accounts. Still, using a password manager and unique passwords per site is recommended."
        });
    }

    // Render messages as list items
    messages.forEach(msg => {
        const li = document.createElement("li");
        li.textContent = msg.text;
        li.classList.add(msg.type);
        analysisList.appendChild(li);
    });
}

// ----------------------------
// Update strength meter
// ----------------------------
function updateStrength() {
    const pwd = passwordInput.value;
    let score = 0;

    const lengthValueNum = pwd.length;
    const lengthOk = lengthValueNum >= 12;
    const hasLower = /[a-z]/.test(pwd);
    const hasUpper = /[A-Z]/.test(pwd);
    const hasNumber = /[0-9]/.test(pwd);
    const hasSymbol = /[^A-Za-z0-9]/.test(pwd);
    const notCommon = !commonPasswords.includes(pwd.toLowerCase());

    // Scoring system (simple heuristic)
    if (lengthOk) score += 25;
    else if (lengthValueNum >= 8) score += 10;

    if (hasLower) score += 15;
    if (hasUpper) score += 20;
    if (hasNumber) score += 15;
    if (hasSymbol) score += 20;
    if (notCommon && pwd.length > 0) score += 5;

    // Light penalty for patterns
    if (hasSequentialChars(pwd)) score -= 10;
    if (hasRepeatedChars(pwd)) score -= 5;
    if (hasKeyboardPattern(pwd)) score -= 10;

    if (score < 0) score = 0;
    if (score > 100) score = 100;

    // Update strength meter visually
    strengthFill.style.width = score + "%";

    if (score === 0) {
        strengthFill.style.background = "#1f2937";
        strengthLabel.textContent = "Strength: –";
        strengthScore.textContent = "Score: 0 / 100";
    } else if (score < 35) {
        strengthFill.style.background = "red";
        strengthLabel.textContent = "Strength: Weak";
        strengthScore.textContent = `Score: ${score} / 100`;
    } else if (score < 70) {
        strengthFill.style.background = "orange";
        strengthLabel.textContent = "Strength: Medium";
        strengthScore.textContent = `Score: ${score} / 100`;
    } else {
        strengthFill.style.background = "green";
        strengthLabel.textContent = "Strength: Strong";
        strengthScore.textContent = `Score: ${score} / 100`;
    }

    // Update requirement checklist
    toggleReq(reqLength, lengthOk);
    toggleReq(reqLower, hasLower);
    toggleReq(reqUpper, hasUpper);
    toggleReq(reqNumber, hasNumber);
    toggleReq(reqSymbol, hasSymbol);
    toggleReq(reqNoCommon, notCommon);

    // Entropy + analysis
    const entropy = estimateEntropy(pwd);
    updateAnalysis(pwd, lengthValueNum, lengthOk, hasLower, hasUpper, hasNumber, hasSymbol, notCommon, entropy);
}

// ----------------------------
// Generate a random password
// ----------------------------
function generatePassword() {
    const length = parseInt(lengthSlider.value, 10);

    let characters = "";
    if (includeLower.checked) characters += "abcdefghijklmnopqrstuvwxyz";
    if (includeUpper.checked) characters += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (includeNumbers.checked) characters += "0123456789";
    if (includeSymbols.checked) characters += "!@#$%^&*()_-+=<>?/{}[]|";

    if (characters.length === 0) {
        alert("You must select at least one character type!");
        return;
    }

    let password = "";
    for (let i = 0; i < length; i++) {
        password += characters[Math.floor(Math.random() * characters.length)];
    }

    passwordInput.value = password;
    updateStrength();
    copyMsg.textContent = "";
}

// ----------------------------
// Copy password to clipboard
// ----------------------------
function copyPassword() {
    const pwd = passwordInput.value;
    if (!pwd) {
        copyMsg.textContent = "Nothing to copy.";
        setTimeout(() => (copyMsg.textContent = ""), 2000);
        return;
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(pwd).then(
            () => {
                copyMsg.textContent = "Copied!";
                setTimeout(() => (copyMsg.textContent = ""), 2000);
            },
            () => {
                copyMsg.textContent = "Copy failed.";
            }
        );
    } else {
        passwordInput.select();
        document.execCommand("copy");
        copyMsg.textContent = "Copied!";
        setTimeout(() => (copyMsg.textContent = ""), 2000);
    }
}

// ----------------------------
// Toggle show/hide password
// ----------------------------
toggleVisibility.addEventListener("click", () => {
    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        toggleVisibility.textContent = "Hide";
    } else {
        passwordInput.type = "password";
        toggleVisibility.textContent = "Show";
    }
});

// ----------------------------
// Event listeners
// ----------------------------
passwordInput.addEventListener("input", updateStrength);
generateBtn.addEventListener("click", generatePassword);
copyBtn.addEventListener("click", copyPassword);

lengthSlider.addEventListener("input", () => {
    lengthValue.textContent = lengthSlider.value;
});

// Initialise displayed length and strength on page load
lengthValue.textContent = lengthSlider.value;
updateStrength();
