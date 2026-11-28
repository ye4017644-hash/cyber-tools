"""
Password strength checker - Version 2
New in version 2: it detects personal information inside the password
(your name, your birth year, or any year), because that is the first
thing an attacker tries.

The idea in short: an attacker does not only try random passwords.
They try your name + your birth year + nearby numbers first,
because many people put them in their password. So if your password
contains your name, it is much weaker than the score suggests.

Run it with:
    python3 password_checker.py
"""

import re
import math

# The 20 most common weak passwords in the world.
# If your password is one of them, it is weak even if it is long.
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123",
    "zaq12wsx", "dragon", "sunshine",
}


def find_personal_info(password: str, personal_words):
    """Look for personal information inside the password. Returns what was found."""
    found = []
    lowered = password.lower()
    for word in personal_words:
        word = word.strip().lower()
        if len(word) >= 3 and word in lowered:
            found.append(word)
    # Any 4-digit year (1900-2099) inside the password?
    # Usually a birth year or an important year.
    years = re.findall(r"(19\d{2}|20\d{2})", password)
    for year in years:
        if year not in found:
            found.append(year)
    return found


def check_password(password: str, personal_words=None):
    """Check a password and return a simple report."""
    if personal_words is None:
        personal_words = []
    score = 0
    tips = []

    # 1. Length - the most important thing
    length = len(password)
    if length >= 12:
        score += 3
    elif length >= 8:
        score += 2
        tips.append("Make the password at least 12 characters long. Length matters more than complexity.")
    else:
        score += 0
        tips.append("Too short! Less than 8 characters can be cracked in seconds.")

    # 2. Variety: lowercase, uppercase, digits, and symbols
    if re.search(r"[a-z]", password):
        score += 1
    else:
        tips.append("Add lowercase letters (a-z).")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        tips.append("Add uppercase letters (A-Z).")

    if re.search(r"[0-9]", password):
        score += 1
    else:
        tips.append("Add digits (0-9).")

    if re.search(r"[^a-zA-Z0-9]", password):
        score += 1
    else:
        tips.append("Add a symbol like ! @ # $ %")

    # 3. A common password?
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        tips.append("This is one of the most common passwords in the world! An attacker tries it first.")

    # 4. Obvious repetition or sequence?
    if re.search(r"(.)\1{2,}", password):
        score -= 1
        tips.append("There are repeated characters like 'aaa', which weakens the password.")
    if "123" in password or "abc" in password or "qwerty" in password.lower():
        score -= 1
        tips.append("There is an obvious sequence like 123 or abc, easy to guess.")

    # 5. New in version 2: personal information?
    personal_found = find_personal_info(password, personal_words)
    if personal_found:
        score -= 2
        tips.append(
            "It contains personal information about you ("
            + ", ".join(personal_found)
            + ")! An attacker tries your name and birth year first, remove them completely."
        )

    # 6. Guessing strength estimate: size of the search space
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        charset += 32

    if charset > 0 and length > 0:
        entropy = length * math.log2(charset)  # in bits
        guesses_per_sec = 1_000_000_000
        seconds = (2 ** entropy) / guesses_per_sec / 2  # average time to reach half
        if seconds < 60:
            crack_time = "less than a minute"
        elif seconds < 3600:
            crack_time = f"about {seconds/60:.0f} minutes"
        elif seconds < 86400:
            crack_time = f"about {seconds/3600:.0f} hours"
        elif seconds < 31536000:
            crack_time = f"about {seconds/86400:.0f} days"
        else:
            crack_time = f"about {seconds/31536000:.0f} years"
    else:
        entropy = 0
        crack_time = "instantly"

    # Final verdict
    if score >= 6:
        verdict = "Strong"
    elif score >= 4:
        verdict = "Medium"
    else:
        verdict = "Weak"

    return {
        "password": password,
        "length": length,
        "score": max(0, score),
        "verdict": verdict,
        "entropy_bits": round(entropy, 1),
        "crack_time": crack_time,
        "personal_found": personal_found,
        "tips": tips,
    }


def main():
    print("=== Password Strength Checker - Version 2 ===")
    print("New: it detects a name and a birth year inside the password.")
    print()
    name = input("Enter your name (as you type it in passwords, or press Enter to skip): ").strip()
    birth_year = input("Enter your birth year (example 1990, or press Enter to skip): ").strip()
    personal_words = []
    if name:
        personal_words.append(name)
    if birth_year:
        personal_words.append(birth_year)
    print()
    print("Try for example: Alex1990  |  S3cure!Paris#2026  |  123456")
    print()
    while True:
        pw = input("Enter a password to check (or type 'exit'): ").strip()
        if pw.lower() in ("exit", "quit", ""):
            print("Done, see you next time!")
            break
        result = check_password(pw, personal_words)
        print()
        print(f"Password: {result['password']}")
        print(f"Length: {result['length']} characters | Score: {result['score']}/7")
        print(f"Verdict: {result['verdict']}")
        print(f"Approximate entropy: {result['entropy_bits']} bits")
        print(f"Approximate crack time: {result['crack_time']}")
        if result["personal_found"]:
            print(f"Personal information found: {', '.join(result['personal_found'])}")
        if result["tips"]:
            print("Tips to improve it:")
            for tip in result["tips"]:
                print(f" - {tip}")
        else:
            print("Excellent, no tips, this is a strong password.")
        print()


if __name__ == "__main__":
    main()
