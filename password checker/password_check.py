import math
import hashlib

# =========================
# HELPER FUNCTIONS
# =========================

def analyze_password(password):
    return {
        "length": len(password),
        "upper": any(c.isupper() for c in password),
        "lower": any(c.islower() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() for c in password)
    }


def has_repeated_pattern(pw):
    for i in range(1, len(pw)//2 + 1):
        pattern = pw[:i]
        if pattern * (len(pw)//i) == pw:
            return True
    return False


def calculate_entropy(password):
    pool = 0
    if any(c.islower() for c in password): pool += 26
    if any(c.isupper() for c in password): pool += 26
    if any(c.isdigit() for c in password): pool += 10
    if any(not c.isalnum() for c in password): pool += 32

    if pool == 0:
        return 0

    return round(len(password) * math.log2(pool), 2)


def estimate_crack_time(entropy):
    guesses_per_second = 1e9
    combinations = 2 ** entropy
    seconds = combinations / guesses_per_second

    if seconds < 60: return "Instant"
    elif seconds < 3600: return "Minutes"
    elif seconds < 86400: return "Hours"
    elif seconds < 31536000: return "Days"
    else: return "Years"


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# =========================
# SECURITY CHECK ENGINE
# =========================

def security_checks(password, info):
    common_words = ["password", "123456", "qwerty", "admin", "welcome", "login"]
    keyboard_patterns = ["qwerty", "asdf", "zxcv", "1234"]

    feedback = []

    if info["length"] < 8:
        return "Weak", ["Password too short"]

    if password.lower() in common_words:
        return "Weak", ["Common password detected"]

    if any(word in password.lower() for word in common_words):
        return "Weak", ["Contains predictable words"]

    if any(p in password.lower() for p in keyboard_patterns):
        return "Weak", ["Keyboard pattern detected"]

    if has_repeated_pattern(password):
        return "Weak", ["Repeated pattern detected"]

    if len(set(password)) < info["length"] / 2:
        return "Weak", ["Too many repeated characters"]

    return None, feedback


# =========================
# SCORING SYSTEM
# =========================

def calculate_score(info):
    score = 0

    if info["length"] >= 8: score += 2
    if info["length"] >= 12: score += 2
    if info["upper"]: score += 2
    if info["lower"]: score += 2
    if info["digit"]: score += 1
    if info["symbol"]: score += 1

    return score


def classify_strength(score):
    if score <= 3:
        return "Weak"
    elif score <= 7:
        return "Medium"
    else:
        return "Strong"


# =========================
# MAIN PROGRAM
# =========================

def main():
    try:
        password = input("Enter your password: ")

        info = analyze_password(password)

        # SECURITY CHECKS FIRST
        strength, feedback = security_checks(password, info)

        # IF NO CRITICAL ISSUE → SCORE IT
        if strength is None:
            score = calculate_score(info)
            strength = classify_strength(score)
        else:
            score = 0

        entropy = calculate_entropy(password)
        crack_time = estimate_crack_time(entropy)
        hashed = hash_password(password)

        # OUTPUT
        print("\n===== PASSWORD REPORT =====")
        print("Strength:", strength)
        print("Score:", score, "/10")
        print("Entropy:", entropy, "bits")
        print("Crack Time:", crack_time)

        print("\nHashed Password:")
        print(hashed)

        if feedback:
            print("\nWarnings:")
            for f in feedback:
                print("-", f)
        else:
            print("\nNo major weaknesses detected.")

    except Exception as e:
        print("Error:", e)

    input("\nPress Enter to exit...")


# RUN PROGRAM
if __name__ == "__main__":
    main()