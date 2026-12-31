"""
seed.py – run once to populate the admin account and sample detection rules.
Usage:  python seed.py
"""

import storage
from auth import hash_password

ADMIN = {
    "name": "Administrator",
    "email": "admin@scamdetector.local",
    "username": "admin",
    "password": "admin123",
    "role": "admin",
}

SAMPLE_RULES = [
    ("Urgency pressure",          "text",       r"urgent|immediately|act now|final notice|last warning|within \d+ hours?|expires (today|soon|in \d+ hours?)",                                               15),
    ("Account threat",            "text",       r"account (will be|has been|is) (suspended|blocked|locked|closed|deactivated)|kyc (pending|expired|update)|service (will be )?(stopped|disconnected)",     15),
    ("Asks for credentials/OTP",  "text",       r"otp|one.time password|\bpassword\b|\bcvv\b|atm\s*pin|\bmpin\b|upi\s*pin|net\s*banking|aadhaar|\bpan\b card|card\s*number",                               35),
    ("Asks for money",            "text",       r"pay\s+(a\s+)?(processing|registration|release|service)\s+fee|processing\s+fee|send\s+money|gift\s+cards?|\bbitcoin\b|\bcrypto\b|wire\s+transfer|advance\s+payment|refundable\s+deposit", 25),
    ("Prize / lottery bait",      "text",       r"you\s+(have\s+)?won|\blottery\b|lucky\s+draw|\bjackpot\b|claim\s+(your\s+)?(reward|gift|prize)|\bcongratulations\b",                                     25),
    ("Impersonates authority",    "text",       r"income\s+tax\s+(department|refund)|customs?\s+(duty|clearance)|\bpolice\b|courier.*(on hold|delivery failed)|\brbi\b|\bsbi\b|\bhdfc\b|\bicici\b|\bpaytm\b|\bamazon\b|\bnetflix\b", 15),
    ("Generic greeting",          "text",       r"dear\s+(customer|user|account\s*holder|sir|madam)",                                                                                                        5),
    ("Pushes to click/verify",    "text",       r"click\s+(here|the\s+link|below)|verify\s+(now|your\s+(account|identity|details))|update\s+(now|your\s+details)",                                         10),
    ("Suspicious attachment",     "attachment", r"\b[\w\-]+\.(apk|exe|scr|vbs|js|bat|msi|cmd|jar)\b",                                                                                                       30),
]


def run():
    storage.init_db()

    # Admin account
    if not storage.get_user_by_username(ADMIN["username"]):
        storage.create_user(
            ADMIN["name"], ADMIN["email"], ADMIN["username"],
            hash_password(ADMIN["password"]), ADMIN["role"]
        )
        print(f"[seed] Created admin user '{ADMIN['username']}'")
    else:
        print("[seed] Admin user already exists — skipped.")

    # Sample rules (only if the table is empty)
    existing = storage.all_rules()
    if not existing:
        for name, cat, pattern, weight in SAMPLE_RULES:
            storage.create_rule(name, cat, pattern, weight)
        print(f"[seed] Inserted {len(SAMPLE_RULES)} sample rules.")
    else:
        print(f"[seed] Rules table already has {len(existing)} rows — skipped.")


if __name__ == "__main__":
    run()
