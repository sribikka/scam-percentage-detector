import re
import json
from config import RULES_FILE

DEFAULT_TEXT_RULES = [
    {
        "name": "Urgency pressure",
        "weight": 15,
        "pattern": r"urgent|immediately|act now|final notice|last warning|within \d+ hours?|expires (today|soon|in \d+ hours?)",
    },
    {
        "name": "Account threat",
        "weight": 15,
        "pattern": r"account (will be|has been|is) (suspended|blocked|locked|closed|deactivated)|kyc (pending|expired|update)|service (will be )?(stopped|disconnected)",
    },
    {
        "name": "Asks for credentials or OTP",
        "weight": 35,
        "pattern": r"otp|one.time password|\bpassword\b|\bcvv\b|atm\s*pin|\bmpin\b|upi\s*pin|net\s*banking|aadhaar|\bpan\b card|card\s*number",
    },
    {
        "name": "Asks for money or payment",
        "weight": 25,
        "pattern": r"pay\s+(a\s+)?(processing|registration|release|service)\s+fee|processing\s+fee|send\s+money|gift\s+cards?|\bbitcoin\b|\bcrypto\b|wire\s+transfer|advance\s+payment|refundable\s+deposit",
    },
    {
        "name": "Prize or lottery bait",
        "weight": 25,
        "pattern": r"you\s+(have\s+)?won|\blottery\b|lucky\s+draw|\bjackpot\b|claim\s+(your\s+)?(reward|gift|prize)|\bcongratulations\b",
    },
    {
        "name": "Impersonates authority or brand",
        "weight": 15,
        "pattern": r"income\s+tax\s+(department|refund)|customs?\s+(duty|clearance)|\bpolice\b|courier.*(on hold|delivery failed)|\brbi\b|\bsbi\b|\bhdfc\b|\bicici\b|\bpaytm\b|\bamazon\b|\bnetflix\b",
    },
    {
        "name": "Generic greeting",
        "weight": 5,
        "pattern": r"dear\s+(customer|user|account\s*holder|sir|madam)",
    },
    {
        "name": "Pushes you to click or verify",
        "weight": 10,
        "pattern": r"click\s+(here|the\s+link|below)|verify\s+(now|your\s+(account|identity|details))|update\s+(now|your\s+details)",
    },
]

DEFAULT_ATTACHMENT_RULE = {
    "name": "Suspicious attachment",
    "weight": 30,
    "pattern": r"\b[\w\-]+\.(apk|exe|scr|vbs|js|bat|msi|cmd|jar)\b",
}

_cache = None


def _compile_rule(rule):
    return {
        "name": rule["name"],
        "weight": rule["weight"],
        "pattern": re.compile(rule["pattern"], re.IGNORECASE),
    }


def load_rules():
    global _cache
    if _cache is not None:
        return _cache

    try:
        if RULES_FILE.exists():
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            text_rules = [_compile_rule(r) for r in data["text_rules"]]
            attachment_rule = _compile_rule(data["attachment_rule"])
            _cache = (text_rules, attachment_rule)
            return _cache
    except Exception:
        pass

    # Fall back to defaults
    text_rules = [_compile_rule(r) for r in DEFAULT_TEXT_RULES]
    attachment_rule = _compile_rule(DEFAULT_ATTACHMENT_RULE)
    _cache = (text_rules, attachment_rule)
    return _cache


def reload_rules():
    global _cache
    _cache = None
    return load_rules()




jshcvs
vhkdb failed