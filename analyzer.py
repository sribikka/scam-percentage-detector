from text_analyzer import rule_score, style_score
from url_checker import url_score
from scoring import cap_score, risk_level

def analyze(text):
    rs, rr = rule_score(text)
    us, ur = url_score(text)
    ss, sr = style_score(text)
    total = cap_score(rs + us + ss)
    reasons = rr + ur + sr
    level = risk_level(total)
    return total, level, reasons
