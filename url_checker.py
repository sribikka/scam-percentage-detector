import re
import ipaddress
from urllib.parse import urlparse

SHORTENERS = {"bit.ly","tinyurl.com","goo.gl","t.co","cutt.ly","is.gd","rb.gy","ow.ly","shorturl.at"}
SUSPICIOUS_TLDS = {"xyz","top","tk","ml","ga","cf","gq","zip","click","country","loan"}
URL_PATTERN = re.compile(r'(?:https?://|www\.)[^\s<>"\']+', re.IGNORECASE)

def check_url(raw):
    # Add scheme if missing
    if not re.match(r'^https?://', raw, re.IGNORECASE):
        raw = "http://" + raw
    parsed = urlparse(raw.lower())
    host = parsed.hostname or ""
    if not host:
        return (0, [])
    score = 0
    reasons = []
    if host in SHORTENERS:
        score += 20
        reasons.append(f"URL uses a shortener service ({raw})")
    # raw IPv4 check
    try:
        ipaddress.IPv4Address(host)
        score += 25
        reasons.append(f"URL uses a raw IP address instead of a domain ({host})")
    except ValueError:
        pass
    if parsed.scheme == "http":
        score += 10
        reasons.append(f"URL uses insecure HTTP ({raw})")
    tld = host.rstrip(".").rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        score += 15
        reasons.append(f"URL has a suspicious top-level domain (.{tld}): {host}")
    if host.count("-") >= 2:
        score += 10
        reasons.append(f"URL host has multiple hyphens ({host})")
    if host.count(".") >= 4:
        score += 10
        reasons.append(f"URL host has many subdomains ({host})")
    return (score, reasons)

def url_score(text):
    total = 0
    all_reasons = []
    for m in URL_PATTERN.finditer(text):
        raw = m.group(0).rstrip(".,);!")
        s, r = check_url(raw)
        total += s
        all_reasons.extend(r)
    return total, all_reasons
