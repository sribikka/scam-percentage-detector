"""
web.py – Flask Blueprint with all 12 page routes + JSON API endpoints.
"""

import csv
import io
import json
import re

from flask import (Blueprint, request, jsonify, render_template,
                   redirect, url_for, flash, session, Response)

import auth
import storage
import stats as stats_module
from analyzer import analyze
from scoring import ADVICE, LEVELS, risk_level
from url_checker import check_url, URL_PATTERN

web_bp = Blueprint("web", __name__)
MAX_CHARS = 10_000


# ══════════════════════════════════════════════════════════════
#  CSRF helpers
# ══════════════════════════════════════════════════════════════

def _csrf_token():
    return session.get("csrf_token", "")


def _check_csrf():
    token = request.form.get("csrf_token", "")
    return token and token == session.get("csrf_token")


# ══════════════════════════════════════════════════════════════
#  1. Home / Landing  GET /
# ══════════════════════════════════════════════════════════════

@web_bp.route("/")
def home():
    return render_template("home.html", csrf=_csrf_token())


# ══════════════════════════════════════════════════════════════
#  2. Register  GET/POST /register
# ══════════════════════════════════════════════════════════════

@web_bp.route("/register", methods=["GET", "POST"])
def register():
    if auth.is_logged_in():
        return redirect(url_for("web.dashboard"))

    if request.method == "POST":
        if not _check_csrf():
            flash("Invalid form submission.", "error")
            return redirect(url_for("web.register"))

        name     = request.form.get("name", "").strip()
        email    = request.form.get("email", "").strip().lower()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        errors = []
        if not name:
            errors.append("Full name is required.")
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            errors.append("Enter a valid email address.")
        if not re.match(r"^[a-z0-9_]{3,30}$", username):
            errors.append("Username: 3–30 chars, letters/digits/underscore only.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if storage.get_user_by_username(username):
            errors.append("Username is already taken.")
        if storage.get_user_by_email(email):
            errors.append("An account with that email already exists.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", csrf=_csrf_token(),
                                   form=request.form)

        storage.create_user(name, email, username, auth.hash_password(password))
        flash("Account created! You can now log in.", "success")
        return redirect(url_for("web.login"))

    return render_template("register.html", csrf=_csrf_token(), form={})


# ══════════════════════════════════════════════════════════════
#  3. Login  GET/POST /login
# ══════════════════════════════════════════════════════════════

@web_bp.route("/login", methods=["GET", "POST"])
def login():
    if auth.is_logged_in():
        return redirect(url_for("web.dashboard"))

    if request.method == "POST":
        if not _check_csrf():
            flash("Invalid form submission.", "error")
            return redirect(url_for("web.login"))

        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        user = storage.get_user_by_username(username)
        if user and user["is_active"] and auth.verify_password(password, user["password"]):
            auth.log_in(user["id"], user["username"], user["role"])
            next_url = request.args.get("next")
            if next_url and next_url.startswith("/"):
                return redirect(next_url)
            return redirect(url_for("web.dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html", csrf=_csrf_token())


# ══════════════════════════════════════════════════════════════
#  Logout  GET /logout
# ══════════════════════════════════════════════════════════════

@web_bp.route("/logout")
def logout():
    auth.log_out()
    flash("You have been logged out.", "success")
    return redirect(url_for("web.login"))


# ══════════════════════════════════════════════════════════════
#  4. Dashboard  GET /dashboard
# ══════════════════════════════════════════════════════════════

@web_bp.route("/dashboard")
@auth.login_required
def dashboard():
    s = stats_module.summary()
    user = storage.get_user_by_username(auth.current_user())
    recent = storage.recent(limit=5, username=auth.current_user())
    return render_template("dashboard.html",
                           stats=s, user=user, recent=recent)


# ══════════════════════════════════════════════════════════════
#  5. Message Analyzer  GET/POST /analyze
# ══════════════════════════════════════════════════════════════

SAMPLE_MESSAGES = [
    {
        "label": "SBI KYC Scam",
        "text": (
            "SBI ALERT: Dear Customer, your SBI account has been blocked due to KYC "
            "pending. Update immediately to avoid permanent closure. "
            "Click here: http://sbi-kyc-update.tk/verify"
        ),
    },
    {
        "label": "Prize Scam",
        "text": (
            "Congratulations! You have won Rs 10,00,000 in our Lucky Draw! "
            "To claim your prize, send your UPI PIN and pay a processing fee of "
            "Rs 500 via gift card. Act now — offer expires today!"
        ),
    },
    {
        "label": "Genuine OTP",
        "text": (
            "HDFC Bank: Your OTP for login is 847291. Valid for 10 minutes. "
            "Do not share this OTP with anyone. If you did not request this, "
            "call 1800-266-4332."
        ),
    },
    {
        "label": "Casual Message",
        "text": "Hey, are you free for lunch tomorrow? There's a new place that opened near the office.",
    },
]


@web_bp.route("/analyze", methods=["GET", "POST"])
@auth.login_required
def analyzer_page():
    if request.method == "POST":
        if not _check_csrf():
            flash("Invalid form submission.", "error")
            return redirect(url_for("web.analyzer_page"))

        message  = request.form.get("message", "").strip()
        msg_type = request.form.get("msg_type", "SMS")

        if not message:
            flash("Please paste a message to analyze.", "error")
            return render_template("analyze.html", csrf=_csrf_token(),
                                   samples=SAMPLE_MESSAGES, form=request.form)
        if len(message) > MAX_CHARS:
            flash(f"Message is too long (max {MAX_CHARS} chars).", "error")
            return render_template("analyze.html", csrf=_csrf_token(),
                                   samples=SAMPLE_MESSAGES, form=request.form)

        score, level, reasons = analyze(message)
        analysis_id = storage.save_analysis(
            auth.current_user(), message, score, level, reasons, msg_type
        )
        return redirect(url_for("web.result", analysis_id=analysis_id))

    return render_template("analyze.html", csrf=_csrf_token(),
                           samples=SAMPLE_MESSAGES, form={})


# ══════════════════════════════════════════════════════════════
#  6. Result & Risk Report  GET /result/<id>
# ══════════════════════════════════════════════════════════════

@web_bp.route("/result/<int:analysis_id>")
@auth.login_required
def result(analysis_id):
    row = storage.get_analysis(analysis_id)
    if not row:
        flash("Analysis not found.", "error")
        return redirect(url_for("web.analyzer_page"))
    # Non-admins can only see their own results
    if row["username"] != auth.current_user() and not auth.is_admin():
        flash("Access denied.", "error")
        return redirect(url_for("web.dashboard"))

    advice = ADVICE.get(row["level"], "")
    # Highlight suspicious keywords in the message
    message_safe = _highlight_message(row["message"] or "", row["reasons"])
    return render_template("result.html", row=row, advice=advice,
                           message_safe=message_safe, csrf=_csrf_token())


def _highlight_message(text, reasons):
    """Return HTML with suspicious tokens wrapped in <mark>."""
    import html as _html
    escaped = _html.escape(text)
    # Extract quoted matches from reasons like: found "token"
    tokens = set()
    for r in (reasons or []):
        m = re.search(r'"([^"]+)"', r)
        if m:
            tokens.add(re.escape(m.group(1)))
    if tokens:
        pattern = re.compile(
            "(" + "|".join(tokens) + ")",
            re.IGNORECASE
        )
        escaped = pattern.sub(r'<mark>\1</mark>', escaped)
    return escaped


# ══════════════════════════════════════════════════════════════
#  7. Link / URL Checker  GET/POST /link-checker
# ══════════════════════════════════════════════════════════════

@web_bp.route("/link-checker", methods=["GET", "POST"])
@auth.login_required
def link_checker():
    result_data = None
    url_input = ""

    if request.method == "POST":
        if not _check_csrf():
            flash("Invalid form submission.", "error")
            return redirect(url_for("web.link_checker"))

        url_input = request.form.get("url", "").strip()
        if url_input:
            score, reasons = check_url(url_input)
            capped = min(100, score)
            level = risk_level(capped)
            result_data = {
                "url": url_input,
                "score": capped,
                "level": level,
                "reasons": reasons,
                "advice": ADVICE[level],
            }
        else:
            flash("Please enter a URL to check.", "error")

    return render_template("link_checker.html", csrf=_csrf_token(),
                           result=result_data, url_input=url_input)


# ══════════════════════════════════════════════════════════════
#  8. Report Scam  GET /report
# ══════════════════════════════════════════════════════════════

REPORT_SITES = [
    {
        "name": "Cyber Crime Portal",
        "url": "https://cybercrime.gov.in",
        "desc": "National portal for reporting cyber crimes including online fraud, OTP scams, and financial fraud.",
        "helpline": "1930",
        "tags": ["otp", "fraud", "online", "financial"],
    },
    {
        "name": "Sanchar Saathi",
        "url": "https://sancharsaathi.gov.in",
        "desc": "Report suspected fraudulent calls or SMS. Block lost/stolen SIMs and check devices registered on your mobile number.",
        "tags": ["sms", "call", "sim"],
    },
    {
        "name": "CERT-In",
        "url": "https://www.cert-in.org.in",
        "desc": "India's Computer Emergency Response Team. Report phishing websites, malware, and cybersecurity incidents.",
        "tags": ["phishing", "malware", "website"],
    },
    {
        "name": "RBI Complaint Management System",
        "url": "https://cms.rbi.org.in",
        "desc": "File complaints against banks or regulated financial entities for unauthorized transactions or fraud.",
        "tags": ["bank", "upi", "transaction", "financial"],
    },
    {
        "name": "NPCI – UPI Dispute",
        "url": "https://www.npci.org.in/who-we-are/raise-your-query",
        "desc": "Raise disputes for unauthorized UPI transactions or failed payments.",
        "tags": ["upi", "payment"],
    },
    {
        "name": "TRAI – Spam SMS / Calls",
        "url": "https://www.trai.gov.in/consumers",
        "desc": "Register complaints about unsolicited commercial calls or SMS through the DND (Do Not Disturb) registry.",
        "tags": ["sms", "call", "spam"],
    },
    {
        "name": "National Consumer Helpline",
        "url": "https://consumerhelpline.gov.in",
        "desc": "File grievances about defective products, services, or e-commerce fraud.",
        "helpline": "1800-11-4000",
        "tags": ["ecommerce", "consumer", "product"],
    },
]

LOST_MONEY_STEPS = [
    "Call the Cyber Crime helpline 1930 immediately.",
    "Contact your bank to freeze the account or block the card.",
    "File an FIR at your nearest police station or cybercrime.gov.in.",
    "Take screenshots of all messages, transaction IDs, and app screens.",
    "Do NOT delete any messages or call logs — they are evidence.",
    "Notify your telecom provider if your SIM was involved.",
    "File a complaint on the RBI CMS if the fraud involved a bank.",
]


@web_bp.route("/report")
def report():
    return render_template("report.html", sites=REPORT_SITES,
                           steps=LOST_MONEY_STEPS)


# ══════════════════════════════════════════════════════════════
#  9. History  GET /history
# ══════════════════════════════════════════════════════════════

@web_bp.route("/history")
@auth.login_required
def history():
    level_filter = request.args.get("level", "").upper()
    search_q = request.args.get("q", "").strip()

    if auth.is_admin():
        rows = storage.all_analyses()
    else:
        rows = storage.recent(limit=200, username=auth.current_user())

    if level_filter and level_filter in LEVELS:
        rows = [r for r in rows if r["level"] == level_filter]
    if search_q:
        sq = search_q.lower()
        rows = [r for r in rows if sq in (r.get("preview") or "").lower()]

    # CSV export
    if request.args.get("export") == "csv":
        def generate():
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["ID", "Date", "User", "Type", "Score", "Level", "Preview"])
            for r in rows:
                w.writerow([r["id"], r["created_at"], r["username"],
                            r.get("msg_type", "SMS"), r["score"],
                            r["level"], r["preview"]])
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        return Response(generate(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment;filename=history.csv"})

    return render_template("history.html", rows=rows, levels=LEVELS,
                           level_filter=level_filter, search_q=search_q,
                           csrf=_csrf_token())


@web_bp.route("/history/delete/<int:analysis_id>", methods=["POST"])
@auth.login_required
def history_delete(analysis_id):
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.history"))
    row = storage.get_analysis(analysis_id)
    if row and (row["username"] == auth.current_user() or auth.is_admin()):
        storage.delete_analysis(analysis_id)
        flash("Record deleted.", "success")
    else:
        flash("Not found or access denied.", "error")
    return redirect(url_for("web.history"))


# ══════════════════════════════════════════════════════════════
#  10. Scam Awareness  GET /awareness
# ══════════════════════════════════════════════════════════════

SCAM_CARDS = [
    {
        "title": "Fake KYC Update",
        "icon": "🏦",
        "example": "\"Dear customer, your bank account will be blocked. Update KYC immediately via this link.\"",
        "signs": ["Urgency to click a link", "Asks for Aadhaar / PAN / OTP", "Unofficial URL"],
        "tips": ["Banks never ask for KYC via SMS link.", "Always log in through the official app.", "Call the bank's official helpline to verify."],
    },
    {
        "title": "OTP Fraud",
        "icon": "🔑",
        "example": "\"Hi, I accidentally sent an OTP to your number. Please share it with me.\"",
        "signs": ["Stranger asking for your OTP", "Urgency / emotional pressure", "Calls from unknown numbers"],
        "tips": ["Never share OTPs with anyone — not even bank staff.", "OTPs are for your use only.", "Hang up and report to 1930."],
    },
    {
        "title": "Lottery / Prize Scam",
        "icon": "🎰",
        "example": "\"Congratulations! You won ₹25 lakh in our lucky draw. Pay ₹500 processing fee to claim.\"",
        "signs": ["Unsolicited prize notification", "Request for advance payment", "Urgency and deadline"],
        "tips": ["Legitimate lotteries do not ask for advance fees.", "You cannot win a lottery you never entered.", "Report at cybercrime.gov.in."],
    },
    {
        "title": "Courier / Parcel Scam",
        "icon": "📦",
        "example": "\"Your parcel is on hold at customs. Pay ₹1,200 duty online to release it.\"",
        "signs": ["Unexpected delivery notification", "Payment demanded upfront", "Link to unofficial site"],
        "tips": ["Verify via the official courier company's website.", "Customs duties are paid through official government portals.", "Do not click links in SMS."],
    },
    {
        "title": "Fake Job Offer",
        "icon": "💼",
        "example": "\"Work from home and earn ₹50,000/month. Register now by paying ₹999.\"",
        "signs": ["Too-good-to-be-true salary", "Registration / training fee demanded", "No verifiable company details"],
        "tips": ["Genuine employers never ask for money upfront.", "Verify the company on the MCA (Ministry of Corporate Affairs) portal.", "Research the recruiter's email domain."],
    },
    {
        "title": "UPI Refund Scam",
        "icon": "💸",
        "example": "\"I sent money to your account by mistake. Please accept the ₹10 request to return it.\"",
        "signs": ["Request to 'accept' a refund via UPI", "Victim actually pays instead of receiving", "Emotional manipulation"],
        "tips": ["Accepting a UPI request means you pay, not receive.", "Verify transactions in your UPI app before acting.", "Report fraud to NPCI."],
    },
]

QUIZ_QUESTIONS = [
    {
        "q": "\"Dear Customer, your SBI account is blocked. Click http://sbi-secure.tk to update KYC immediately.\"",
        "options": ["Genuine", "Scam"],
        "answer": 1,
        "explanation": "Scam — urgent language, unofficial domain (.tk), asks you to click a suspicious link.",
    },
    {
        "q": "\"HDFC Bank: Your OTP is 391847. Valid for 10 min. Do not share with anyone.\"",
        "options": ["Genuine", "Scam"],
        "answer": 0,
        "explanation": "Genuine — no link, no request to share, standard bank OTP format.",
    },
    {
        "q": "\"Congratulations! You have won ₹10 Lakh in our Lucky Draw! Call now to claim. Processing fee ₹500 required.\"",
        "options": ["Genuine", "Scam"],
        "answer": 1,
        "explanation": "Scam — unsolicited prize + advance fee = classic lottery scam.",
    },
    {
        "q": "\"Hi, I accidentally transferred ₹500 to your UPI. Please send it back using my UPI ID: fraud@upi\"",
        "options": ["Genuine", "Scam"],
        "answer": 1,
        "explanation": "Scam — the \"accidental transfer\" story is used to trick you into paying the scammer.",
    },
]


@web_bp.route("/awareness")
def awareness():
    return render_template("awareness.html",
                           cards=SCAM_CARDS, quiz=QUIZ_QUESTIONS)


# ══════════════════════════════════════════════════════════════
#  11. Admin Panel  GET/POST /admin
# ══════════════════════════════════════════════════════════════

@web_bp.route("/admin")
@auth.admin_required
def admin_panel():
    users = storage.all_users()
    analyses = storage.all_analyses()[:50]
    rules = storage.all_rules()
    s = stats_module.summary()
    return render_template("admin.html", users=users, analyses=analyses,
                           rules=rules, stats=s, csrf=_csrf_token(),
                           levels=LEVELS)


@web_bp.route("/admin/user/<int:uid>/toggle", methods=["POST"])
@auth.admin_required
def admin_toggle_user(uid):
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.admin_panel"))
    user = storage.get_user_by_id(uid)
    if user:
        storage.set_user_active(uid, not user["is_active"])
        action = "enabled" if not user["is_active"] else "disabled"
        flash(f"User '{user['username']}' {action}.", "success")
    return redirect(url_for("web.admin_panel"))


@web_bp.route("/admin/user/<int:uid>/delete", methods=["POST"])
@auth.admin_required
def admin_delete_user(uid):
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.admin_panel"))
    user = storage.get_user_by_id(uid)
    if user and user["username"] != auth.current_user():
        storage.delete_user(uid)
        flash(f"User '{user['username']}' deleted.", "success")
    else:
        flash("Cannot delete your own account or user not found.", "error")
    return redirect(url_for("web.admin_panel"))


@web_bp.route("/admin/rule/add", methods=["POST"])
@auth.admin_required
def admin_add_rule():
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.admin_panel"))
    name     = request.form.get("name", "").strip()
    category = request.form.get("category", "text")
    pattern  = request.form.get("pattern", "").strip()
    weight   = request.form.get("weight", "10")
    if not name or not pattern:
        flash("Name and pattern are required.", "error")
        return redirect(url_for("web.admin_panel"))
    try:
        re.compile(pattern)
        weight = int(weight)
    except Exception:
        flash("Invalid regex pattern or weight.", "error")
        return redirect(url_for("web.admin_panel"))
    storage.create_rule(name, category, pattern, weight)
    flash(f"Rule '{name}' added.", "success")
    return redirect(url_for("web.admin_panel"))


@web_bp.route("/admin/rule/<int:rule_id>/delete", methods=["POST"])
@auth.admin_required
def admin_delete_rule(rule_id):
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.admin_panel"))
    storage.delete_rule(rule_id)
    flash("Rule deleted.", "success")
    return redirect(url_for("web.admin_panel"))


@web_bp.route("/admin/rule/<int:rule_id>/toggle", methods=["POST"])
@auth.admin_required
def admin_toggle_rule(rule_id):
    if not _check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("web.admin_panel"))
    rule = storage.get_rule(rule_id)
    if rule:
        storage.update_rule(rule_id, rule["name"], rule["category"],
                            rule["pattern"], rule["weight"],
                            0 if rule["is_active"] else 1)
        flash("Rule toggled.", "success")
    return redirect(url_for("web.admin_panel"))


# ══════════════════════════════════════════════════════════════
#  12. Feedback & Help  GET/POST /feedback
# ══════════════════════════════════════════════════════════════

FAQ = [
    {"q": "Is my message stored?",
     "a": "Yes — your message is saved in the local SQLite database so you can review your history. No data is sent to external servers."},
    {"q": "How accurate is the detector?",
     "a": "It uses rule-based heuristics and URL analysis. It is a helpful first-pass tool, not a guarantee. Always verify with official channels."},
    {"q": "Can I add my own detection rules?",
     "a": "Admin users can add, edit, and disable rules from the Admin Panel (/admin)."},
    {"q": "What does the score mean?",
     "a": "0–24 = LOW risk. 25–49 = MEDIUM. 50–74 = HIGH. 75–100 = CRITICAL. Scores above 50 should be treated as suspicious."},
    {"q": "How do I report a scam to the authorities?",
     "a": "Visit the Report Scam page for direct links to official government portals."},
]


@web_bp.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "POST":
        if not _check_csrf():
            flash("Invalid form submission.", "error")
            return redirect(url_for("web.feedback"))

        rating         = request.form.get("rating", "")
        feedback_type  = request.form.get("feedback_type", "")
        analysis_id    = request.form.get("analysis_id", "") or None
        comment        = request.form.get("comment", "").strip()[:2000]
        contact_email  = request.form.get("contact_email", "").strip()[:200]
        contact_msg    = request.form.get("contact_message", "").strip()[:2000]

        username = auth.current_user() if auth.is_logged_in() else None

        storage.save_feedback(username, analysis_id, rating or None,
                              feedback_type or None, comment or None,
                              contact_email or None, contact_msg or None)
        flash("Thank you! Your feedback has been recorded.", "success")
        return redirect(url_for("web.feedback"))

    recent_id = None
    if auth.is_logged_in():
        recent_rows = storage.recent(limit=1, username=auth.current_user())
        if recent_rows:
            recent_id = recent_rows[0]["id"]

    return render_template("feedback.html", csrf=_csrf_token(),
                           faq=FAQ, recent_id=recent_id)


# ══════════════════════════════════════════════════════════════
#  JSON API  (kept for backwards compat + dashboard chart)
# ══════════════════════════════════════════════════════════════

@web_bp.route("/api/stats")
@auth.api_login_required
def api_stats():
    return jsonify(stats_module.summary())


@web_bp.route("/api/history")
@auth.api_login_required
def api_history():
    return jsonify({"items": storage.recent(username=auth.current_user())})


@web_bp.route("/api/analyze", methods=["POST"])
@auth.api_login_required
def api_analyze():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "")
    if not message or not message.strip():
        return jsonify({"error": "Message is empty."}), 400
    if len(message) > MAX_CHARS:
        return jsonify({"error": f"Message exceeds {MAX_CHARS} characters."}), 400
    score, level, reasons = analyze(message)
    aid = storage.save_analysis(auth.current_user(), message, score, level, reasons)
    return jsonify({
        "id": aid,
        "score": score,
        "level": level,
        "reasons": reasons,
        "advice": ADVICE[level],
    })
