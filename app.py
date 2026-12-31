import secrets as _secrets
from datetime import timedelta

from flask import Flask, session

from config import SECRET_KEY
from storage import init_db
from web import web_bp
import seed


def create_app():
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    app.permanent_session_lifetime = timedelta(days=7)

    # On Vercel the filesystem is read-only; debug mode must be off.
    app.debug = False

    @app.before_request
    def _ensure_csrf():
        if "csrf_token" not in session:
            session["csrf_token"] = _secrets.token_hex(32)

    from auth import current_user, is_admin, is_logged_in

    @app.context_processor
    def _inject():
        return dict(
            current_user=current_user,
            is_admin=is_admin,
            is_logged_in=is_logged_in,
        )

    app.jinja_env.filters["enumerate"] = enumerate

    init_db()
    seed.run()
    app.register_blueprint(web_bp)
    return app


# Vercel's WSGI runner imports this module and looks for `app`.
app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
