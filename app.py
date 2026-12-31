from datetime import timedelta
from flask import Flask
from config import SECRET_KEY
from storage import init_db
from web import web_bp
import seed


def create_app():
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    app.permanent_session_lifetime = timedelta(days=7)

    # CSRF token helper available in every template
    import secrets as _secrets
    @app.before_request
    def _ensure_csrf():
        from flask import session
        if "csrf_token" not in session:
            session["csrf_token"] = _secrets.token_hex(32)

    # Inject helpers into Jinja2 globals
    from auth import current_user, is_admin, is_logged_in
    @app.context_processor
    def _inject():
        return dict(
            current_user=current_user,
            is_admin=is_admin,
            is_logged_in=is_logged_in,
        )

    # Custom Jinja2 filter: enumerate() for templates
    app.jinja_env.filters["enumerate"] = enumerate

    init_db()
    seed.run()
    app.register_blueprint(web_bp)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
