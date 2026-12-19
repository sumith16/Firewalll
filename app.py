"""
Application entry point for:
Advanced Firewall Rule Simulation and Packet Filtering System
Runs locally on http://127.0.0.1:5000
"""

import os
import secrets
from datetime import timedelta
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from backend.routes import api_bp, pages_bp
from backend.utils import init_database


def create_app(db_path: str = None) -> Flask:
    """Create and configure the Flask application."""
    if db_path:
        import backend.utils as utils_mod

        utils_mod.DB_PATH = db_path
        init_database(db_path=db_path)
    else:
        init_database()

    app = Flask(__name__, static_folder=None)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.secret_key = os.environ.get("FIREWALL_SECRET_KEY") or secrets.token_hex(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

    app.register_blueprint(api_bp)
    app.register_blueprint(pages_bp)
    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    print("=" * 70)
    print("  Advanced Firewall Rule Simulation and Packet Filtering System")
    print(f"  SOC Console URL : http://{host}:{port}")
    print("  Direct Access   : Enabled (No Login Required)")
    print("=" * 70)
    app.run(host=host, port=port, debug=False, threaded=True)
