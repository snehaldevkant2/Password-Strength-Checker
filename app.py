from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from flask_sqlalchemy import SQLAlchemy

from analyzer.password_checker import analyze_password


BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///password-checker.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)


class AnalysisHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), nullable=False)
    password_length = db.Column(db.Integer, nullable=False)
    strength_level = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ApplicationSettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), unique=True, nullable=False)
    theme = db.Column(db.String(20), nullable=False, default="light")
    show_suggestions = db.Column(db.Boolean, nullable=False, default=True)
    enable_password_generator = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 25
DEFAULT_SESSION_ID = "anonymous-browser-session"


with app.app_context():
    db.create_all()


@app.get("/")
def index():
    return render_template("home.html")


@app.get("/checker")
def checker():
    return render_template("index.html")


@app.get("/about")
def about():
    return render_template("about.html")


@app.get("/history")
def history():
    records = AnalysisHistory.query.order_by(
        AnalysisHistory.created_at.desc()
    ).limit(50).all()
    return render_template("history.html", records=records)


@app.route("/settings", methods=["GET", "POST"])
def settings():
    session_id = request.values.get("session_id", DEFAULT_SESSION_ID)
    settings_record = ApplicationSettings.query.filter_by(
        session_id=session_id
    ).first()

    if request.method == "POST":
        if settings_record is None:
            settings_record = ApplicationSettings(session_id=session_id)
            db.session.add(settings_record)

        settings_record.theme = request.form.get("theme", "light")
        settings_record.show_suggestions = "show_suggestions" in request.form
        settings_record.enable_password_generator = "enable_password_generator" in request.form
        db.session.commit()

    if settings_record is None:
        settings_record = ApplicationSettings(
            session_id=session_id,
            theme="light",
            show_suggestions=True,
            enable_password_generator=True,
        )

    return render_template("settings.html", settings=settings_record)


@app.post("/analyze")
def analyze():
    payload = request.get_json(silent=True) or {}
    password = payload.get("password", "")

    if not isinstance(password, str):
        return jsonify({"error": "Password must be a string."}), 400

    if not password:
        return jsonify({"error": "Enter a password to analyze."}), 400

    password_length = len(password)
    if password_length < MIN_PASSWORD_LENGTH:
        return jsonify({
            "error": f"Password must contain at least {MIN_PASSWORD_LENGTH} characters."
        }), 400

    if password_length > MAX_PASSWORD_LENGTH:
        return jsonify({
            "warning": "Password exceeds the limit! As a human being, it is hard to remember such a long password."
        }), 400

    previous_password_hashes = payload.get("previous_password_hashes", [])
    if not isinstance(previous_password_hashes, list):
        previous_password_hashes = []
    session_id = payload.get("session_id", DEFAULT_SESSION_ID)
    if not isinstance(session_id, str) or not session_id:
        session_id = DEFAULT_SESSION_ID
    session_id = session_id[:100]

    result = analyze_password(
        password,
        previous_password_hashes=previous_password_hashes,
    )
    if result["was_previously_used"]:
        return jsonify({
            "error": "This password is already used. Please choose another password."
        }), 409

    record = AnalysisHistory(
        session_id=session_id,
        password_length=result["length"],
        strength_level=result["strength"],
    )
    db.session.add(record)
    db.session.commit()

    return jsonify(result)


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)


