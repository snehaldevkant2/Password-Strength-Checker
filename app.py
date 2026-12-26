from pathlib import Path

from flask import Flask, jsonify, render_template, request

from analyzer.password_checker import analyze_password


BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 25


@app.get("/")
def index():
    return render_template("home.html")


@app.get("/checker")
def checker():
    return render_template("index.html")


@app.get("/about")
def about():
    return render_template("about.html")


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

    result = analyze_password(
        password,
        previous_password_hashes=previous_password_hashes,
    )
    if result["was_previously_used"]:
        return jsonify({
            "error": "This password is already used. Please choose another password."
        }), 409

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)
