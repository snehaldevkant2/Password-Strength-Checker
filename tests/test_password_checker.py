from analyzer.password_checker import analyze_password


def test_empty_password_is_weak():
    result = analyze_password("")
    assert result["length"] == 0
    assert result["strength"] == "Weak"


def test_common_password_is_weak():
    result = analyze_password("123456")
    assert result["is_common"] is True
    assert result["strength"] == "Weak"


def test_long_diverse_password_is_strong():
    result = analyze_password("River!Cloud76Garden")
    assert result["strength"] == "Strong"
    assert result["score"] >= 65


def test_sequential_pattern_is_detected():
    result = analyze_password("abc123Hello")
    assert result["patterns"]


def test_unicode_password_is_handled():
    result = analyze_password("P@sswörd-安全")
    assert result["length"] == 11
    assert result["has_special_character"] is True


def test_application_rejects_password_below_minimum_length():
    client = __import__("app").app.test_client()
    response = client.post("/analyze", json={"password": "Short1!"})
    assert response.status_code == 400
    assert "at least 12" in response.get_json()["error"]


def test_application_rejects_password_above_maximum_length():
    client = __import__("app").app.test_client()
    response = client.post("/analyze", json={"password": "A1!" + ("x" * 23)})
    assert response.status_code == 400
    assert "Password exceeds the limit" in response.get_json()["warning"]


def test_previously_used_password_is_detected():
    import hashlib

    password = "Unique!Password123"
    previous_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    result = analyze_password(password, [previous_hash])
    assert result["was_previously_used"] is True
    assert "Please choose another password" in result["suggestions"][0]


def test_home_and_checker_routes():
    client = __import__("app").app.test_client()
    assert client.get("/").status_code == 200
    assert client.get("/checker").status_code == 200
    assert client.get("/about").status_code == 200
