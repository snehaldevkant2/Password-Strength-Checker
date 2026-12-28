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


def test_password_length_boundaries_are_valid():
    client = __import__("app").app.test_client()
    password_12 = "A1!" + ("x" * 9)
    password_25 = "A1!" + ("x" * 22)

    response_12 = client.post("/analyze", json={
        "password": password_12,
        "session_id": "boundary-test-12",
        "previous_password_hashes": [],
    })
    response_25 = client.post("/analyze", json={
        "password": password_25,
        "session_id": "boundary-test-25",
        "previous_password_hashes": [],
    })

    assert response_12.status_code == 200
    assert response_25.status_code == 200

    app_module = __import__("app")
    with app_module.app.app_context():
        for session_id in ("boundary-test-12", "boundary-test-25"):
            record = app_module.AnalysisHistory.query.filter_by(
                session_id=session_id
            ).first()
            if record is not None:
                app_module.db.session.delete(record)
        app_module.db.session.commit()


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


def test_history_route():
    client = __import__("app").app.test_client()
    response = client.get("/history")
    assert response.status_code == 200


def test_settings_route():
    client = __import__("app").app.test_client()
    get_response = client.get("/settings")
    assert get_response.status_code == 200

    post_response = client.post("/settings", data={
        "session_id": "test-session",
        "theme": "dark",
        "show_suggestions": "on",
        "enable_password_generator": "on",
    })
    assert post_response.status_code == 200

    app_module = __import__("app")
    with app_module.app.app_context():
        record = app_module.ApplicationSettings.query.filter_by(
            session_id="test-session"
        ).first()
        assert record is not None
        assert record.theme == "dark"
        app_module.db.session.delete(record)
        app_module.db.session.commit()


def test_valid_analysis_is_saved_without_password():
    app_module = __import__("app")
    client = app_module.app.test_client()
    password = "Unique!Test1234"

    response = client.post("/analyze", json={
        "password": password,
        "session_id": "database-test-session",
        "previous_password_hashes": [],
    })

    assert response.status_code == 200
    with app_module.app.app_context():
        record = app_module.AnalysisHistory.query.filter_by(
            session_id="database-test-session"
        ).first()
        assert record is not None
        assert record.password_length == len(password)
        assert record.strength_level in ("Weak", "Medium", "Strong")
        app_module.db.session.delete(record)
        app_module.db.session.commit()


def test_database_has_no_password_column():
    app_module = __import__("app")
    with app_module.app.app_context():
        columns = {
            column.name
            for column in app_module.AnalysisHistory.__table__.columns
        }

    assert "password" not in columns
    assert "password_hash" not in columns
