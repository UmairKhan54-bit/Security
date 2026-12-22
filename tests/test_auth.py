from src.auth import authenticate, hash_password, validate_users, verify_password


def test_password_hash_and_authentication():
    encoded = hash_password("Correct-Horse-Battery-42!")
    assert verify_password("Correct-Horse-Battery-42!", encoded)
    assert not verify_password("wrong-password", encoded)
    users = [{"username": "analyst1", "password_hash": encoded, "role": "analyst"}]
    assert authenticate("ANALYST1", "Correct-Horse-Battery-42!", users)["role"] == "analyst"
    assert authenticate("analyst1", "wrong-password", users) is None


def test_password_minimum_length_and_invalid_role():
    try:
        hash_password("short")
        assert False, "Expected short password rejection"
    except ValueError:
        pass
    encoded = hash_password("Another-Strong-Password-42!")
    assert authenticate("user", "Another-Strong-Password-42!", [
        {"username": "user", "password_hash": encoded, "role": "superuser"}
    ]) is None


def test_user_configuration_validation_and_duplicate_detection():
    encoded = hash_password("Unique-Admin-Password-2026!")
    users, errors = validate_users([
        {"username": "admin", "password_hash": encoded, "role": "ADMIN"},
        {"username": "ADMIN", "password_hash": encoded, "role": "viewer"},
    ])
    assert len(users) == 1
    assert users[0]["role"] == "admin"
    assert any("Duplicate username" in error for error in errors)


def test_user_configuration_rejects_bad_hash_and_unknown_role():
    users, errors = validate_users([
        {"username": "bad", "password_hash": "plaintext-password", "role": "root"}
    ])
    assert users == []
    assert len(errors) == 2


def test_authentication_ignores_malformed_user_entries():
    encoded = hash_password("Another-Unique-Password-2026!")
    users = [None, "bad-entry", {"username": "viewer", "password_hash": encoded, "role": "viewer"}]
    assert authenticate("viewer", "Another-Unique-Password-2026!", users)["role"] == "viewer"
