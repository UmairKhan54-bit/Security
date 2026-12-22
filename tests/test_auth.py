from src.auth import authenticate, hash_password, verify_password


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
