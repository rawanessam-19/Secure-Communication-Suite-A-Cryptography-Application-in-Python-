from auth import authentication as auth

MAX_FIELD_LENGTH = 16 * 1024


def _fail(reason, message, **extra):
    return dict({"type": "AUTH_FAIL", "reason": reason, "message": message},
                **extra)


def _error(code, message):
    return {"type": "ERROR", "code": code, "message": message}


def _text_fields(message, *names):
    values = []
    for name in names:
        value = message.get(name)
        if not isinstance(value, str) or len(value) > MAX_FIELD_LENGTH:
            raise ValueError(name)
        values.append(value)
    return values


def handle_auth_request(service, message, connection_id=None):
    if not isinstance(message, dict):
        return _error("bad_request", "Malformed request")
    kind = message.get("type")
    try:
        if kind == "REGISTER":
            username, password, public_key = _text_fields(
                message, "username", "password", "public_key")
            return _register(service, username, password, public_key)
        if kind == "LOGIN":
            username, password = _text_fields(message, "username", "password")
            return _login(service, username, password, connection_id)
        if kind == "LOGOUT":
            (token,) = _text_fields(message, "token")
            service.logout(token)
            return {"type": "LOGOUT_OK"}
    except ValueError:
        return _error("bad_request", "Malformed request")
    except Exception:
        return _error("server_error", "The server could not process the "
                                      "request")
    return _error("bad_request", "Unknown request type")


def _register(service, username, password, public_key):
    try:
        fp = service.register(username, password, public_key)
    except auth.CredentialError as e:
        return _fail("invalid_credentials", str(e))
    except auth.RegistrationError as e:
        reason = ("username_taken" if "taken" in str(e)
                  else "invalid_public_key")
        return _fail(reason, str(e))
    return {"type": "REGISTER_OK", "fingerprint": fp}


def _login(service, username, password, connection_id):
    try:
        token = service.verify_login(username, password, connection_id)
    except auth.AccountLockedError as e:
        return _fail("locked", str(e), seconds_left=e.seconds_left)
    except auth.LoginError:
        return _fail("login_failed", auth.GENERIC_LOGIN_ERROR)
    return {"type": "AUTH_OK", "token": token}
