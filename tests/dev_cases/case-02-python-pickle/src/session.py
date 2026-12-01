"""Session cookie loader (dev case 02) — VULNERABLE on purpose."""
import pickle


def load_session(blob):
    # Untrusted bytes straight into pickle: __reduce__ gives code execution.
    return pickle.loads(blob)


def handle_cookie(cookie_bytes):
    session = load_session(cookie_bytes)
    return session.get("user") if isinstance(session, dict) else None
