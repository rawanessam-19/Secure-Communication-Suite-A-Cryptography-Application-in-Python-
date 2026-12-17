import json
import os
import shutil
import tempfile

from auth import authentication as auth
from keys import key_manager as km

base = tempfile.mkdtemp()
users_file = os.path.join(base, "server_data", "users.json")
service = auth.AuthService(users_file)
PASSWORD = "Alice#Pass2026"

print("=" * 64)
print("AUTHENTICATION MODULE DEMONSTRATION")
print("=" * 64)

print("\n[1] CREDENTIAL RULES")
for username, password in (("al", PASSWORD), ("alice", "short1"),
                           ("alice", "onlyletters")):
    try:
        auth.validate_credentials(username, password)
    except auth.CredentialError as e:
        print(f"  {username!r:9} {password!r:15} -> {e}")

print("\n[2] REGISTRATION")
public_pem = km.create_identity("alice", PASSWORD,
                                os.path.join(base, "client_data"))
fp = service.register("alice", PASSWORD, public_pem)
print("  alice registered, key fingerprint =", fp[:39] + "...")
with open(users_file, encoding="utf-8") as f:
    record = json.load(f)["users"]["alice"]
print("  stored fields     :", ", ".join(sorted(record)))
print("  salt              :", record["salt"])
print("  password_hash     :", record["password_hash"][:32] + "...")
print("  iterations        :", record["iterations"])
print("  password in file? :", PASSWORD in json.dumps(record))
try:
    service.register("Alice", "Other#Pass99", public_pem)
except auth.RegistrationError as e:
    print("  register 'Alice'  -> RegistrationError:", e)

print("\n[3] LOGIN AND SESSION TOKEN")
token = service.verify_login("alice", PASSWORD, connection_id="conn-1")
print("  correct password  -> token", token[:16] + "... (%d chars)" % len(token))
print("  request on conn-1 -> user =", service.validate_token(token, "conn-1"))
try:
    service.validate_token(token, "conn-2")
except auth.SessionError as e:
    print("  same token, conn-2-> SessionError:", e, "(token revoked)")

token = service.verify_login("alice", PASSWORD, connection_id="conn-1")
service.logout(token)
try:
    service.validate_token(token, "conn-1")
except auth.SessionError as e:
    print("  after logout      -> SessionError:", e)

print("\n[4] GENERIC ERRORS AND ACCOUNT LOCKOUT")
for user in ("mallory", "alice"):
    try:
        service.verify_login(user, "Wrong#Pass1")
    except auth.LoginError as e:
        print(f"  {user:8} wrong password -> LoginError: {e}")
for attempt in range(2, 6):
    try:
        service.verify_login("alice", "Wrong#Pass1")
    except auth.LoginError:
        pass
print("  after 5 failures, locked =", service.is_locked("alice"))
try:
    service.verify_login("alice", PASSWORD)
except auth.AccountLockedError as e:
    print("  correct password  -> AccountLockedError:", e)

print("\n[5] PRIVATE KEY UNLOCKED AFTER LOGIN")
key = km.load_identity("alice", PASSWORD, os.path.join(base, "client_data"))
print("  load_identity     -> RSA-%d private key, fingerprint matches: %s"
      % (key.size_in_bits(), km.fingerprint(key) == fp))

print("\n[6] AUDIT LOG (server_data/audit.log)")
for line in service.audit.read_lines():
    print("  " + line)

print("\n" + "=" * 64)
print("DEMONSTRATION COMPLETED")
print("=" * 64)

shutil.rmtree(base)
