# SecureChat — Secure Communication Suite

**Repository:** https://github.com/rawanessam-19/Secure-Communication-Suite-A-Cryptography-Application-in-Python-

A Python desktop application for authenticated communication, cryptographic key management, message exchange, integrity checking, and protected files. The project combines a Tkinter client interface, application/session management, cryptographic services, and a TCP client/server architecture.

Every command in this README is run from the `secure_comm_suite` folder (the folder that contains `main_client.py`, `server_main.py` and `requirements.txt`).

## 1. Main capabilities

- User registration and password-based login.
- Public-key identity and fingerprint display.
- Trusted-contact management and public-key import.
- Message exchange through the TCP client/server architecture.
- Message history and offline message delivery through the server-side message store.
- Message replies and reactions.
- SHA-256 integrity calculation and verification.
- Password-protected file encryption and decryption through File Vault.
- Session lifecycle handling, including logout and expiry handling.
- Security activity view for selected events during the current UI session.

The Security Activity view in the client shows events from the current session only; the server keeps its own security audit log.

## 2. Requirements

- Windows 10/11 (the commands below use PowerShell).
- Python 3.10 or later.
- Project dependencies listed in `requirements.txt` (PyCryptodome and pytest).
- Two user accounts for the multi-client demonstration (they can be registered from the login window).

Check your Python installation:

```powershell
python --version
python -m pip --version
```

## 3. Get the project ready

Open PowerShell and move to the `secure_comm_suite` folder:

```powershell
cd "PATH\TO\Secure-Communication-Suite\secure_comm_suite"
```

Replace `PATH\TO` with the folder where you extracted the project.

### Optional: create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run the Python executable inside `.venv` directly.

### Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 4. Start the server

Open **PowerShell Window 1** in the `secure_comm_suite` folder and run:

```powershell
$secure = Read-Host "Enter the server private-key password" -AsSecureString
$env:SCS_SERVER_KEY_PASSWORD = (New-Object System.Net.NetworkCredential("", $secure)).Password

if ($env:SCS_SERVER_KEY_PASSWORD) {
    "Password configured"
} else {
    "Password missing"
}

python server_main.py
```

Enter the password when prompted. On the first start the server creates its RSA key pair and stores the private key encrypted with this password; later starts must use the same password. Keep the server window open while clients are connected. Never put the password in source code, screenshots, or version control.

## 5. Start client instances

Each client runs in a **separate PowerShell window** opened in the `secure_comm_suite` folder:

```powershell
python main_client.py
```

Repeat this command in another PowerShell window to start a second client.

- Register a new account from the login window, or sign in with an existing one.
- Use a different account for each client.
- Both clients connect to the server at `127.0.0.1:5050` by default (change it with the `SCS_SERVER_HOST` and `SCS_SERVER_PORT` environment variables).

## 6. Multi-client demonstration and manual tests

### A. Inspect public keys

Replace `<username>` with the account whose public key you want to inspect:

```powershell
Get-Content ".\client_data\<username>\public_key.pem" -Raw
```

For example, for an account named `alice`:

```powershell
Get-Content ".\client_data\alice\public_key.pem" -Raw
```

Public keys may be shared. **Never share, upload, or commit `private_key.pem`.**

### B. Add and verify trusted contacts

1. Sign in to the first client.
2. Open **Trusted Contacts** and add the second account.
3. Import that account's public PEM key.
4. On the second client, add the first account and import its public key.
5. Compare the displayed fingerprints using a separate trusted channel.

Importing a public key does not, by itself, prove that it belongs to the intended person. Verify its fingerprint independently.

### C. Test online messaging

1. Keep the server running and both clients signed in.
2. Send a message from the first account to the second.
3. Confirm that the recipient receives it.
4. Reply from the second account.
5. Confirm that the original sender receives the reply.
6. Test the per-message reply and reaction controls.

### D. Test offline messaging

1. Log out or close the recipient's client.
2. Keep the server and sender online.
3. Send a message to the offline recipient.
4. Sign in again as the recipient.
5. Confirm that the pending message is delivered once.

### E. Test integrity checking

1. Open **Integrity Checker**.
2. Calculate the SHA-256 digest of a sample text or file.
3. Modify the input.
4. Verify the digest again.
5. Confirm that the changed content produces a mismatch.

### F. Test File Vault

1. Open **File Vault**.
2. Select a non-sensitive test file.
3. Encrypt it using a test password.
4. Decrypt it using the correct password.
5. Confirm that an incorrect password is rejected.
6. Compare the recovered file with the original.

Use copies of test files, not the only copy of important data.

## 7. Automated tests and demonstrations

Run the whole suite; pytest reports the current number of collected and passed tests (the GUI tests open a window and may ask you to confirm the logout dialog):

```powershell
python -m pytest -q --basetemp=.pytest-run
```

The relay binds to `127.0.0.1` by default. To listen on another interface, pass `--host`; for example, `python server_main.py --host 192.168.1.10`. Binding to `0.0.0.0` exposes the service on every interface and should only be used on a network you intend to serve.

Run a single test file, for example the secure-channel tests:

```powershell
python -m pytest tests/test_secure_channel.py -v --basetemp=.pytest-run
```

Show the corrected course-skeleton encryption pipeline:

```powershell
py -m demos.demo_crypto_workers
```

Other demonstration scripts are in `demos/` and run the same way, for example `py -m demos.demo_network`.

The saved output of the final full run is in `docs/phase4/final_test_results.txt`.

## 8. Project layout

```
README.md
docs/                      specification, phase reports, slides and test evidence
  phase1/  phase2/  phase3/  phase4/  final/
secure_comm_suite/         the application (run every command from here)
  main_client.py           starts a desktop client
  server_main.py           starts the TCP relay server
  config.py                shared crypto parameters
  requirements.txt
  crypto/                  AES-EAX, RSA (OAEP/PSS), SHA-256, message signing
  keys/                    key pairs, session keys, trusted contacts
  auth/                    password authentication (server + client)
  net/                     framing, secure channel, network client, relay server
  storage/                 message store, audit log, file vault
  app/                     SessionController, end-to-end message service,
                           Encrypt/Decrypt tool, skeleton crypto workers
  gui/                     Tkinter windows
  demos/                   demonstration scripts
  tests/                   automated tests
  client_data/ server_data/  created at run time, never committed
```

| File | Responsibility |
|---|---|
| `main_client.py` | Starts a desktop client |
| `server_main.py` | Starts the TCP server |
| `gui/app.py` | Creates the Tkinter root and manages login/workspace transitions |
| `gui/login_window.py` | Login and registration interface |
| `gui/main_window.py` | Main workspace and feature pages |
| `app/controller.py` | Coordinates authentication, sessions, and application services |
| `app/message_service.py` | End-to-end message encryption (AES-EAX + RSA-OAEP key exchange + SHA-256) |
| `net/network_client.py` | Client-side TCP communication |
| `net/network_server.py` | Server-side TCP communication |
| `net/secure_channel.py` | Secure client-server channel |
| `storage/message_store.py` | Server-side message persistence and pending-message handling |
| `storage/file_vault.py` | File encryption/decryption workflow |
| `keys/key_manager.py` | Key pairs, session keys and trusted-contact key management |
| `auth/authentication.py` | Password hashing, accounts, lockout and session tokens |
| `crypto/` | Cryptographic building blocks |

## 9. Security notes

- Algorithms: AES-128-EAX, RSA-2048 with OAEP (key transport) and PSS (signatures), SHA-256, and PBKDF2-HMAC-SHA256 with 600,000 iterations for passwords.
- Private keys, passwords and the server key password are secrets; share public keys only and verify fingerprints out-of-band.
- Never commit private keys, account data (`client_data/`, `server_data/`), passwords, or real user messages.
- The suite protects the communication and file workflows of this application. It is **not** a general-purpose VPN, HTTPS proxy, or security layer for other internet applications.

## 10. Troubleshooting

### `python` is not recognized

Install Python and make sure it is on your PATH. Reopen PowerShell and check:

```powershell
python --version
```

### A dependency is missing

Activate the virtual environment (if used), then run:

```powershell
python -m pip install -r requirements.txt
```

### The server stops with "Set SCS_SERVER_KEY_PASSWORD"

Run the password commands in Section 4 in the same PowerShell window before `python server_main.py`.

### The client cannot connect

- Confirm that `server_main.py` is still running.
- Confirm that client and server use the same host and port.
- Check firewall settings where applicable.
- Review the server and client terminal output for the actual connection error.

### A test command cannot find a file

Make sure PowerShell is in the `secure_comm_suite` folder — the folder containing `main_client.py`, `server_main.py`, and `requirements.txt`.
