# SecureChat — Secure Communication Suite

A Python desktop application for authenticated communication, cryptographic key management, message exchange, integrity checking, and protected files. The project combines a Tkinter client interface, application/session management, cryptographic services, and a TCP client/server architecture.

This README is written for **all project team members**. Replace the example project path and account placeholders with the values configured on your own computer. Do not rely on another member's local usernames, passwords, or file paths.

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

The Security Activity view is session-local; it is not a permanent audit log.

## 2. Requirements

- Windows 10/11 (the commands below use PowerShell).
- Python version supported by the project environment.
- PowerShell.
- Project dependencies listed in `requirements.txt`.
- At least two registered test accounts for the multi-client demonstration.

Check your Python installation:

```powershell
python --version
python -m pip --version
```

## 3. Get the project ready

Open PowerShell and move to the directory where **you** have the project:

```powershell
cd "PATH\TO\secure_comm_suite"
```

Replace `PATH\TO\secure_comm_suite` with your actual project directory.

### Optional: create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use the Python executable inside `.venv` directly or follow your team's approved environment setup instructions.

### Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 4. Start the server

Open **PowerShell Window 1**. Navigate to the project root and run:

```powershell
cd "PATH\TO\secure_comm_suite"

$secure = Read-Host "Enter the server private-key password" -AsSecureString
$env:SCS_SERVER_KEY_PASSWORD = (New-Object System.Net.NetworkCredential("", $secure)).Password

if ($env:SCS_SERVER_KEY_PASSWORD) {
    "Password configured"
} else {
    "Password missing"
}

python server_main.py
```

Keep the server window open while clients are connected. Enter the password when prompted. Do not put the password directly in source code, README files, screenshots, or version control.

The server password must be the one configured for the server private key in your team's test environment.

## 5. Start client instances

Each client runs in a **separate PowerShell window**. For every client:

```powershell
cd "PATH\TO\secure_comm_suite"
python main_client.py
```

Repeat this command in another PowerShell window to start a second client instance.

- Sign in with an account that is registered and configured on your machine/server.
- Use a different test account for each client instance.
- Each team member should use their own authorized test credentials.
- Do not copy another team member's passwords or private-key files.

Both clients must use the same server configuration and be able to reach the server.

## 6. Multi-client demonstration and manual tests

### A. Inspect public keys

Replace `<username>` with the local account whose public key you want to inspect:

```powershell
Get-Content ".\client_data\<username>\public_key.pem" -Raw
```

For example, if your test account is named `alice`, use:

```powershell
Get-Content ".\client_data\alice\public_key.pem" -Raw
```

Public keys may be shared. **Never share, upload, or commit `private_key.pem`.**

### B. Add and verify trusted contacts

1. Sign in to the first client.
2. Open **Trusted Contacts** and add the second test account.
3. Import that account's public PEM key.
4. On the second client, add the first account and import its public key.
5. Compare the displayed fingerprints using a separate trusted communication channel.

Importing a public key does not, by itself, prove that it belongs to the intended person. Verify its fingerprint independently.

### C. Test online messaging

1. Keep the server running and both clients signed in.
2. Send a message from the first test account to the second.
3. Confirm that the recipient receives it.
4. Reply from the second account.
5. Confirm that the original sender receives the reply.
6. If applicable, test the per-message reply and reaction controls.

### D. Test offline messaging

1. Log out or close the recipient's client.
2. Keep the server and sender online.
3. Send a message to the offline recipient.
4. Sign in again as the recipient.
5. Check whether the pending message is delivered.
6. Confirm that it is not displayed more than once.

### E. Test integrity checking

1. Open **Integrity Checker**.
2. Calculate the SHA-256 digest of a sample text or supported input.
3. Modify the input.
4. Calculate or verify the digest again.
5. Confirm that the changed content produces a mismatch.

### F. Test File Vault

1. Open **File Vault**.
2. Select a non-sensitive test file.
3. Encrypt it using a test password.
4. Decrypt it using the correct password.
5. Confirm that an incorrect password is rejected.
6. Compare the recovered file with the original.

Use copies of test files. Do not experiment with the only copy of important data.

## 7. Automated tests and syntax validation

Run the whole suite (452 tests on the final revision; the GUI tests open a window and may ask you to confirm the logout dialog):

```powershell
py -m pytest -q
```

Show the corrected course-skeleton encryption pipeline:

```powershell
py -m demos.demo_crypto_workers
```

Run the focused message-store tests:

```powershell
python -m pytest tests/test_message_store.py -v
```

Run the secure-channel tests:

```powershell
python -m pytest tests/test_secure_channel.py -v
```

Run the session-controller, file-vault, and secure-channel tests:

```powershell
python -m pytest tests/test_session_controller.py tests/test_file_vault.py tests/test_secure_channel.py -v
```

Run the message-store and network-server tests:

```powershell
python -m pytest tests/test_message_store.py tests/test_network_server.py -v
```

Compile the main integration modules:

```powershell
python -m py_compile net/network_server.py net/network_client.py app/controller.py gui/main_window.py storage/message_store.py
```

No output from `py_compile` indicates that the listed files compiled without a syntax error.

**Important:** Test results depend on the exact code revision and local environment. Each team member should record the command, date, commit/revision, and actual output. Do not copy a previous test result and present it as a fresh run.

## 8. Project layout

```
README.md
docs/                      specification, phase reports and test evidence
  phase1/  phase2/  phase3/  phase4/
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
  demos/                   demonstration scripts (py -m demos.demo_network)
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

Run a demonstration script from `secure_comm_suite`, for example:

```powershell
python -m demos.demo_network
```

## 9. Security and collaboration notes

- Treat private keys, passwords, and environment variables as secrets.
- Share public keys only; verify fingerprints out-of-band.
- Never commit private keys, local account data, passwords, or real user messages.
- Use test accounts and non-sensitive sample files/messages for demonstrations.
- Do not overwrite another team member's local configuration or private-key files.
- Coordinate changes through the team's version-control workflow and review changes before merging.
- Record test results against the commit or revision that was actually tested.
- The suite protects the communication and file workflows implemented by this application. It is **not** a general-purpose VPN, HTTPS proxy, or automatic security layer for arbitrary third-party internet applications.
- Confirm exact cryptographic algorithms, modes, key sizes, and protocol settings from the final source/configuration before describing them in a presentation or report.

## 10. Phase 4 team checklist

- [ ] Each team member can install dependencies and start a client.
- [ ] The server starts with the configured private-key password.
- [ ] At least two test clients can connect to the same server.
- [ ] Public-key import and fingerprint verification are demonstrated.
- [ ] Online and offline message delivery are demonstrated.
- [ ] Integrity Checker and File Vault workflows are demonstrated.
- [ ] Relevant automated tests are run and their outputs are saved.
- [ ] UI pages are checked on the final code revision.
- [ ] Changes are committed to version control and reviewed.
- [ ] Team-meeting decisions and action items are recorded.
- [ ] The Phase 4 presentation and live demonstration are prepared.
- [ ] The final report and test evidence refer to the same code revision.

## 11. Troubleshooting

### `python` is not recognized

Install Python and ensure it is available on your PATH. Reopen PowerShell and check:

```powershell
python --version
```

### A dependency is missing

From the project root, activate the intended virtual environment (if used), then run:

```powershell
python -m pip install -r requirements.txt
```

### The client cannot connect

- Confirm that `server_main.py` is still running.
- Confirm that client and server use the intended host and port configuration.
- Check firewall/network settings where applicable.
- Review the server and client terminal output for the actual connection error.

### A test command cannot find a file

Make sure PowerShell is currently in the project root—the directory containing `main_client.py`, `server_main.py`, and `requirements.txt`.

---

**For all team members:** use your own project path, authorized account credentials, and local environment configuration. The example names and paths in this README are placeholders, not required account names.
