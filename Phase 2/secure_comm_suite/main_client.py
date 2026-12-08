"""
main_client.py - Starts the SecureChat client (CSE461, Phase 4)

    python main_client.py

LOCAL MODE: the network layer (secure channel and relay server) is not
built yet, so the client talks to an AuthService running in the same
process through LocalTransport. Accounts are stored in
server_data/users.json and keys in client_data/<username>/, both in the
current folder. When the network layer is ready, only the transport below
changes; the login window, AuthClient and SessionController stay the same.
"""

import os

from app.controller import SessionController
from auth.auth_client import AuthClient, LocalTransport
from authentication import AuthService
from gui.app import run
from key_manager import DEFAULT_CLIENT_DIR

SERVER_DATA_DIR = "server_data"


def main():
    service = AuthService(os.path.join(SERVER_DATA_DIR, "users.json"))
    transport = LocalTransport(service)
    controller = SessionController(AuthClient(transport, DEFAULT_CLIENT_DIR))
    try:
        run(controller)
    finally:
        transport.close()


if __name__ == "__main__":
    main()
