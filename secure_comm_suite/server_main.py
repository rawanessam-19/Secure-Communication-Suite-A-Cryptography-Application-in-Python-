
"""Secure Communication Suite - Relay Server Entry Point."""

import os
import logging

from auth import authentication as auth
from keys import key_manager as km

from net.network_server import RelayServer
from net.secure_channel import ServerChannel


HOST = os.environ.get("SCS_SERVER_HOST", "127.0.0.1")
PORT = int(os.environ.get("SCS_SERVER_PORT", "5050"))

SERVER_DATA = "server_data"
SERVER_KEY_PASSPHRASE = os.environ.get("SCS_SERVER_KEY_PASSWORD")


def main():
    if not SERVER_KEY_PASSPHRASE:
        raise RuntimeError(
            "Set SCS_SERVER_KEY_PASSWORD before starting the server."
        )

    os.makedirs(SERVER_DATA, exist_ok=True)

    print("Loading server identity...")
    server_key, created = km.load_or_create_server_key(
        SERVER_KEY_PASSPHRASE,
        SERVER_DATA,
    )

    print("Server key:", "Created" if created else "Loaded")
    print("Initializing authentication service...")

    auth_service = auth.AuthService(
        os.path.join(SERVER_DATA, "users.json")
    )

    server = RelayServer(
        auth_service=auth_service,
        host=HOST,
        port=PORT,
        channel_factory=lambda: ServerChannel(server_key),
        logger=print,
    )

    try:
        server.start()
        print(f"\nSecureChat server listening on {HOST}:{PORT}")
        print("Press Ctrl+C to stop.\n")

        while True:
            import time
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping server...")

    finally:
        server.stop()
        print("Server stopped.")


if __name__ == "__main__":
    main()
