
"""Secure Communication Suite - Network Client Entry Point."""

import os

from app.controller import SessionController
from auth.auth_client import AuthClient
from gui.app import run
from net.network_client import ServerTransport
from net.secure_channel import ClientChannel, KnownServers


SERVER_HOST = os.environ.get("SCS_SERVER_HOST", "127.0.0.1")
SERVER_PORT = int(os.environ.get("SCS_SERVER_PORT", "5050"))
SERVER_ID = f"{SERVER_HOST}:{SERVER_PORT}"


def main():
    known_servers = KnownServers("client_data")

    def create_secure_channel():
        return ClientChannel(
            server_id=SERVER_ID,
            known_servers=known_servers,
        )

    transport = ServerTransport(
        host=SERVER_HOST,
        port=SERVER_PORT,
        channel_factory=create_secure_channel,
    )

    controller = SessionController(AuthClient(transport))

    try:
        run(controller)
    finally:
        try:
            if controller.is_logged_in:
                controller.logout()
        finally:
            transport.close()


if __name__ == "__main__":
    main()
