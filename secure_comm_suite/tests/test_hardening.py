import os
import time
import tempfile
import unittest
from unittest import mock

from auth.authentication import AuthService
from net.network_client import NetworkClient
from net.network_server import RelayServer, SlidingWindowLimiter


class FakeClock:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


class HardeningTests(unittest.TestCase):
    def test_sliding_window_rate_limit_uses_fake_clock(self):
        clock = FakeClock()
        limiter = SlidingWindowLimiter(limit=2, window=10, clock=clock)
        self.assertTrue(limiter.allow("ip:127.0.0.1"))
        self.assertTrue(limiter.allow("ip:127.0.0.1"))
        self.assertFalse(limiter.allow("ip:127.0.0.1"))
        clock.value += 10
        self.assertTrue(limiter.allow("ip:127.0.0.1"))

    def test_unknown_user_failures_are_bounded_and_not_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "users.json")
            service = AuthService(path)
            for number in range(1100):
                service._record_failure(f"missing{number}")
            self.assertLessEqual(len(service._unknown_failures), 1024)
            self.assertEqual(service._failures, {})
            self.assertFalse(os.path.exists(path))

    def test_unauthenticated_connection_deadline_uses_server_clock(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as directory:
            service = AuthService(os.path.join(directory, "users.json"))
            server = RelayServer(service, "127.0.0.1", 0, timeout=0.05,
                                 clock=clock).start()
            self.addCleanup(server.stop)
            client = NetworkClient("127.0.0.1", server.port, timeout=1).connect()
            self.addCleanup(client.close)
            end = time.monotonic() + 2
            while not server.clients and time.monotonic() < end:
                time.sleep(0.01)
            self.assertTrue(server.clients)
            with mock.patch("net.network_server.PREAUTH_DEADLINE", 5):
                clock.value += 6
                end = time.monotonic() + 2
                while server.clients and time.monotonic() < end:
                    time.sleep(0.02)
                self.assertFalse(server.clients)

if __name__ == "__main__":
    unittest.main()
