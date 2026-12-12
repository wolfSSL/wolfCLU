#!/usr/bin/env python3
"""TLS server/client communication test for wolfCLU."""

import os
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wolfclu_test import WOLFSSL_BIN, CERTS_DIR, test_main, find_free_port


class ServerClientTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not os.path.isdir(CERTS_DIR):
            raise unittest.SkipTest("certs directory not found")

        config_log = os.path.join(".", "config.log")
        if os.path.isfile(config_log):
            with open(config_log, "r") as f:
                if "disable-filesystem" in f.read():
                    raise unittest.SkipTest("filesystem support disabled")

    def test_help(self):
        """s_server -help prints usage and exits cleanly."""
        for flag in ("-help", "-h"):
            r = subprocess.run(
                [WOLFSSL_BIN, "s_server", flag],
                capture_output=True, text=True, stdin=subprocess.DEVNULL,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("s_server", r.stdout + r.stderr)

    def _run_server_client(self, client_ca):
        """Run s_server for one connection and an s_client using client_ca.

        Exercises the -CAfile, -version, -naccept and -www argument-parsing
        branches in clu_server_setup.c in addition to the basic handshake.
        Returns (server returncode, client CompletedProcess).
        """
        readyfile = "readyfile"
        if os.path.exists(readyfile):
            os.remove(readyfile)

        port = find_free_port()

        # Start server in background
        server = subprocess.Popen(
            [WOLFSSL_BIN, "s_server", "-port", str(port),
             "-key", os.path.join(CERTS_DIR, "server-key.pem"),
             "-cert", os.path.join(CERTS_DIR, "server-cert.pem"),
             "-CAfile", os.path.join(CERTS_DIR, "ca-cert.pem"),
             "-version", "3", "-naccept", "1", "-www",
             "-noVerify", "-readyFile", readyfile],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )

        try:
            # Wait for server to be ready
            for _ in range(200):
                if os.path.exists(readyfile):
                    break
                time.sleep(0.01)
            else:
                self.fail("s_server did not become ready")

            if os.path.exists(readyfile):
                os.remove(readyfile)

            # Connect with client
            client = subprocess.run(
                [WOLFSSL_BIN, "s_client", "-connect",
                 "127.0.0.1:{}".format(port),
                 "-CAfile", os.path.join(CERTS_DIR, client_ca),
                 "-verify_return_error", "-disable_stdin_check"],
                capture_output=True, stdin=subprocess.DEVNULL, timeout=30,
            )
            server_rc = server.wait(timeout=30)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()

        return server_rc, client

    def test_server_client(self):
        """Successful handshake: both client and server exit 0."""
        server_rc, client = self._run_server_client("ca-cert.pem")
        self.assertEqual(client.returncode, 0,
                         f"s_client failed: {client.stderr}")
        self.assertEqual(server_rc, 0)

    def test_server_handshake_failure(self):
        """Failed handshake: s_server must exit with WOLFCLU_FATAL_ERROR."""
        server_rc, client = self._run_server_client("ca-ecc-cert.pem")
        self.assertNotEqual(client.returncode, 0)
        # -1 is 255 on POSIX and 0xFFFFFFFF on Windows
        self.assertEqual(server_rc & 0xFF, 255)


if __name__ == "__main__":
    test_main()
