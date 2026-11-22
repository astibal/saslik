import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from saslik.probe import curl_probe, http3_curl, parse_a_response, proxy_probe


class ProbeTests(unittest.TestCase):
    def test_parses_compressed_a_answer(self):
        query_id = 0x5341
        question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.9")
        packet = struct.pack("!HHHHHH", query_id, 0x8180, 1, 1, 0, 0) + question + answer
        self.assertEqual(["192.0.2.9"], parse_a_response(packet, query_id))

    def test_rejects_wrong_transaction(self):
        packet = struct.pack("!HHHHHH", 1, 0x8180, 0, 0, 0, 0)
        with self.assertRaisesRegex(ValueError, "does not match"):
            parse_a_response(packet, 2)

    @patch("saslik.probe.subprocess.run")
    def test_explicit_proxy_probe_uses_requested_proxy(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "200"
        run.return_value.stderr = ""
        result = proxy_probe("https://example.com/", "socks5h://10.240.0.5:1080",
                             "SOCKS5", insecure=True)
        command = run.call_args.args[0]
        self.assertEqual("ok", result["state"])
        self.assertEqual("socks5h://10.240.0.5:1080",
                         command[command.index("--proxy") + 1])
        self.assertIn("--insecure", command)

    @patch("saslik.probe.subprocess.run")
    def test_curl_probe_forces_and_reports_http_version(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "200\t3"
        run.return_value.stderr = ""

        result = curl_probe("https://example.com/", "example.com", "192.0.2.1",
                            insecure=True, protocol="3")

        command = run.call_args.args[0]
        self.assertIn("--http3-only", command)
        self.assertEqual("ok", result["state"])
        self.assertEqual("3", result["protocol"])

    @patch("saslik.probe.subprocess.run")
    def test_https_probe_verifies_workspace_ca(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "200\t2"
        run.return_value.stderr = ""
        certificate = Path("/workspace/state/certs/default/ca-cert.pem")

        result = curl_probe("https://example.com/", "example.com", "192.0.2.1",
                            protocol="2", ca_certificate=certificate)

        command = run.call_args.args[0]
        self.assertEqual(str(certificate), command[command.index("--cacert") + 1])
        self.assertNotIn("--insecure", command)
        self.assertTrue(result["ca_verified"])
        self.assertIn("MITM CA verified", result["detail"])

    @patch("saslik.probe.subprocess.run")
    def test_curl_probe_rejects_different_http_version(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "200\t1.1"
        run.return_value.stderr = ""

        result = curl_probe("https://example.com/", "example.com", "192.0.2.1",
                            protocol="2")

        self.assertEqual("down", result["state"])
        self.assertIn("expected HTTP/2", result["detail"])

    @patch.dict("os.environ", {}, clear=True)
    @patch("saslik.probe.os.access", return_value=False)
    @patch("saslik.probe.shutil.which", return_value="/usr/bin/curl")
    def test_http3_curl_falls_back_to_system_tool(self, _which, _access):
        self.assertEqual("/usr/bin/curl", http3_curl())

    @patch("saslik.probe.shutil.which", return_value="/usr/bin/curl")
    def test_http3_curl_honors_configured_executable(self, _which):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "curl"
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            executable.chmod(0o755)
            with patch.dict("os.environ", {"SASLIK_HTTP3_CURL": str(executable)}):
                self.assertEqual(str(executable), http3_curl())


if __name__ == "__main__":
    unittest.main()
