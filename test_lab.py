import ssl
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import lab


class TestLab(unittest.TestCase):
    def test_truncated(self):
        with self.assertRaisesRegex(ValueError, "truncated"):
            lab.decode(bytes.fromhex("01000020"), True)

    def test_wrong_hostname(self):
        with tempfile.TemporaryDirectory() as folder, lab.listener() as sock:
            root = Path(folder)
            lab.setup(root)
            with ThreadPoolExecutor(1) as pool:
                job = pool.submit(lab.serve, root, sock)
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    lab.fetch(root, sock.getsockname()[1], lab.HYBRID, lab.REQUEST, "wrong.invalid")
                self.assertIn(b"certificate verify failed", error.exception.stderr)
                with self.assertRaisesRegex(ssl.SSLError, "BAD_CERTIFICATE"):
                    job.result()
