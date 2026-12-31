"""Optional Linux startup check: set NEURAI_GUI_BINARY to an exported binary."""

import os
from pathlib import Path
import shutil
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest


class RecordingProxy(socketserver.StreamRequestHandler):
    """Record the SOCKS5 destination and reject every connection locally."""

    def handle(self):
        self.connection.settimeout(4)
        version, count = self.rfile.read(2)
        if version != 5 or 0 not in self.rfile.read(count):
            return
        self.wfile.write(bytes([5, 0]))
        if self.rfile.read(4) != bytes([5, 1, 0, 3]):
            self.server.names.append("unexpected address type")
            return
        length = self.rfile.read(1)[0]
        self.server.names.append(self.rfile.read(length).decode("ascii"))
        self.rfile.read(2)
        self.wfile.write(bytes([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]))


@unittest.skipUnless(os.environ.get("NEURAI_GUI_BINARY") and shutil.which("xvfb-run"),
                     "Set NEURAI_GUI_BINARY and install xvfb-run to check GUI startup")
class GuiStartupTests(unittest.TestCase):
    def test_version_starts_without_qt_or_fontconfig_warnings(self):
        binary = Path(os.environ["NEURAI_GUI_BINARY"]).resolve()
        with tempfile.TemporaryDirectory(prefix="neurai-gui-startup-") as tmp:
            root = Path(tmp)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            data = root / "data"
            data.mkdir()
            environment = dict(
                os.environ,
                QT_QPA_PLATFORM="xcb",
                QT_FATAL_WARNINGS="1",
                XDG_RUNTIME_DIR=str(runtime),
                XDG_CONFIG_HOME=str(root / "config"),
                XDG_CACHE_HOME=str(root / "cache"),
                LC_ALL="C.UTF-8",
            )
            result = subprocess.run(
                ["xvfb-run", "-a", str(binary), "-version", "-regtest", f"-datadir={data}"],
                env=environment, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Neurai", result.stdout)
            self.assertEqual(result.stderr.strip(), "", result.stderr)

    @unittest.skipUnless(os.environ.get("NEURAI_CLI_BINARY"), "Set NEURAI_CLI_BINARY for regtest")
    def test_external_queries_use_proxy(self):
        gui = str(Path(os.environ["NEURAI_GUI_BINARY"]).resolve())
        cli = str(Path(os.environ["NEURAI_CLI_BINARY"]).resolve())
        version = subprocess.check_output([cli, "-version"], text=True, timeout=10)
        preview = "0.9.1-Positronic" in version or "Positronic-Beta" in version
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), RecordingProxy) as proxy:
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            try:
                for flags in ([], ["-externalqueries=0"], ["-onlynet=onion"]):
                    with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                        proxy.names = []
                        with socket.socket() as sock:
                            sock.bind(("127.0.0.1", 0))
                            port = sock.getsockname()[1]
                        args = ["-regtest", f"-datadir={tmp}", f"-rpcport={port}"]
                        env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, QT_QPA_PLATFORM="xcb")
                        command = ["xvfb-run", "-a", gui, *args, "-min", "-splash=0", "-listen=0",
                                   "-connect=0", "-dnsseed=0", "-bip44=0", "-server",
                                   f"-proxy=127.0.0.1:{proxy.server_address[1]}", *flags]
                        process = subprocess.Popen(command, env=env, start_new_session=True)
                        try:
                            # The RPC cookie may not exist when the first client starts.
                            deadline = time.monotonic() + 30
                            while True:
                                self.assertIsNone(process.poll())
                                ready = subprocess.run([cli, *args, "getblockcount"],
                                                       capture_output=True, timeout=5)
                                if ready.returncode == 0:
                                    break
                                self.assertLess(time.monotonic(), deadline, ready.stderr)
                                time.sleep(0.2)
                            time.sleep(2)
                            self.assertIsNone(process.poll())
                            expected = [] if flags else ["api.coingecko.com"]
                            if not flags and not preview:
                                expected.append("api.github.com")
                            self.assertCountEqual(proxy.names, expected)
                        finally:
                            try:
                                subprocess.run([cli, *args, "stop"], capture_output=True, timeout=10)
                                process.wait(timeout=20)
                            except subprocess.TimeoutExpired:
                                # xvfb-run is the parent of both Xvfb and this test's GUI.
                                os.killpg(process.pid, signal.SIGTERM)
                                process.wait(timeout=10)
                                raise
            finally:
                proxy.shutdown()
