"""Run the upstream suite in its checkout and exercise the packaged plugin over HTTP."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

root = Path(__file__).resolve().parents[1]
core = Path(os.getenv("AIWAF_PHP_DIR", Path.home() / "aiwaf-php")).resolve()
phpunit = core / "vendor/bin/phpunit"
if not phpunit.is_file() or not (core / "tests").is_dir():
    sys.exit("Set AIWAF_PHP_DIR to the aiwaf-php checkout and run composer install there.")
suite = sys.argv[1] if len(sys.argv) > 1 else "all"
if suite not in ("all", "core", "wordpress"):
    sys.exit("Expected all, core or wordpress")
command = ["php", "-d", "apc.enable_cli=1", str(phpunit), "--do-not-cache-result", "--verbose"]
failures = []
if suite != "wordpress":
    env = os.environ.copy()
    env.setdefault("AIWAF_TEST_HTTP", "1")
    if subprocess.run(command + ["-c", "phpunit.xml"], cwd=core, env=env).returncode:
        failures.append("core")
if suite != "core":
    # The plugin's own functions, run from the source tree against the checkout's classes.
    if subprocess.run(command + ["--no-configuration", "--bootstrap", str(core / "vendor/autoload.php"),
                                 "tests/FeatureParityTest.php"], cwd=root).returncode:
        failures.append("plugin units")
    subprocess.run([sys.executable, "build.py", core], cwd=root, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        site = Path(tmp) / "site"
        site.mkdir()
        with zipfile.ZipFile(root / "dist/aiwaf.zip") as archive:
            archive.extractall(site)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        address = f"127.0.0.1:{port}"
        env = {k:v for k,v in os.environ.items() if not k.startswith("AIWAF_")}
        env["AIWAF_TEST_URL"] = "http://" + address
        log = Path(tmp) / "php.log"
        with log.open("w") as stream:
            server = subprocess.Popen(["php", "-S", address, str(root / "tests/router.php")],
                                      cwd=site, env=env, stdout=stream, stderr=stream)
            try:
                for attempt in range(100):
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        break
                    except OSError:
                        time.sleep(.05)
                else:
                    sys.exit(log.read_text())
                if subprocess.run(command + ["--no-configuration", "tests/WordPressTest.php"],
                                  cwd=root, env=env).returncode:
                    failures.append("wordpress")
                errors = [line for line in log.read_text().splitlines()
                          if "PHP Fatal error" in line or "PHP Warning" in line]
                if errors:
                    print(*errors[:8], sep="\n")
                    failures.append("PHP runtime")
            finally:
                server.terminate()
                server.wait()
if failures:
    sys.exit("Failed suites: " + ", ".join(failures))
