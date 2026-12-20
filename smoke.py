"""Exercise the ZIP via PHP's HTTP server with a minimal WordPress hook harness."""
import http.client
import pathlib
import socket
import subprocess
import tempfile
import time
import zipfile

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp) / "site"
    root.mkdir()
    (root / "wp-login.php").touch()
    with zipfile.ZipFile(pathlib.Path(__file__).parent / "dist/aiwaf.zip") as archive:
        archive.extractall(root)
    (root / "router.php").write_text(r"""<?php
$_SERVER['REMOTE_ADDR'] = '203.0.113.55';
define('ABSPATH', __DIR__.'/');
define('WP_CONTENT_DIR', __DIR__);
define('AIWAF_WP_DATA_DIR', dirname(__DIR__).'/data');
function wp_salt($scheme) { return 'test'; }
function get_current_blog_id() { return 1; }
function register_deactivation_hook($file, $cb) {}
function get_option($name, $default = false) {
    return $name === 'aiwaf_wp_settings' ? ['profile' => $_SERVER['HTTP_PROFILE']] : $default;
}
function add_action($hook, $callback, ...$args) { $GLOBALS['hooks'][$hook][] = $callback; }
function do_action($hook) { foreach ($GLOBALS['hooks'][$hook] ?? [] as $cb) $cb(); }
function apply_filters($hook, $value) { return $value; }
function is_admin() { return true; }
function is_user_logged_in() { return false; }
require __DIR__.'/aiwaf/aiwaf.php';
do_action('plugins_loaded');
if (empty($GLOBALS['hooks']['admin_menu'])) throw new Exception('Plugin inactive');
do_action('init');
do_action('shutdown');
echo 'allowed';
""")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = subprocess.Popen(["php", "-S", f"127.0.0.1:{port}", "router.php"], cwd=root)
    try:
        for attempt in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(.05)
        for profile, path, status in [
            ("monitor", "/missing.php", 200), ("strict", "/wp-login.php", 200),
            ("balanced", "/author/admin/", 200), ("balanced", "/missing.php", 403)
        ]:
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            client.request("GET", path, headers={"Profile":profile, "User-Agent":"Mozilla/5.0",
                "Accept":"text/html", "Accept-Language":"en-US", "Connection":"keep-alive"})
            response = client.getresponse()
            body = response.read()
            assert response.status == status and (status != 200 or body == b"allowed"), (path, response.status, body)
            if path == "/missing.php":
                event = (root.parent / "data/last-event.txt").read_text()
                assert ("Monitor" if profile == "monitor" else "Blocked") in event, event
            client.close()
    finally:
        server.terminate()
        server.wait()
print("ZIP smoke tests passed")
