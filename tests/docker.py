"""Real WordPress integration tests. Each run owns an isolated Compose project."""
import http.client
import http.cookiejar
import json
import re
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

if not __debug__:
    sys.exit("Run integration tests without Python optimization")

root = Path(__file__).resolve().parents[1]
core = Path(os.getenv("AIWAF_PHP_DIR", Path.home() / "aiwaf-php")).resolve()
project = "aiwaf-test-" + secrets.token_hex(6)
password = secrets.token_hex(20)
browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                      urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def compose(*args, input=None):
    return subprocess.check_output(["docker", "compose", "-f", "tests/compose.yaml", "-p", project, *args],
        cwd=root, text=True, input=input, env=dict(os.environ, TEST_PASSWORD=password)).strip()

def wp(action, *args):
    return compose("exec", "-T", "-u", "www-data", "-e", "TEST_PASSWORD", "web",
                   "php", "/tmp/site.php", url, action, *args)

def request(path, status=200, data=None, headers=None):
    req = urllib.request.Request(url + path, data, {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
        "Accept": "text/html,application/json,*/*", "Accept-Language": "en-US", **(headers or {})})
    try:
        response = browser.open(req, timeout=15)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read().decode(errors="replace")
        if response.status != status:
            raise RuntimeError(f"{path} expected {status}, got {response.status}: {body[:300]}")
        print(response.status, path, flush=True)
        return body

def raw(path, host=None, client=None, data=None, headers=None):
    """One request without following redirects, optionally for another Host or client address.
    The Docker bridge peer is a trusted private proxy, so X-Forwarded-For sets the client address."""
    target = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(target.hostname, target.port, timeout=15)
    sent = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
            "Accept": "text/html,application/json,*/*", "Accept-Language": "en-US", "Connection": "close",
            "Host": host or target.netloc, **(headers or {})}
    if client:
        sent["X-Forwarded-For"] = client
    if data is not None:
        sent.setdefault("Content-Type", "application/x-www-form-urlencoded")
    connection.request("POST" if data is not None else "GET", path, data, sent)
    response = connection.getresponse()
    body = response.read().decode(errors="replace")
    connection.close()
    print(response.status, host or "", path, client or "", flush=True)
    return response.status, body, response.getheader("Set-Cookie") or ""

def login(client, user, secret):
    return raw("/wp-login.php", client=client, data=urllib.parse.urlencode({
        "log": user, "pwd": secret, "redirect_to": url + "/wp-admin/"}).encode())

subprocess.run([sys.executable, "build.py", core], cwd=root, check=True)
try:
    compose("up", "-d", "--wait", "--wait-timeout", "120")
    url = "http://" + compose("port", "web", "80")
    for _ in range(60):
        try:
            compose("exec", "-T", "web", "test", "-s", "/var/www/html/wp-config.php")
            break
        except subprocess.CalledProcessError:
            time.sleep(1)
    compose("cp", "dist/aiwaf.zip", "web:/tmp/plugin.zip")
    compose("cp", "tests/site.php", "web:/tmp/site.php")
    wp("install")
    post = str(int(wp("setup")))
    folder = wp("data-folder")
    data = "/var/www/html/wp-content/uploads/" + folder
    # A site that named another folder: its data is copied in once and the old folder stays.
    compose("exec", "-T", "-u", "www-data", "web", "sh", "-c",
            "mkdir -m 700 /tmp/aiwaf-data && echo -n retained > /tmp/aiwaf-data/legacy.txt && touch /tmp/aiwaf-named-folder")
    request("/")
    assert compose("exec", "-T", "web", "cat", data + "/legacy.txt") == "retained"
    compose("exec", "-T", "web", "rm", data + "/legacy.txt")
    request("/")
    wp("imported")
    compose("exec", "-T", "web", "rm", "/tmp/aiwaf-named-folder")
    request("/")
    request("/wp-login.php")
    time.sleep(1.2)  # Respect the default one-second minimum login form time.
    request("/wp-login.php", data=urllib.parse.urlencode({
        "log":"editor_test", "pwd":password, "testcookie":"1", "redirect_to":url+"/wp-admin/"
    }).encode())
    wp("administrator")
    request("/?id=1%27%20OR%201=1--")
    assert "SQL inspection sql_" in compose("exec", "-T", "web", "cat", "/tmp/wp-debug.log"), "Monitor SQL detection missing"
    page = request("/wp-admin/options-general.php?page=aiwaf")
    assert "Sent by another plugin (pre_wp_mail)" in page, "Email delivery line missing"
    assert "Monitor 403 sql_injection" in page, "SQL detection missing from settings"
    def manage(operation, ip=""):
        token = re.search(r'name="_wpnonce" value="([^"]+)"', page)[1]
        return request("/wp-admin/admin-post.php", data=urllib.parse.urlencode({
            "action":"aiwaf_manage","operation":operation,"ip":ip,"_wpnonce":token
        }).encode())
    ip = "203.0.113.163"
    assert ip in manage("block", ip)
    assert ip not in manage("unblock", ip)
    assert ip in manage("allow", ip)
    assert ip not in manage("remove", ip)
    assert "UTC" in manage("train")
    manage("discover")
    print("REST routes", wp("routes"))
    settings_nonce = re.findall(r'name="_wpnonce" value="([^"]+)"', page)[-1]
    request("/wp-admin/options.php", data=urllib.parse.urlencode({
        "option_page":"aiwaf_wp_settings", "action":"update", "_wpnonce":settings_nonce,
        "_wp_http_referer":"/wp-admin/options-general.php?page=aiwaf",
        "aiwaf_wp_settings[profile]":"monitor", "aiwaf_wp_settings[rate]":"1",
        "aiwaf_wp_settings[max]":"75", "aiwaf_wp_settings[window]":"33",
        "aiwaf_wp_settings[flood]":"150", "aiwaf_wp_settings[days]":"14"
    }).encode())
    wp("rates")
    # Country database: not in the ZIP; the wizard downloads it (served here by this container) and
    # rejects a file whose checksum doesn't match.
    assert not [n for n in zipfile.ZipFile(root / "dist/aiwaf.zip").namelist() if n.endswith(".mmdb")]
    database = core / "src/geolock/ipinfo_lite.mmdb"
    compose("cp", str(database), "web:/var/www/html/geo-test.mmdb")
    def geo_source(digest):
        compose("exec", "-T", "web", "sh", "-c", "cat > /tmp/geo-source.json", input=json.dumps({
            "url": "http://localhost/geo-test.mmdb", "sha256": digest, "size": database.stat().st_size, "version": "test"}))
    def wizard(step, **fields):
        form = request(f"/wp-admin/options-general.php?page=aiwaf&wizard={step}")
        token = re.search(r'name="_wpnonce" value="([^"]+)"', form)[1]
        return request("/wp-admin/admin-post.php", data=urllib.parse.urlencode({
            "action":"aiwaf_wizard", "_wpnonce":token, "step":step, **fields}).encode())
    geo_source("0" * 64)
    step_page = wizard(5, wizard_action="next", geo_enabled="1", geo_block="US", geo_download="1")
    assert "did not match the expected checksum" in step_page and "Step 5" in step_page, re.findall(r'<p style="color:#d63638">([^<]*)', step_page)
    geo_source(hashlib.sha256(database.read_bytes()).hexdigest())
    step_page = wizard(5, wizard_action="next", geo_enabled="1", geo_block="US", geo_download="1")
    assert "Step 6" in step_page and "Country rules: <strong>Enabled</strong>" in step_page, "Wizard download failed"
    wizard(6, wizard_action="finish")
    assert "Installed, 40.8 MB" in request("/wp-admin/options-general.php?page=aiwaf")
    wp("geo-enforce", "balanced")
    assert raw("/", client="8.8.8.8")[0] == 403, "Blocked country allowed"
    assert raw("/", client="193.0.6.139")[0] == 200, "Other country refused"
    wp("geo-enforce", "monitor")
    assert "Not downloaded." in manage("geo_delete")
    print("Country database download and country rules passed")
    wp("editor")
    request("/wp-config.php.bak", 404)
    assert "Monitor 403 ip_keyword_block" in compose("exec", "-T", "web", "cat", data + "/last-event.txt")
    assert "UTC" in wp("training")
    nonce = request("/wp-admin/admin-ajax.php?action=rest-nonce").strip()
    assert len(nonce) == 10, "Editor login failed"
    request("/wp-admin/options-general.php?page=aiwaf", 403)
    endpoint = "/wp-json/wp/v2/posts/" + post
    content = "<p>Example <code>SELECT * FROM users WHERE id=1</code></p>"
    body = json.dumps({"content":content}).encode()
    headers = {"Content-Type":"application/json", "X-WP-Nonce":nonce}
    request(endpoint, data=body, headers=headers)
    assert content in wp("post", post)
    request(endpoint, 403, body, dict(headers, **{"X-WP-Nonce":"invalid"}))
    assert "sql_" in compose("exec", "-T", "web", "cat", data + "/last-event.txt")
    wp("security")
    messages = compose("exec","-T","web","cat","/tmp/mail-test")
    assert messages.count("Suspicious upload") == 1 and "Login failures" in messages
    assert wp("mail") == "ok"
    print("Email delivery detection, retry and notice passed")
    if "--woocommerce" in sys.argv or os.getenv("AIWAF_WOO_ZIP"):
        woo = Path(os.getenv("AIWAF_WOO_ZIP", root / "dist/woocommerce.11.4.1.zip")).resolve()
        if not woo.exists() and not os.getenv("AIWAF_WOO_ZIP"):
            urllib.request.urlretrieve("https://downloads.wordpress.org/plugin/woocommerce.11.4.1.zip", woo)
        if hashlib.sha256(woo.read_bytes()).hexdigest() != "6070f03b539574e8f74e1fecbe46f310f8319bdc5b75e67f2c080c1f0834b478":
            raise RuntimeError("Expected official WooCommerce 11.4.1 ZIP")
        compose("cp", str(woo), "web:/tmp/woocommerce.zip")
        wp("woo")
        product = int(wp("product"))
        browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                              urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        assert json.loads(request(f"/wp-json/wc/store/v1/products/{product}"))["id"] == product
        added = json.loads(request("/?wc-ajax=add_to_cart", data=urllib.parse.urlencode({
            "product_id":product, "quantity":1}).encode()))
        assert added["cart_hash"]
        cart = json.loads(request("/wp-json/wc/store/v1/cart"))
        assert cart["items"][0]["id"] == product and cart["items_count"] == 1
        print("WooCommerce guest cart passed")
        request("/wp-login.php")
        time.sleep(1.2)
        request("/wp-login.php", data=urllib.parse.urlencode({
            "log":"customer_test","pwd":password,"redirect_to":url+"/"
        }).encode())
        address = {"first_name":"Ada","last_name":"Test","address_1":"10 Main St","city":"Boston",
                   "state":"MA","postcode":"02110","country":"US","email":"customer@example.test","phone":"6175550100"}
        cart_response = browser.open(urllib.request.Request(url+"/wp-json/wc/store/v1/cart",
            headers={"User-Agent":"Mozilla/5.0", "Accept":"application/json","Accept-Language":"en-US"}))
        cart_nonce = cart_response.headers["Nonce"]
        assert json.load(cart_response)["items_count"] == 1
        order = json.loads(request("/wp-json/wc/store/v1/checkout", data=json.dumps({
            "billing_address":address,"payment_method":"bacs"
        }).encode(), headers={"Nonce":cart_nonce,"Content-Type":"application/json"}))
        assert order["payment_result"]["payment_status"] == "success"
        wp("order", str(order["order_id"]))
        print("WooCommerce customer checkout, offline payment and webhook passed")
    # WordPress under /blog/ with plain permalinks: entry points under the sub-path are known, and an
    # editor's save through ?rest_route= may contain SQL examples in code.
    compose("exec", "-T", "-u", "www-data", "web", "sh", "-c",
            "mkdir -p blog/wp-content/plugins && cp -a wp-admin wp-includes *.php blog/"
            " && cp -a wp-content/plugins/aiwaf blog/wp-content/plugins/"
            " && cp -a wp-content/mu-plugins blog/wp-content/"
            " && sed -i \"s/getenv_docker('WORDPRESS_TABLE_PREFIX', 'wp_')/'blog_'/\" blog/wp-config.php"
            " && grep -q \"'blog_'\" blog/wp-config.php")
    blog_post = str(int(wp("subpath-install")))
    browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                          urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    request("/blog/wp-login.php")
    time.sleep(1.2)
    request("/blog/wp-login.php", data=urllib.parse.urlencode({
        "log":"editor_test", "pwd":password, "redirect_to":url+"/blog/wp-admin/"}).encode())
    blog_nonce = request("/blog/wp-admin/admin-ajax.php?action=rest-nonce").strip()
    assert len(blog_nonce) == 10, "Sub-path login failed"
    request("/blog/?rest_route=/wp/v2/posts/" + blog_post, data=body,
            headers={"Content-Type":"application/json", "X-WP-Nonce":blog_nonce})
    assert content in wp("subpath-post", blog_post)
    # From its own address: a probe blocklists the sender.
    assert raw("/blog/wp-content/plugins/fake/shell.php", client="198.51.100.90")[0] == 403
    print("Sub-path install with plain permalinks passed")
    wp("strict")
    request("/wp-login.php")
    assert "sql_" in request("/?id=1%27%20OR%201=1--", 403)
    compose("run", "--rm", "--no-deps", "cli", "aiwaf", "recovery", "on")
    request("/?id=1%27%20OR%201=1--")
    compose("run", "--rm", "--no-deps", "cli", "aiwaf", "recovery", "off")
    request("/?id=1%27%20OR%201=1--", 403)
    # WordPress redirects /login itself; opening it, or a missing image, must not block the visitor.
    assert raw("/login", client="198.51.100.60")[0] == 302
    raw("/wp-content/uploads/2024/05/missing.jpg", client="198.51.100.60")
    assert raw("/", client="198.51.100.60")[0] == 200, "Visitor blocked after /login or a missing image"
    # Login limits: five failures from one address pause that address only; failures spread over
    # many addresses pause the account for everyone.
    wp("login-user")
    first, second_address = "198.51.100.71", "198.51.100.72"
    for address in (first, second_address):
        raw("/wp-login.php", client=address)
    time.sleep(1.2)
    for _ in range(5):
        status, page, _cookie = login(first, "throttle_test", "wrong")
        assert status == 200 and "Too many attempts" not in page
    status, page, _cookie = login(first, "throttle_test", password)
    assert status == 200 and "Too many attempts" in page, "Address cooldown missing"
    status, page, cookie = login(second_address, "throttle_test", password)
    assert status == 302 and "wordpress_logged_in" in cookie, "Owner locked out from another address"
    spread = [f"198.51.100.{n}" for n in range(100, 122)]
    for address in spread:
        raw("/wp-login.php", client=address)
    time.sleep(1.2)
    for address in spread[:21]:
        status, page, _cookie = login(address, "throttle_test", "wrong")
        assert "Too many attempts" not in page, "Account paused too early"
    status, page, _cookie = login(spread[21], "throttle_test", password)
    assert status == 200 and "Too many attempts" in page, "Account-wide limit missing"
    print("Login limits passed")
    wp("default-folder")
    assert raw(f"/wp-content/uploads/{folder}/index.php")[0] == 403, "Data folder served"
    assert raw(f"/wp-content/uploads/{folder}/.htaccess")[0] == 403, "Deny rules served"
    print("Data folder under uploads passed")
    wp("retention")
    wp("deactivate")
    request("/?id=1%27%20OR%201=1--")
    wp("convert")
    second = str(int(wp("network-activate")))
    wp("network-test", "1")
    wp("network-test", second)
    assert wp("network-http", second).rstrip("/").endswith("/second")
    assert raw("/second/wp-login.php", "network.test")[0] == 200, "Subsite sign-in refused"
    assert raw("/second/wp-admin/", "network.test")[0] == 302, "Subsite dashboard refused"
    # Missing files under wp-content loop in the network rewrite rules (an Apache 500), so probe a
    # backup file, which Apache passes to WordPress.
    assert raw("/second/wp-config.php.bak", "network.test", "198.51.100.91")[0] == 403
    print("Subdirectory network site over HTTP passed")
    wp("network-deactivate")
    # Uninstall removes the data folder; the folder an administrator named, /tmp/aiwaf-data, stays.
    wp("network-uninstall")
    print("Uninstall passed")
    # Nothing from the plugin in the debug log, warnings hidden with @ included.
    warnings = compose("exec", "-T", "web", "sh", "-c", "sort /tmp/aiwaf-warnings.log 2>/dev/null | uniq -c; grep -a 'PHP .*plugins/aiwaf' /tmp/wp-debug.log 2>/dev/null || true")
    assert not warnings, "PHP warnings:\n" + warnings[:3000]
    print("Real WordPress integration passed including multisite")
except Exception:
    print(compose("logs", "--tail", "12", "web"))
    raise
finally:
    compose("down", "--volumes", "--remove-orphans")
