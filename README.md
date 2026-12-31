# AIWAF for WordPress

Upload dist/aiwaf.zip through Plugins → Add New → Upload Plugin. The plugin installs as `aiwaf` (folder `wp-content/plugins/aiwaf/`, text domain `aiwaf`); the repository keeps the name aiwaf-wordpress. A test build installed under the old folder name `aiwaf-wordpress` shows as a separate plugin: deactivate and delete it, then activate `aiwaf`. Settings and data carry over, since they don't depend on the folder name, but deleting the old copy runs its uninstall, so first add `define('AIWAF_WP_KEEP_DATA', true);` to wp-config.php, or deactivate the old copy and remove its folder by hand. Activate it and open Settings → AIWAF. PHP 8.3 or later is required. Remove any separate AIWAF MU bootstrap to avoid inspecting traffic twice.

Monitor mode allows traffic. Test login, editing and checkout before choosing Balanced or Strict. Use WP-CLI to recover access with `wp plugin deactivate aiwaf`. Protection starts at WordPress init and covers requests reaching that hook. Static files served directly by the web server are outside its scope.

## Storage and operations

The plugin keeps all its data in one private folder in the main site's uploads, named aiwaf-<random hex>. The name is kept in the network option aiwaf_wp_data_folder, and each site of a network has its own subfolder. The folder gets .htaccess and web.config deny rules and an empty index.php. nginx ignores those files, so add this to the site's server block:

```nginx
location ~ /uploads/aiwaf-[0-9a-f]+/ { return 403; }
```

The setup wizard's environment check requests the folder over loopback and warns if it is served. On containers, keep uploads on a persistent volume.

AIWAF_WP_DATA_DIR, which earlier versions used to name another folder, no longer moves the data. If it is still in wp-config.php, the plugin copies that folder's data into uploads once, replacing older copies, and leaves the old folder in place. To bring in data from a test build's folder, set the constant to that folder for one page load, then remove it.

If the data folder can't be written, the plugin reports it through PHP logging and admin notices. Balanced and strict return HTTP 503. Monitor allows the request. Environment variables such as AIWAF_RESOURCE_DIR and AIWAF_MODEL_PATH can't move the plugin's files. AIWAF_ACCESS_LOG (a log to read for training) and AIWAF_ERROR_LOG still take precedence.

PDO SQLite enables shared rate limits and database storage. Without it the plugin uses file storage and disables rate limiting. Use the aiwaf_wp_config filter before plugins_loaded priority 1 to override PHP settings. The library also supports aiwaf_route_options and aiwaf_is_exempt_request.

Daily training is opt-in. It writes aiwaf_access.log with request metadata including IP addresses. The plugin rotates its own files on requests as described below. WP-Cron runs when the site receives traffic. Run `wp aiwaf train` manually to see the training status. The engine may skip training until it has enough data. Deactivation clears the scheduled hook and retains data and settings.

**Update the IP lists of AI search bots and assistants daily** (Settings → AIWAF, off by default) downloads the lists of the AI bots the site allows from openai.com, www.perplexity.ai and claude.com with WP-Cron. The request doesn't include the site's address. Without it, the lists change only with plugin updates. To allow other bots, set `header_validation.allowed_bots` through the aiwaf_wp_config filter.

## Settings → AIWAF

- Search the latest 50 matching events by address, path, decision or rule. The counts are retained detections, not unique visitors. Stored event rows include IP, UTC time, HTTP method and path without the query. Restrict filesystem access to the PHP user.
- Block individual IPs for 24 hours, unblock them, or manage exemptions. Allowing removes a block and blocking removes an exemption. Leave your current client address unblocked.
- Set the request limit, time window and flood threshold. Zero uses profile defaults. A custom request limit with no flood setting uses twice the request limit.
- Train now uses existing logs. The status reports skipped runs when evidence is insufficient. Daily training enables access logging. The dashboard shows whether a stored model exists.
- Refresh REST schemas after plugin updates. The generated paths.json covers registered pretty REST routes with simple named parameters. Unsupported regex patterns are skipped. Schemas remain incomplete because handlers can accept undeclared fields. The engine loads the manifest on subsequent requests.
- Retention defaults to 14 days (1–90). Old database rows are deleted at most once an hour. On requests the plugin rotates event files at 1 MiB and access logs at 16 MiB or when the active file reaches the retention age. It keeps up to three archives per file, deleting archives older than the configured period by last modification. History also filters individual entries by age. External access logs and PHP error logs require separate rotation.

Network activation uses site-<blog ID> folders under the private directory, per-site options and per-site cron events. Network deactivation clears the schedules. Configure settings in each site's admin. Avoid shared process paths for models, logs and runtime state in multisite.

## Recovery and protection controls

For emergency access, set `define('AIWAF_WP_BYPASS', true);` in wp-config.php before WordPress loads. Remove the line immediately after recovery. It pauses all plugin protection. Alternatively use `wp aiwaf recovery on` to pause protection for 15 minutes on one site, then `wp aiwaf recovery off`. Use --url for the intended multisite blog. The constant overrides the CLI setting.

- After five failed sign-ins on an existing account from one address, the cooldown for that account from that address begins at 15 seconds and doubles on further failures up to five minutes. Other addresses can still sign in, so failures from one address can't lock the owner out. Across all addresses, after 20 failures for one account within 15 minutes each further failure pauses that account for 30 seconds, which slows guessing spread over many addresses. Username and email share the counter. A successful sign-in resets it and inactivity expires it after 15 minutes. The login failure alert threshold counts failures for the account from all addresses. Monitor mode records decisions without refusing authentication.
- Upload and sideload hooks check filenames, executable signatures and the PHP engine's multipart rules. These are prefix checks, not a full malware scan.
- Custom rules match the path the web server resolves: decoded, with `.` and `..` segments resolved and repeated slashes collapsed. A rule for a `.php` file also covers `/file.php/…`. An `allow` rule applies only when the request names the path plainly, without encoding, dot segments or repeated slashes.
- Disable named checks per site or add a line such as `/support/ honeypot,header_validation`. Paths are exact and include any subsite prefix. The upload switch controls the WordPress prefilters. The PHP request pipeline still inspects multipart data independently.
- Opt-in notifications use wp_mail and the site administrator address. Notifications are limited to one per category per hour. The mailer accepting an email does not establish delivery.
- Trusted proxies and the forwarded header set in Settings → AIWAF are passed to the library directly. Left empty or on Auto, AIWAF_TRUSTED_PROXIES and AIWAF_PROXY_HEADER apply, then the private ranges.
- Daily counts cover requests reaching WordPress init and detection events. With PDO SQLite they are kept in the events database, and with APCu page views are written at most every ten seconds; otherwise a busy moment can leave a page view uncounted rather than delay it. The graphs show up to 14 days. Rankings use retained history. IP addresses and paths are sensitive data.
- Plugin changes and upgrades queue a REST schema refresh via WP-Cron, as do permalink changes. Existing manifests are retained on discovery errors. Use the refresh button on sites without WP-Cron.

## Notifications

Alerts go to the site's administration email address, a Slack incoming webhook and a JSON webhook, each optional. Each category sends at most once per cooldown. If every channel fails, the category is tried again after five minutes rather than staying quiet for the whole cooldown, and administrators see a notice naming the alert that couldn't be delivered.

Settings → AIWAF and the setup wizard show how this site sends email, without sending anything: another plugin that takes over sending (a `pre_wp_mail` filter or a replaced `wp_mail()`), an SMTP server configured through `phpmailer_init`, PHP `mail()` and its mail program, or no way to send at all. When SMTP is configured, **Check SMTP connection** connects and signs in to the server without sending a message. Only **Send test alert** and a look at the inbox prove that mail arrives.

## Country rules

Country rules use the IPinfo Lite database (about 43 MB, CC BY-SA 4.0), which is not in the plugin ZIP. Step 5 of the setup wizard, or Operations on Settings → AIWAF, downloads it on request. The build pins the source to the bundled aiwaf-php release tag on GitHub and records its SHA-256; a download that doesn't match is discarded. The file is saved in the private data folder (shared by all sites of a network). Without it, country rules refuse nobody. The `aiwaf_geo_database_source` filter can point to another copy of the same format.

## Deleting the plugin

Deleting the plugin from Plugins runs uninstall.php on every site: it removes the plugin's options, transients and scheduled events, and the data folder in uploads. A folder named with AIWAF_WP_DATA_DIR in an earlier version is left in place. Add `define('AIWAF_WP_KEEP_DATA', true);` to wp-config.php first to keep everything.

## Build

The Composer dependency is aayushgauba/aiwaf 1.5 or later, which adds the WordPress methods the plugin needs. Use an aiwaf-php checkout with its Composer dependencies installed and run:

    python3 build.py /path/to/aiwaf-php

The release build prefixes AIWAF under AiwafWpVendor, leaves out the library's command-line tools, source analysis and code for other frameworks, and verifies loading alongside conflicting class definitions. This isolation applies to the ZIP. The bundled library is labelled with the version at the top of the checkout's CHANGELOG. The build resolves local Composer packages without Packagist, includes the bundled GeoIP database and licenses, and checks the adapter API. Install the ZIP, not the unbuilt source tree. A host Composer autoloader can also supply compatible classes.

Plugin code is GPL-3.0-or-later. Bundled dependencies retain their own licenses and notices.

## PHPUnit

Use a full aiwaf-php source checkout with development dependencies installed. The published Composer archive excludes its tests. Set AIWAF_PHP_DIR if the checkout is outside ~/aiwaf-php. Use an isolated test environment with PHP 8.3+, Composer, Python 3, Git and local socket access.

    export AIWAF_PHP_DIR="$HOME/aiwaf-php"
    composer --working-dir="$AIWAF_PHP_DIR" install
    composer test

- `composer test:core` runs the checkout's entire phpunit.xml suite, including newly added tests. HTTP tests and CLI APCu are enabled by the runner.
- `composer test:wordpress` runs tests/FeatureParityTest.php against the plugin source, then builds the distribution, extracts it to a temporary site and runs PHPUnit against a loopback PHP server. The server uses simulated WordPress hooks, options, capabilities, nonces and scheduling. It exercises real plugin and firewall code without installing WordPress or WooCommerce.
- `composer test` runs both and fails if either fails. The plugin tests use the checkout's PHPUnit executable. The ZIP contains production dependencies only.

Set AIWAF_TEST_REDIS_HOST and optionally AIWAF_TEST_REDIS_PORT for the Redis integration tests. Set AIWAF_TEST_DB_DSN, AIWAF_TEST_DB_USER and AIWAF_TEST_DB_PASS for the MySQL integration test. Use dedicated test services. PHPUnit reports skipped integrations when their prerequisites are absent.

The 40 request fixtures in tests/cases.php run under both balanced and strict. They include editor saves, XML-RPC, WooCommerce, scanner refusals and minimal WordPress loopback headers. These fixtures test request handling, not full browser or checkout workflows.

## Real WordPress integration

Run `composer test:docker` with Docker Compose v2 or newer, using the same local PHP checkout and build dependencies as PHPUnit. This separate command rebuilds the ZIP, starts WordPress on Apache with PHP 8.3 and MariaDB 11, and installs and activates the ZIP through WordPress. A random port binds only to 127.0.0.1. Each run uses a new project and removes its containers and volumes on exit.

The tests exercise monitor logging, editor login with cookies, settings access control, an AJAX REST nonce, post saves with SQL examples, invalid nonce handling, strict blocking and deactivation. They verify daily cron registration and invoke the training hook directly without waiting for a scheduled run. The small fixture does not train a production model.

A test-only must-use plugin disables private and localhost exemptions for the Docker bridge client. PHP logging is enabled in the container to verify SQL decisions. The test verifies that a monitored SQL request returns HTTP 200 and appears as Monitor 403 sql_injection on the administrator settings page before a path probe replaces it. No test hooks are included in the ZIP.


The Docker suite also downloads the country database through the wizard from the test container, rejects a file with the wrong checksum, refuses a blocked country and removes the database. It deletes the plugin from a network and checks that every site's options are gone. It also tests administrator actions, rate settings, schema loading, log rotation and two-site network isolation. It also installs a second WordPress under /blog/ with plain permalinks and checks its sign-in, an editor's save with SQL examples through ?rest_route= and a refused probe. It checks the login limits with simulated client addresses: five failures pause one address while the owner signs in from another, and failures spread over many addresses pause the account. Finally it reaches the second network site over HTTP at /second/ to check sign-in, the dashboard redirect and a refused probe. Run `composer test:woocommerce` to install WooCommerce 11.4.1 from WordPress.org, create a product and verify a guest cart through AJAX and the Store API. Set AIWAF_WOO_ZIP to reuse a downloaded official archive. Its SHA-256 is checked before installation.

The WooCommerce test also signs in a customer, completes checkout with offline bank transfer, simulates payment completion and captures the outgoing order webhook using the WordPress HTTP filter. No money moves and no delivery goes to a live endpoint. The Docker suite uses a separate WP-CLI container for emergency recovery.
