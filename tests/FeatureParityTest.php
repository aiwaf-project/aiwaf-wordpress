<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

// WordPress's wrapper, as WordPress defines it for these inputs.
if (!function_exists('wp_parse_url')) {
    function wp_parse_url($url, $component = -1) { return parse_url((string) $url, $component); }
}

if (!function_exists('sanitize_text_field')) {
    // As WordPress: tags, percent-encoded characters, line breaks and extra spaces are removed.
    function sanitize_text_field($text) { return trim(preg_replace(['/%[a-f0-9]{2}/i', '/[\r\n\t ]+/'], ['', ' '], strip_tags((string) $text))); }
}
if (!function_exists('esc_url_raw')) {
    function esc_url_raw($url) { return preg_replace('~[^a-z0-9-\~+_.?#=!&;,/:%@$|*\'()\[\]]~i', '', (string) $url); }
}
if (!function_exists('wp_unslash')) {
    function wp_unslash($value) { return is_string($value) ? stripslashes($value) : $value; }
}
if (!function_exists('wp_delete_file')) {
    function wp_delete_file($file) { return @unlink($file); }
}

final class FeatureParityTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        if (!defined('ABSPATH')) {
            define('ABSPATH', sys_get_temp_dir() . '/');
        }
        if (!defined('DAY_IN_SECONDS')) {
            define('DAY_IN_SECONDS', 86400);
        }
        $this->dir = sys_get_temp_dir() . '/aiwaf_wp_feat_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700, true);
        require_once __DIR__ . '/../logging.php';
        require_once __DIR__ . '/../rules.php';
        require_once __DIR__ . '/../ai_models.php';
        require_once __DIR__ . '/../notifications.php';
    }

    protected function tearDown(): void
    {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($this->dir);
    }

    public function testSqliteLoggingPrivacyFiltersAndSafeExport(): void
    {
        $ipAnon = \AayushGauba\WordPress\applyPrivacyIp('203.0.113.42', ['privacy_ip' => 'anonymize']);
        self::assertSame('203.0.113.0', $ipAnon);
        $ipAnon6 = \AayushGauba\WordPress\applyPrivacyIp('2001:db8:abcd:1234::1', ['privacy_ip' => 'anonymize']);
        self::assertSame('2001:db8:abcd::', $ipAnon6);
        $ipHash = \AayushGauba\WordPress\applyPrivacyIp('203.0.113.42', ['privacy_ip' => 'hash']);
        self::assertStringStartsWith('h:', $ipHash);

        self::assertSame('a=1&token=[redacted]', \AayushGauba\WordPress\redactEventQuery('a=1&token=secret'));

        \AayushGauba\WordPress\storeEventRow($this->dir, [
            'time' => time() - 3600,
            'mode' => 'Blocked',
            'status' => 403,
            'ip' => '198.51.100.10',
            'method' => 'GET',
            'path' => '/=cmd|calc',
            'rule' => 'sql_injection',
            'query' => '',
        ]);
        \AayushGauba\WordPress\storeEventRow($this->dir, [
            'time' => time(),
            'mode' => 'Monitor',
            'status' => 403,
            'ip' => '198.51.100.20',
            'method' => 'POST',
            'path' => '/login',
            'rule' => 'rate_limit',
            'query' => 'user=a',
        ]);

        [$counts, $rows] = \AayushGauba\WordPress\queryEvents($this->dir, 14, ['mode' => 'Blocked', 'rule' => 'sql_injection']);
        self::assertSame(['Monitor' => 1, 'Blocked' => 1], $counts);
        self::assertCount(1, $rows);
        self::assertSame('198.51.100.10', $rows[0]['ip']);

        $csv = \AayushGauba\WordPress\formatExport([
            ['time' => time(), 'mode' => 'Blocked', 'status' => 403, 'ip' => '1.2.3.4', 'method' => 'GET', 'path' => '=SUM(1,1)', 'rule' => 'xss', 'query' => ''],
        ], 'csv');
        self::assertStringContainsString("'=SUM(1,1)", $csv);

        $json = \AayushGauba\WordPress\formatExport($rows, 'json');
        self::assertSame('sql_injection', json_decode($json, true)[0]['rule']);
    }

    public function testCidrCustomRulesCountryParsingAndTempExemptions(): void
    {
        self::assertTrue(\AayushGauba\WordPress\ipInCidr('173.245.48.10', '173.245.48.0/20'));
        self::assertFalse(\AayushGauba\WordPress\ipInCidr('173.245.64.10', '173.245.48.0/20'));
        self::assertTrue(\AayushGauba\WordPress\ipInCidr('2400:cb00:1::1', '2400:cb00::/32'));
        self::assertSame(['10.0.0.0/8', '2001:db8::/32'], \AayushGauba\WordPress\parseCidrLines("10.0.0.0/8\ninvalid\n2001:db8::/32"));
        self::assertSame(['US', 'DE'], \AayushGauba\WordPress\parseCountryCodes('us, bad, de, 123'));

        $rules = \AayushGauba\WordPress\parseCustomRules("block POST /xmlrpc.php\nallow * /health*\n# comment\ninvalid line");
        self::assertCount(2, $rules);

        self::assertTrue(\AayushGauba\WordPress\addTempExemption($this->dir, '192.0.2.0/24', 30, 'deploy window'));
        $settings = ['cidr_block' => ['192.0.2.0/24'], 'custom_rules' => $rules];
        self::assertSame(['action' => 'allow', 'rule' => 'temp_exemption'], \AayushGauba\WordPress\evaluateCustomPolicy($this->dir, $settings, '192.0.2.5', 'POST', '/xmlrpc.php'));
        self::assertSame(['action' => 'block', 'rule' => 'custom_rule'], \AayushGauba\WordPress\evaluateCustomPolicy($this->dir, $settings, '198.51.100.5', 'POST', '/xmlrpc.php'));
        \AayushGauba\WordPress\removeTempExemption($this->dir, '192.0.2.0/24');
        self::assertSame(['action' => 'block', 'rule' => 'cidr_block'], \AayushGauba\WordPress\evaluateCustomPolicy($this->dir, $settings, '192.0.2.5', 'GET', '/'));
    }

    public function testCustomRulesMatchTheResolvedPath(): void
    {
        $rules = \AayushGauba\WordPress\parseCustomRules("allow * /public/*\nblock * /wp-login.php");
        $check = fn(string $path) => \AayushGauba\WordPress\evaluateCustomPolicy($this->dir, ['custom_rules' => $rules], '198.51.100.9', 'GET', $path);
        // Dot segments and encoding can't borrow an allow rule for another path.
        foreach (['/public/../wp-login.php', '/public/%2e%2e/wp-admin/', '/public/..%2fwp-login.php', '//public/x'] as $path) {
            self::assertNotSame('allow', $check($path)['action'] ?? null, $path);
        }
        self::assertSame('allow', $check('/public/page')['action'] ?? null);
        // Nor dodge a block rule.
        foreach (['/wp-login.php', '//wp-login.php', '/x/../wp-login.php', '/%77p-login.php', '/wp-login.php/extra'] as $path) {
            self::assertSame('block', $check($path)['action'] ?? null, $path);
        }
        self::assertNull($check('/wp-login.php.txt'));
        self::assertSame('/a/c/', \AayushGauba\WordPress\normalizeRequestPath('/a/./b/../c//'));
    }

    public function testProxyAndRuleTextIsSanitized(): void
    {
        $proxies = '\\AayushGauba\\WordPress\\sanitizeProxies';
        self::assertSame('default,cloudflare,10.0.0.0/8,2001:db8::/32', $proxies("Default, cloudflare 10.0.0.0/8,\n2001:db8::/32,10.0.0.0/8"));
        self::assertSame('203.0.113.7', $proxies('<script>alert(1)</script>,203.0.113.7,10.0.0.0/99,nonsense'));
        self::assertTrue(\AayushGauba\WordPress\hasInvalidProxies('10.0.0.0/8,nonsense'));
        self::assertFalse(\AayushGauba\WordPress\hasInvalidProxies(' default, 10.0.0.0/8,default '));
        self::assertFalse(\AayushGauba\WordPress\hasInvalidProxies(''));

        $rules = \AayushGauba\WordPress\parseCustomRules("block * /a<script>\nblock * /b%20c\nblock * /d\"e\nblock * /f\\g\nblock * /caf\u{e9}/*\nblock * /ok*\nblock * /bad\xff");
        self::assertSame(["/caf\u{e9}/*", '/ok*'], array_column($rules, 'pattern'));
    }

    public function testTheRequestAddressIsMadePrintableWithoutChangingWhichPathItNames(): void
    {
        require_once __DIR__ . '/../security.php';
        $encode = '\\AayushGauba\\WordPress\\encodeUrlText';
        self::assertSame('/shop/?a=1&b[]=%20x', $encode('/shop/?a=1&b[]=%20x'));
        self::assertSame('/a%3Cb%3E%22%0A%5C%00%FF', $encode("/a<b>\"\n\\\0\xff"));
        $rules = \AayushGauba\WordPress\parseCustomRules("allow * /public\nblock * /wp-login.php");
        $check = fn(string $raw) => \AayushGauba\WordPress\evaluateCustomPolicy($this->dir, ['custom_rules' => $rules], '198.51.100.9', 'GET', $encode($raw))['action'] ?? null;
        self::assertSame('allow', $check('/public'));
        // Characters a sanitizer would delete can't turn another path into an allowed one...
        foreach (["/public\n", '/public<', '/pub"lic', "/public\0", '/public%0a', '/public\\'] as $path) {
            self::assertNotSame('allow', $check($path), json_encode($path, JSON_INVALID_UTF8_SUBSTITUTE));
        }
        // ...nor hide a blocked one.
        self::assertSame('block', $check('/x\\..\\wp-login.php'));
    }

    public function testDataFromANamedFolderIsCopiedIntoTheDataFolder(): void
    {
        require_once __DIR__ . '/../security.php';
        $from = $this->dir . '/old';
        $to = $this->dir . '/new';
        mkdir($from . '/models', 0700, true);
        mkdir($to, 0700);
        file_put_contents($from . '/state.sqlite', 'database');
        file_put_contents($from . '/models/a.json', '{}');
        file_put_contents($from . '/rotation.lock', '');
        file_put_contents($from . '/.htaccess', 'old');
        symlink('/etc/hostname', $from . '/link');
        touch($from . '/models/a.json', 1700000000);
        file_put_contents($to . '/state.sqlite', 'stale');
        file_put_contents($to . '/state.sqlite-wal', 'stale');
        file_put_contents($to . '/.htaccess', 'deny');
        \AayushGauba\WordPress\copyDataFiles($from, $to);
        self::assertSame('database', file_get_contents($to . '/state.sqlite'));
        self::assertFileDoesNotExist($to . '/state.sqlite-wal');
        self::assertSame(1700000000, filemtime($to . '/models/a.json'));
        self::assertSame(0600, fileperms($to . '/models/a.json') & 0777);
        self::assertSame('deny', file_get_contents($to . '/.htaccess'));
        self::assertFileDoesNotExist($to . '/link');
        self::assertFileDoesNotExist($to . '/rotation.lock');
        self::assertFileExists($from . '/state.sqlite');
    }

    public function testSavedListSettingsSurviveTheSanitizer(): void
    {
        require_once __DIR__ . '/../security.php';
        require_once __DIR__ . '/../dashboard.php';
        $saved = [
            'cidr_allow' => ['203.0.113.0/24'], 'cidr_block' => ['198.51.100.0/24', '192.0.2.7'],
            'geo_block' => ['CN'], 'geo_allow' => ['US', 'DE'],
            'custom_rules' => [['action' => 'block', 'method' => 'POST', 'pattern' => '/xmlrpc.php']],
            'exceptions' => ['/support/' => ['header_validation', 'honeypot']],
        ];
        // The setup wizard saves the stored arrays; the settings form sends text. Both must keep them.
        $fromArrays = \AayushGauba\WordPress\controlSettings($saved);
        foreach ($saved as $key => $value) {
            self::assertSame($value, $fromArrays[$key], $key);
        }
        $fromText = \AayushGauba\WordPress\controlSettings(array_map('\\AayushGauba\\WordPress\\settingLines', $saved));
        foreach ($saved as $key => $value) {
            self::assertSame($value, $fromText[$key], $key);
        }
    }

    public function testModelVersioningConfidenceAndRollback(): void
    {
        $model = $this->dir . '/engine/forest_model.json';
        mkdir(dirname($model), 0700);
        $previous = getenv('AIWAF_MODEL_PATH');
        putenv('AIWAF_MODEL_PATH=' . $model);
        try {
        file_put_contents($model, json_encode([
            'model_type' => 'aiwaf_rust.IsolationForest',
            'model_state' => ['offset' => 0.6123, 'contamination' => 0.05, 'nEstimators' => 100, 'maxSamples' => 256],
        ]));
        $v1 = \AayushGauba\WordPress\snapshotTrainedModel($this->dir, 'ok', ['lines_total' => 1000, 'anomalous_ips' => 3]);
        self::assertTrue($v1['active']);
        self::assertEqualsWithDelta(0.6123, $v1['threshold'], 1e-6);

        file_put_contents($model, json_encode([
            'model_type' => 'aiwaf_rust.IsolationForest',
            'model_state' => ['offset' => 0.7500, 'contamination' => 0.05, 'nEstimators' => 100, 'maxSamples' => 256],
        ]));
        $v2 = \AayushGauba\WordPress\snapshotTrainedModel($this->dir, 'ok', ['lines_total' => 2000, 'anomalous_ips' => 5]);
        self::assertTrue($v2['active']);
        self::assertSame(2, count(\AayushGauba\WordPress\modelHistory($this->dir)));

        self::assertTrue(\AayushGauba\WordPress\rollbackModel($this->dir, $v1['id']));
        $active = \AayushGauba\WordPress\inspectModelConfidence($model);
        self::assertEqualsWithDelta(0.6123, $active['threshold'], 1e-6);
        self::assertFalse(\AayushGauba\WordPress\rollbackModel($this->dir, '../../etc/passwd'));
        self::assertFileDoesNotExist($this->dir . '/forest_model.json');
        // A model path outside the data folder is never written.
        $outside = sys_get_temp_dir() . '/aiwaf_wp_outside_' . bin2hex(random_bytes(4)) . '.json';
        putenv('AIWAF_MODEL_PATH=' . $outside);
        self::assertFalse(\AayushGauba\WordPress\rollbackModel($this->dir, $v1['id']));
        self::assertFileDoesNotExist($outside);
        } finally {
            putenv($previous === false ? 'AIWAF_MODEL_PATH' : 'AIWAF_MODEL_PATH=' . $previous);
        }
    }

    public function testWebhookUrlValidationBlocksSsrfAndHttp(): void
    {
        self::assertSame('https://hooks.slack.com/services/T0/B0/XX', \AayushGauba\WordPress\validateWebhookUrl('https://hooks.slack.com/services/T0/B0/XX'));
        self::assertNull(\AayushGauba\WordPress\validateWebhookUrl('http://hooks.slack.com/services/T0/B0/XX'));
        self::assertNull(\AayushGauba\WordPress\validateWebhookUrl('https://127.0.0.1/hook'));
        self::assertNull(\AayushGauba\WordPress\validateWebhookUrl('https://169.254.169.254/latest/meta-data/'));
        self::assertNull(\AayushGauba\WordPress\validateWebhookUrl('https://localhost/hook'));
        self::assertNull(\AayushGauba\WordPress\validateWebhookUrl('file:///etc/passwd'));
    }

    public function testTrustedProxyCloudflareAndSpoofing(): void
    {
        $lib = getenv('AIWAF_PHP_DIR') ?: (getenv('HOME') . '/aiwaf-php');
        require_once $lib . '/vendor/autoload.php';
        $prevProxies = getenv('AIWAF_TRUSTED_PROXIES');
        $prevHeader = getenv('AIWAF_PROXY_HEADER');
        $oldServer = $_SERVER;
        try {
            putenv('AIWAF_TRUSTED_PROXIES=cloudflare');
            putenv('AIWAF_PROXY_HEADER=x-forwarded-for');
            // Cloudflare peer: real client IP is extracted.
            $_SERVER = ['REMOTE_ADDR' => '173.245.48.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.99, 173.245.48.1'];
            self::assertSame('198.51.100.99', \AIWAF\Core\TrustedProxy::resolve($_SERVER));
            // Untrusted peer: spoofed X-Forwarded-For is ignored.
            $_SERVER = ['REMOTE_ADDR' => '203.0.113.55', 'HTTP_X_FORWARDED_FOR' => '1.1.1.1'];
            self::assertSame('203.0.113.55', \AIWAF\Core\TrustedProxy::resolve($_SERVER));
        } finally {
            $_SERVER = $oldServer;
            putenv($prevProxies === false ? 'AIWAF_TRUSTED_PROXIES' : 'AIWAF_TRUSTED_PROXIES=' . $prevProxies);
            putenv($prevHeader === false ? 'AIWAF_PROXY_HEADER' : 'AIWAF_PROXY_HEADER=' . $prevHeader);
        }
    }

    public function testRestManifestBuildAndDriftComparison(): void
    {
        $lib = getenv('AIWAF_PHP_DIR') ?: (getenv('HOME') . '/aiwaf-php');
        require_once $lib . '/vendor/autoload.php';
        require_once __DIR__ . '/../operations.php';

        $built = \AayushGauba\WordPress\buildRestManifest([
            '/wp/v2/posts/(?P<id>[\d]+)' => [[
                'methods' => ['GET' => true, 'POST' => true, 'HEAD' => true],
                'args' => [
                    'id' => ['type' => 'integer'],
                    'title' => ['type' => 'string'],
                ],
            ]],
            '/complex/(?:a|b)/[0-9]+' => [[
                'methods' => ['GET' => true],
                'args' => [],
            ]],
        ], '/wp-json');

        self::assertArrayHasKey('/wp-json/wp/v2/posts/{id}', $built['routes']);
        self::assertSame(['/complex/(?:a|b)/[0-9]+'], $built['skipped']);

        $missing = \AayushGauba\WordPress\compareRestManifest($this->dir, $built);
        self::assertSame('missing', $missing['status']);
        self::assertSame(['/wp-json/wp/v2/posts/{id}'], $missing['added']);

        file_put_contents($this->dir . '/paths.json', json_encode($built['manifest']));
        $inSync = \AayushGauba\WordPress\compareRestManifest($this->dir, $built);
        self::assertSame('in_sync', $inSync['status']);

        $drifted = \AayushGauba\WordPress\buildRestManifest([
            '/wp/v2/posts/(?P<id>[\d]+)' => [[
                'methods' => ['GET' => true, 'POST' => true, 'DELETE' => true],
                'args' => [
                    'id' => ['type' => 'string'],
                    'coupon' => ['type' => 'string'],
                ],
            ]],
            '/wp/v2/pages' => [[
                'methods' => ['GET' => true],
                'args' => [],
            ]],
        ], '/wp-json');
        $report = \AayushGauba\WordPress\compareRestManifest($this->dir, $drifted);
        self::assertSame('out_of_date', $report['status']);
        self::assertSame(['/wp-json/wp/v2/pages'], $report['added']);
        self::assertSame(
            ['methods +DELETE', 'inputs +coupon', 'inputs -title', 'type id:int->text'],
            $report['changed']['/wp-json/wp/v2/posts/{id}']
        );
    }

    public function testSetupWizardStepSanitization(): void
    {
        require_once __DIR__ . '/../wizard.php';

        $draft = \AayushGauba\WordPress\wizardMergeStep([], 2, ['profile' => 'invalid']);
        self::assertSame('monitor', $draft['profile']);

        $draft = \AayushGauba\WordPress\wizardMergeStep($draft, 2, ['profile' => 'balanced']);
        self::assertSame('balanced', $draft['profile']);

        $draft = \AayushGauba\WordPress\wizardMergeStep($draft, 3, [
            'proxy_preset' => 'cloudflare',
            'proxy_header' => 'x-forwarded-for',
            'privacy_ip' => 'anonymize',
            'privacy_query' => 'strip',
        ]);
        self::assertSame('default,cloudflare', $draft['proxies']);
        self::assertSame('x-forwarded-for', $draft['proxy_header']);
        self::assertSame('anonymize', $draft['privacy_ip']);

        $draft = \AayushGauba\WordPress\wizardMergeStep($draft, 4, [
            'training' => '1',
            'bot_lists' => '1',
            'alerts' => '1',
            'slack_webhook' => 'http://127.0.0.1/bad',
        ]);
        self::assertTrue($draft['training']);
        self::assertTrue($draft['alerts']);
        self::assertTrue($draft['bot_lists']);
        // The plugin contacts the providers only when the owner ticks the box, in every mode.
        self::assertFalse(\AayushGauba\WordPress\wizardMergeStep(['profile' => 'strict'], 4, [])['bot_lists']);
        self::assertSame('', $draft['slack_webhook']);
        self::assertTrue($draft['slack_invalid']);
    }
}
