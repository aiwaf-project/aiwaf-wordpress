<?php
/**
 * Plugin Name: AIWAF
 * Description: Monitor and filter requests with the AIWAF PHP firewall.
 * Version: 1.0.3
 * Requires at least: 6.6
 * Requires PHP: 8.3
 * Author: Aayush Gauba
 * License: GPL-3.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain: aiwaf
 */

namespace AayushGauba\WordPress;

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Frameworks\WordPress\AiwafWordPressAdapter as Adapter;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

require_once __DIR__ . '/logging.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/ai_models.php';
require_once __DIR__ . '/notifications.php';
require_once __DIR__ . '/geo.php';
require_once __DIR__ . '/wizard.php';
require_once __DIR__ . '/operations.php';

require_once __DIR__ . '/security.php';
require_once __DIR__ . '/dashboard.php';

const OPTION = 'aiwaf_wp_settings';
const CRON = 'aiwaf_wp_training';
const BOT_LISTS_CRON = 'aiwaf_wp_bot_lists';

function deactivate(bool $network = false): void
{
    if ($network && is_multisite()) {
        for ($offset = 0; $ids = get_sites(['fields'=>'ids', 'number'=>100, 'offset'=>$offset, 'network_id'=>get_current_network_id()]); $offset += 100) {
            foreach ($ids as $id) {
                switch_to_blog($id);
                try { wp_clear_scheduled_hook(CRON); wp_clear_scheduled_hook(BOT_LISTS_CRON); wp_clear_scheduled_hook('aiwaf_refresh_routes'); } finally { restore_current_blog(); }
            }
        }
        return;
    }
    wp_clear_scheduled_hook(CRON); wp_clear_scheduled_hook(BOT_LISTS_CRON); wp_clear_scheduled_hook('aiwaf_refresh_routes');
}
register_deactivation_hook(__FILE__, __NAMESPACE__ . '\\deactivate');

function unavailable(string $reason): void
{
    add_action('admin_notices', static function () use ($reason) {
        if (current_user_can('manage_options')) {
            echo '<div class="notice notice-error"><p>' . esc_html('AIWAF is inactive. ' . $reason) . '</p></div>';
        }
    });
}

/** Network-wide option holding the random name of the data folder under uploads. */
const DATA_FOLDER_OPTION = 'aiwaf_wp_data_folder';

/**
 * The data folder: in the main site's uploads, under a random name kept in a network option,
 * so its address can't be guessed. protectDataFolder() adds deny rules for Apache and IIS.
 */
function uploadsDataDirectory(): ?string
{
    if (!function_exists('wp_upload_dir')) {
        return null;
    }
    $uploads = wp_upload_dir(null, false);
    $base = (string) ($uploads['basedir'] ?? '');
    if ($base === '') {
        return null;
    }
    if (function_exists('is_multisite') && is_multisite() && !is_main_site()) {
        $base = (string) preg_replace('~/sites/[0-9]+$~D', '', $base);
    }
    $name = get_site_option(DATA_FOLDER_OPTION);
    if ((!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) && is_multisite()) {
        // A site converted to a network kept the name in the main site's own options.
        $name = get_blog_option(get_main_site_id(), DATA_FOLDER_OPTION);
        if (is_string($name) && preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) {
            add_site_option(DATA_FOLDER_OPTION, $name);
        }
    }
    if (!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) {
        // add_site_option() keeps the first name if two requests race here.
        add_site_option(DATA_FOLDER_OPTION, 'aiwaf-' . bin2hex(random_bytes(12)));
        $name = get_site_option(DATA_FOLDER_OPTION);
        if (!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) {
            return null;
        }
    }
    return rtrim($base, '/') . '/' . $name;
}

/** Deny web access to a data folder inside the web root (Apache, LiteSpeed, IIS) and hide listings. */
function protectDataFolder(string $dir): void
{
    if (is_file($dir . '/.htaccess')) {
        return;
    }
    file_put_contents($dir . '/.htaccess', "# AIWAF private data\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
        . "<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n", LOCK_EX);
    file_put_contents($dir . '/web.config', '<?xml version="1.0" encoding="UTF-8"?>' . "\n<configuration><system.webServer>"
        . '<authorization><deny users="*" /></authorization></system.webServer></configuration>' . "\n", LOCK_EX);
    file_put_contents($dir . '/index.php', "<?php\n// Silence is golden.\n", LOCK_EX);
}

/**
 * Whether the web server serves the uploads data folder. Requests its index.php over loopback:
 * the deny rules answer 403, while a server that ignores them (nginx) runs the empty file and answers 200.
 * Returns null when the probe can't tell; cached for an hour.
 */
function dataFolderWebReachable(): ?bool
{
    if (!function_exists('wp_remote_get')) {
        return null;
    }
    $cached = get_site_transient('aiwaf_data_folder_probe');
    if (is_array($cached)) {
        return $cached['reachable'];
    }
    $name = get_site_option(DATA_FOLDER_OPTION);
    if (is_multisite()) {
        switch_to_blog(get_main_site_id());
    }
    $baseUrl = (string) (wp_upload_dir(null, false)['baseurl'] ?? '');
    if (is_multisite()) {
        restore_current_blog();
    }
    if (!is_string($name) || $baseUrl === '') {
        return null;
    }
    $response = wp_remote_get(rtrim($baseUrl, '/') . '/' . $name . '/index.php', ['timeout' => 5, 'redirection' => 0, 'sslverify' => false]);
    $code = is_wp_error($response) ? 0 : (int) wp_remote_retrieve_response_code($response);
    $reachable = $code === 0 ? null : $code === 200;
    if ($reachable !== null) {
        set_site_transient('aiwaf_data_folder_probe', ['reachable' => $reachable], HOUR_IN_SECONDS);
    }
    return $reachable;
}

/**
 * This site's data folder: always inside uploads, with a subfolder for each site of a network.
 * Null when it can't be created or written.
 */
function privateDirectory(): ?string
{
    $path = uploadsDataDirectory();
    if ($path === null || is_link($path)) {
        return null;
    }
    // uploads itself gets WordPress's usual permissions; only the data folder is private.
    if (!wp_mkdir_p(dirname($path)) || (!is_dir($path) && !@mkdir($path, 0700) && !is_dir($path))) {
        return null;
    }
    protectDataFolder($path);
    if (function_exists('is_multisite') && is_multisite()) {
        $path .= '/site-' . get_current_blog_id();
        if (is_link($path) || (!is_dir($path) && !@mkdir($path, 0700) && !is_dir($path))) {
            return null;
        }
    }
    $dir = realpath($path);
    return $dir !== false && is_writable($dir) ? $dir : null;
}

/**
 * Files the library would otherwise place from its own environment variables. The plugin fixes them
 * to its data folder, so nothing is written anywhere else.
 *
 * @return array<string, string>
 */
function dataFileSettings(string $dir): array
{
    return [
        'AIWAF_RESOURCE_DIR' => $dir,
        'AIWAF_DATA_DIR' => $dir,
        'AIWAF_MODEL_PATH' => $dir . '/forest_model.json',
        'AIWAF_TRAINING_STATE_DIR' => $dir,
        'AIWAF_FEATURE_LOG' => $dir . '/request_features.csv',
        'AIWAF_REQUEST_HISTORY_FILE' => $dir . '/history/requests',
        'AIWAF_HONEYPOT_STATE_DIR' => $dir . '/honeypot_timing',
    ];
}

function options(): array
{
    return array_merge([
        'profile' => 'monitor',
        'training' => false,
        'bot_lists' => false,
        'logs' => false,
        'days' => 14,
        'rate' => true,
        'max' => 0,
        'window' => 0,
        'flood' => 0,
        'privacy_ip' => 'full',
        'privacy_query' => 'strip',
        'proxies' => '',
        'proxy_header' => 'auto',
        'geo_enabled' => false,
        'geo_block' => [],
        'geo_allow' => [],
        'cidr_allow' => [],
        'cidr_block' => [],
        'custom_rules' => [],
        'alerts' => false,
        'alert_login_threshold' => 5,
        'alert_attack_threshold' => 1,
        'alert_cooldown_minutes' => 60,
        'slack_webhook' => '',
        'webhook_url' => '',
    ], (array) get_option(OPTION, []));
}

function schedule(): void
{
    if (!options()['training']) {
        wp_clear_scheduled_hook(CRON);
    } elseif (!wp_next_scheduled(CRON)) {
        wp_schedule_event(time() + DAY_IN_SECONDS, 'daily', CRON);
    }
    if (!options()['bot_lists']) {
        wp_clear_scheduled_hook(BOT_LISTS_CRON);
    } elseif (!wp_next_scheduled(BOT_LISTS_CRON)) {
        // The first run follows shortly, so turning it on takes effect the same day.
        wp_schedule_event(time() + MINUTE_IN_SECONDS, 'daily', BOT_LISTS_CRON);
    }
}

/**
 * Downloads the IP lists of the AI bots the site allows, from the companies that run them. Sites of
 * a network share the files, so only the first one each day downloads.
 */
function refreshBotLists(): void
{
    $allowed = (array) Config::toRuntimeConfig()->get('header_validation.allowed_bots', \AIWAF\Core\BotRegistry::DEFAULT_ALLOWED);
    try {
        $results = \AIWAF\Core\BotLists::refresh($allowed, static function (string $url): string {
            // WordPress's default User-Agent holds the site's address.
            $response = wp_safe_remote_get($url, ['timeout' => 5, 'redirection' => 0, 'limit_response_size' => 1000001,
                'user-agent' => 'aiwaf-bot-lists', 'headers' => ['Accept' => 'application/json']]);
            if (is_wp_error($response)) {
                throw new \RuntimeException($response->get_error_message()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Saved as text and escaped when shown.
            }
            $code = (int) wp_remote_retrieve_response_code($response);
            if ($code !== 200) {
                throw new \RuntimeException('HTTP ' . (int) $code);
            }
            return (string) wp_remote_retrieve_body($response);
        });
        $failed = array_filter($results);
    } catch (\Throwable $e) {
        $failed = ['' => $e->getMessage()];
    }
    update_option('aiwaf_wp_bot_lists_result', ['time' => time(), 'failed' => $failed], false);
}

function train(): string
{
    (new AIWAF())->detectAndTrain();
    $telemetry = AIWAF::getLastTrainingTelemetry();
    $status = (string) ($telemetry['status'] ?? 'unknown');
    $dir = privateDirectory();
    if ($dir !== null) {
        snapshotTrainedModel($dir, $status, $telemetry);
    }
    update_option('aiwaf_wp_last_training', gmdate('Y-m-d H:i') . ' UTC — ' . $status, false);
    return $status;
}

function boot(): void
{
    if (recovery()) return;
    if (is_file(__DIR__ . '/vendor/autoload.php')) {
        require_once __DIR__ . '/vendor/autoload.php';
    }
    if (!method_exists(Adapter::class, 'canEditCode') || !method_exists(AIWAF::class, 'recordResponseOnce')
        || !method_exists(Config::class, 'givenSetting') || !method_exists(\AIWAF\Core\Env::class, 'useValues')) {
        problem('Install the bundled ZIP with the WordPress-compatible AIWAF PHP dependency.');
        return;
    }
    $dir = privateDirectory();
    if (!$dir) {
        problem('The data folder in uploads could not be created or written. Make the uploads folder writable by PHP.');
        return;
    }
    \AIWAF\Core\Env::useValues(dataFileSettings($dir));
    $settings = options();
    try {
        importNamedFolder($dir);
        removeUnusedFolder();
        rotateLogs($dir, (int)$settings['days']);
        $probe = $dir . '/.check-' . bin2hex(random_bytes(6));
        if (@file_put_contents($probe, '1') !== 1 || !@unlink($probe)) throw new \RuntimeException();
    } catch (\Throwable $e) {
        problem('The data folder in uploads is not writable. Check its owner and permissions.');
        return;
    }
    $disabled = exclusions($settings);
    $envDefaults = [
        'AIWAF_ACCESS_LOG' => $dir . '/aiwaf_access.log',
        'AIWAF_ERROR_LOG' => $settings['logs'] ? '1' : '0',
    ];
    foreach ($envDefaults as $key => $value) {
        if (!function_exists('getenv') || getenv($key) === false) {
            $_ENV[$key] = $value;
        }
    }
    if ((fileperms($dir) & 0077) !== 0) {
        logError('[AIWAF] Private data directory permissions are too broad; chmod 0700 ' . $dir);
    }
    $sqlite = extension_loaded('pdo_sqlite');
    $rates = ['enabled' => $sqlite && $settings['rate'], 'backend' => $sqlite ? 'db' : 'memory',
              'db_path' => $dir . '/rates.sqlite'];
    foreach (['max'=>'max_requests','window'=>'window_seconds','flood'=>'flood_threshold'] as $name=>$key) {
        if ($settings[$name] > 0) $rates[$key] = (int)$settings[$name];
    }
    $geoBlock = [
        'enabled' => !empty($settings['geo_enabled']),
        'block_countries' => (array) ($settings['geo_block'] ?? []),
        'allow_countries' => (array) ($settings['geo_allow'] ?? []),
    ];
    // The downloaded database; without it the library's bundled copy is used when present (a Composer
    // install), and otherwise no country is known, so country rules refuse nobody.
    if ($geoPath = geoDatabasePath()) {
        $geoBlock['db_path'] = $geoPath;
    }
    // Proxy settings left empty or on auto fall through to AIWAF_TRUSTED_PROXIES and
    // AIWAF_PROXY_HEADER, then to the private ranges.
    $proxy = [];
    if (trim((string) ($settings['proxies'] ?? '')) !== '') {
        $proxy['trusted_proxies'] = trim((string) $settings['proxies']);
    }
    if (in_array($settings['proxy_header'] ?? 'auto', ['x-forwarded-for', 'x-real-ip'], true)) {
        $proxy['proxy_header'] = (string) $settings['proxy_header'];
    }
    Config::useSettings(apply_filters('aiwaf_wp_config', ($proxy ? ['security' => $proxy] : []) + [
        'profile' => $settings['profile'],
        'storage' => ['backend' => $sqlite ? 'db' : 'file', 'db_path' => $dir . '/state.sqlite',
                      'file_path' => $dir . '/state.json', 'data_dir' => $dir],
        'rate_limiting' => $rates,
        'geo_block' => $geoBlock,
        'ip_keyword_block' => [
            // Never learn or block WordPress's REST prefix; disable pre-request keyword
            // learning because WordPress routes/permalinks are routinely > 50 chars before routing.
            // Offline training (wp aiwaf train / WP-Cron) still learns from real 404 access logs.
            'keyword_learning_enabled' => false,
            'exempt_keywords' => ['json'],
        ],
        'disabled_middlewares' => $disabled,
        'manifest_path' => $dir . '/paths.json',
        'logging_middleware' => ['enabled' => $settings['training'], 'log_dir' => $dir, 'log_format' => 'combined'],
    ]));
    AIWAF::onRefusal(static fn(array $event) => recordEvent($dir, $event));
    add_action('admin_post_aiwaf_manage', static fn() => manage($dir));
    add_action('admin_post_aiwaf_export', static fn() => exportEventsAction($dir));
    add_action('admin_post_aiwaf_wizard', static fn() => handleWizardPost($dir));
    add_action('admin_notices', __NAMESPACE__ . '\\deliveryNotice');
    add_action('admin_notices', __NAMESPACE__ . '\\importNotice');
    if (function_exists('add_filter')) {
        securityHooks($dir, $disabled, Config::toRuntimeConfig()->get('profile') === 'monitor');
        routeHooks($dir);
    }
    add_action('init', static function () use ($dir, $settings) {
        if (PHP_SAPI !== 'cli') {
            traffic($dir, 'requests', $settings['days']);
            $monitor = Config::toRuntimeConfig()->get('profile') === 'monitor';
            $ip = \AIWAF\Utils::getClientIp();
            $method = sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? 'GET'));
            $path = explode('?', requestUri(), 2)[0];
            $decision = evaluateCustomPolicy($dir, $settings, $ip, $method, $path);
            if ($decision !== null) {
                if ($decision['action'] === 'allow') {
                    add_filter('aiwaf_is_exempt_request', '__return_true');
                } elseif ($decision['action'] === 'monitor') {
                    recordEvent($dir, ['rule' => $decision['rule'], 'status' => 403, 'monitor' => true,
                        'ip' => $ip, 'method' => $method, 'path' => $path]);
                } elseif ($decision['action'] === 'block') {
                    recordEvent($dir, ['rule' => $decision['rule'], 'status' => 403, 'monitor' => $monitor,
                        'ip' => $ip, 'method' => $method, 'path' => $path]);
                    if (!$monitor && function_exists('wp_die')) {
                        wp_die(esc_html__('Forbidden', 'aiwaf'), 'AIWAF', ['response' => 403]);
                    }
                }
            }
        }
    }, -1);
    Adapter::register();
    add_action(CRON, static function () {
        if (options()['training']) {
            train();
        }
    });
    add_action(BOT_LISTS_CRON, static function () {
        if (options()['bot_lists']) {
            refreshBotLists();
        }
    });
    add_action('update_option_' . OPTION, __NAMESPACE__ . '\\schedule', 10, 0);
    add_action('add_option_' . OPTION, __NAMESPACE__ . '\\schedule', 10, 0);
    if (($settings['training'] && !wp_next_scheduled(CRON)) || ($settings['bot_lists'] && !wp_next_scheduled(BOT_LISTS_CRON))) {
        schedule();
    }
    if (defined('WP_CLI') && WP_CLI) {
        \WP_CLI::add_command('aiwaf train', static function () {
            \WP_CLI::log(train());
        });
    }
    if (is_admin()) {
        require __DIR__ . '/settings.php';
    }
}
add_action('plugins_loaded', __NAMESPACE__ . '\\boot', 1);
