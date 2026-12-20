<?php
namespace AayushGauba\WordPress;

use AIWAF\Core\MultipartPolicy;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

const CHECKS = [
    'header_validation'=>'Headers', 'method_validation'=>'HTTP methods',
    'ip_keyword_block'=>'SQL, command injection and path checks', 'rate_limit'=>'Rate limits',
    'honeypot'=>'Form timing and honeypot', 'uuid_tamper'=>'UUID tampering',
    'ai_anomaly'=>'AI anomaly detection', 'login'=>'Account throttling', 'uploads'=>'Media upload checks',
];

/** CHECKS with labels translated for display. */
function checkLabels(): array
{
    return [
        'header_validation' => __('Headers', 'aiwaf'), 'method_validation' => __('HTTP methods', 'aiwaf'),
        'ip_keyword_block' => __('SQL, command injection and path checks', 'aiwaf'), 'rate_limit' => __('Rate limits', 'aiwaf'),
        'honeypot' => __('Form timing and honeypot', 'aiwaf'), 'uuid_tamper' => __('UUID tampering', 'aiwaf'),
        'ai_anomaly' => __('AI anomaly detection', 'aiwaf'), 'login' => __('Account throttling', 'aiwaf'),
        'uploads' => __('Media upload checks', 'aiwaf'),
    ] + CHECKS;
}

function alert(string $category, string $message): void
{
    $settings = options();
    if (empty($settings['alerts']) && empty($settings['slack_webhook']) && empty($settings['webhook_url'])) {
        return;
    }
    dispatchNotifications($category, $message);
}

function recovery(): bool
{
    if (defined('WP_CLI') && WP_CLI) {
        \WP_CLI::add_command('aiwaf recovery', static function ($args) {
            $mode = $args[0] ?? '';
            if (!in_array($mode, ['on','off'], true)) \WP_CLI::error(__('Use wp aiwaf recovery on or off', 'aiwaf'));
            update_option('aiwaf_wp_recovery', $mode === 'on' ? time()+900 : 0, false);
            \WP_CLI::success($mode === 'on' ? __('Firewall paused for 15 minutes.', 'aiwaf') : __('Recovery disabled. Check AIWAF_WP_BYPASS too.', 'aiwaf'));
        });
    }
    if ((defined('AIWAF_WP_BYPASS') && AIWAF_WP_BYPASS === true) || (int)get_option('aiwaf_wp_recovery', 0) > time()) {
        unavailable('Emergency recovery is enabled. Clear AIWAF_WP_BYPASS or run wp aiwaf recovery off.');
        return true;
    }
    return false;
}

function migrate(string $dir): void
{
    if (get_option('aiwaf_wp_migrated', false)) return;
    $id = substr(hash_hmac('sha256', ABSPATH . get_current_blog_id(), wp_salt('auth')), 0, 32);
    $old = sys_get_temp_dir() . '/aiwaf-' . $id;
    if (!is_dir($old) || realpath($old) === $dir) {
        update_option('aiwaf_wp_migrated', true, false);
        return;
    }
    if (is_link($old) || (fileperms($old) & 0022) || fileowner($old) !== fileowner($dir)) {
        throw new \RuntimeException('Unsafe legacy storage. Verify ownership and migrate manually.');
    }
    $lock = fopen($dir . '/migration.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX)) throw new \RuntimeException('Migration lock failed');
    try {
        $tree = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($old, \FilesystemIterator::SKIP_DOTS));
        foreach ($tree as $file) {
            if ($file->isLink() || !$file->isFile()) continue;
            $target = $dir . substr($file->getPathname(), strlen($old));
            if (file_exists($target)) continue;
            if (!is_dir(dirname($target)) && !mkdir(dirname($target), 0700, true)) throw new \RuntimeException('Cannot migrate directory');
            $tmp = $target . '.' . bin2hex(random_bytes(8));
            if (!copy($file->getPathname(), $tmp) || !@chmod($tmp, 0600) || !rename($tmp, $target)) {
                @unlink($tmp);
                throw new \RuntimeException('Storage migration failed');
            }
        }
        update_option('aiwaf_wp_migrated', true, false);
    } finally {
        fclose($lock);
    }
}

function problem(string $reason): void
{
    unavailable($reason);
    logError('[AIWAF] ' . $reason);
    // This can run while the plugin loads, before translations may be loaded (WordPress warns about
    // that), so the text is translated only once the theme is set up.
    $ready = function_exists('did_action') && did_action('after_setup_theme');
    alert($ready ? __('Protection failure', 'aiwaf') : 'Protection failure', $reason);
    if (options()['profile'] !== 'monitor' && PHP_SAPI !== 'cli' && function_exists('wp_die')) {
        wp_die($ready ? esc_html__('Firewall unavailable. Contact the site administrator.', 'aiwaf')
            : 'Firewall unavailable. Contact the site administrator.', 'AIWAF', ['response'=>503]);
    }
}

function exclusions(array $settings): array
{
    $disabled = $settings['disabled'] ?? [];
    $path = explode('?', (string) wp_unslash($_SERVER['REQUEST_URI'] ?? '/'), 2)[0]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The firewall inspects the raw request; it is never output.
    foreach ($settings['exceptions'] ?? [] as $route => $names) {
        if ($path === $route) $disabled = array_merge($disabled, $names);
    }
    return array_values(array_intersect(array_keys(CHECKS), $disabled));
}

/** Failed sign-ins before the cooldown starts, for one account from one address. */
const LOGIN_COOLDOWN_AFTER = 5;
/**
 * Failed sign-ins for one account from all addresses, within 15 minutes, after which each further
 * failure pauses that account for LOGIN_ACCOUNT_PAUSE seconds. Slows guessing spread over many
 * addresses without the long per-address cooldown that would lock the owner out.
 */
const LOGIN_ACCOUNT_SOFT_LIMIT = 20;
const LOGIN_ACCOUNT_PAUSE = 30;

/** Failures for one account from every address: ['count' => int, 'until' => int]. */
function loginAccountState(int $id): array
{
    $state = get_transient('aiwaf_login_alerts_' . $id);
    // Earlier versions stored the bare count.
    return is_array($state) ? $state + ['count' => 0, 'until' => 0] : ['count' => (int) $state, 'until' => 0];
}

function loginAccount(string $name): ?object
{
    $account = get_user_by('login', $name) ?: get_user_by('email', $name);
    return $account ?: null;
}

/**
 * The cooldown counter for one account from one client address. Keyed by both, so failures from
 * one address can't lock the account's owner out everywhere else.
 */
function loginKey(string $name, string $ip): ?string
{
    $account = loginAccount($name);
    return $account ? 'aiwaf_login_' . $account->ID . '_' . substr(hash('sha256', $ip), 0, 16) : null;
}

function securityHooks(string $dir, array $disabled, bool $monitor): void
{
    $event = static function ($rule, $status) use ($dir, $monitor) {
        recordEvent($dir, ['rule'=>$rule, 'status'=>$status, 'monitor'=>$monitor,
            'ip'=>\AIWAF\Utils::getClientIp(), 'method'=>sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? 'CLI')),
            'path'=>(string) wp_unslash($_SERVER['REQUEST_URI'] ?? '/')]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The firewall inspects the raw request; it is never output.
    };
    if (!in_array('login', $disabled, true)) {
        add_filter('authenticate', static function ($user, $name) use ($event, $monitor) {
            $account = loginAccount((string) $name);
            $key = loginKey((string)$name, \AIWAF\Utils::getClientIp());
            if ($key && ((get_transient($key)['until'] ?? 0) > time()
                    || loginAccountState((int) $account->ID)['until'] > time())) {
                $event('login_throttle', 429);
                if (!$monitor) return new \WP_Error('aiwaf_throttle', __('Too many attempts. Please try again later.', 'aiwaf'));
            }
            return $user;
        }, PHP_INT_MAX, 2);
        add_action('wp_login_failed', static function ($name, $error) use ($event) {
            if (in_array('aiwaf_throttle', $error->get_error_codes(), true)) return;
            $account = loginAccount((string) $name);
            $key = loginKey((string) $name, \AIWAF\Utils::getClientIp());
            if (!$account || !$key) return;
            $count = (get_transient($key)['count'] ?? 0) + 1;
            $delay = $count < LOGIN_COOLDOWN_AFTER ? 0 : min(300, 15 * (2 ** min(5, $count - LOGIN_COOLDOWN_AFTER)));
            set_transient($key, ['count'=>$count,'until'=>time()+$delay], 900);
            // The account-wide count drives the alert and the soft limit across addresses.
            $state = loginAccountState((int) $account->ID);
            $total = (int) $state['count'] + 1;
            $until = $total > LOGIN_ACCOUNT_SOFT_LIMIT ? time() + LOGIN_ACCOUNT_PAUSE : (int) $state['until'];
            set_transient('aiwaf_login_alerts_' . $account->ID, ['count' => $total, 'until' => $until], 900);
            $threshold = max(1, min(100, (int) (options()['alert_login_threshold'] ?? 5)));
            if ($total === $threshold) {
                $event('failed_login_threshold', 401);
                alert(__('Login failures', 'aiwaf'), sprintf(
                    /* translators: %d: number of failed sign-ins */
                    _n('%d failed sign-in for one account within the rolling failure window.',
                       '%d failed sign-ins for one account within the rolling failure window.', $threshold, 'aiwaf'), $threshold));
            }
        }, 10, 2);
        add_action('wp_login', static function ($name, $user) {
            delete_transient('aiwaf_login_' . $user->ID . '_' . substr(hash('sha256', \AIWAF\Utils::getClientIp()), 0, 16));
            delete_transient('aiwaf_login_alerts_' . $user->ID);
        }, 10, 2);
    }
    if (!in_array('uploads', $disabled, true)) {
        $inspect = static function ($file) use ($event, $monitor) {
            if (!empty($file['error'])) return $file;
            $name = (string)($file['name'] ?? '');
            $rule = MultipartPolicy::inspectUploads([$file]);
            if (!$rule && preg_match('/(?:^|\.)(?:php\d*|phtml|phar|cgi|exe|com|bat|cmd|sh|jsp|asp[x]?)(?:\.|$)/i', $name)) {
                $rule = 'executable_upload';
            }
            if (!$rule) {
                $tmpName = $file['tmp_name'] ?? '';
                if (!is_string($tmpName) || $tmpName === '' || str_contains($tmpName, '://') || is_link($tmpName) || !is_file($tmpName)) {
                    $rule = 'executable_upload';
                } else {
                    $prefix = @file_get_contents($tmpName, false, null, 0, 16384);
                    if ($prefix === false || preg_match('/^(?:MZ|\x7fELF|#!)|<\?(?:php\b|=)/i', $prefix)) $rule = 'executable_upload';
                }
            }
            if ($rule) {
                $event('upload_' . $rule, 403);
                alert(__('Suspicious upload', 'aiwaf'), __('An upload triggered the executable or multipart policy.', 'aiwaf'));
                if (!$monitor) $file['error'] = 'AIWAF rejected this upload.';
            }
            return $file;
        };
        add_filter('wp_handle_upload_prefilter', $inspect);
        add_filter('wp_handle_sideload_prefilter', $inspect);
    }
}

function queueDiscovery(): void
{
    if (!wp_next_scheduled('aiwaf_refresh_routes')) wp_schedule_single_event(time()+60, 'aiwaf_refresh_routes');
}

function routeHooks(string $dir): void
{
    foreach (['activated_plugin','deactivated_plugin','deleted_plugin','upgrader_process_complete','update_option_permalink_structure'] as $hook) {
        add_action($hook, __NAMESPACE__ . '\\queueDiscovery', 10, 0);
    }
    if (!get_option('aiwaf_wp_discovery_attempt') && !is_file($dir.'/paths.json')) queueDiscovery();
    add_action('aiwaf_refresh_routes', static function () use ($dir) {
        update_option('aiwaf_wp_discovery_attempt', time(), false);
        try {
            update_option('aiwaf_wp_routes', discover($dir), false);
            update_option('aiwaf_wp_route_error', '', false);
        } catch (\Throwable $e) {
            update_option('aiwaf_wp_route_error', $e->getMessage(), false);
            alert(__('Schema refresh failed', 'aiwaf'), __('Review REST route discovery in Settings → AIWAF.', 'aiwaf'));
        }
    });
}
