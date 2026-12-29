<?php
// Only started by run.py in a disposable document root.
if (PHP_SAPI !== 'cli-server' || !getenv('AIWAF_TEST_URL')) exit;
define('ABSPATH', getcwd() . '/');
define('WP_CONTENT_DIR', ABSPATH . 'wp-content');
define('DAY_IN_SECONDS', 86400);
define('MINUTE_IN_SECONDS', 60);
$scenario = $_SERVER['HTTP_SCENARIO'] ?? 'request';
if ($scenario === 'bypass') define('AIWAF_WP_BYPASS', true);
function wp_die($text, $title, $args) { http_response_code($args['response']); exit($text); }
// The data folder is always in uploads; 'unsafe' and 'failed' have an uploads folder that can't be used.
const DATA_NAME = 'aiwaf-0123456789abcdef01234567';
define('UPLOADS_DIR', in_array($scenario, ['unsafe','failed'], true) ? '/proc/uploads' : dirname(getcwd()) . '/uploads');
define('DATA_DIR', UPLOADS_DIR . '/' . DATA_NAME);
function wp_upload_dir($time = null, $create = true) { return ['basedir' => UPLOADS_DIR, 'baseurl' => '/uploads']; }
function wp_mkdir_p($dir) { return is_dir($dir) || @mkdir($dir, 0755, true) || is_dir($dir); }
function wp_delete_file($file) { @unlink($file); }
function is_multisite() { return false; }
function get_site_option($name, $default = false) { return $name === 'aiwaf_wp_data_folder' ? DATA_NAME : $default; }
function esc_url_raw($url) { return preg_replace('~[^a-z0-9-\~+_.?#=!&;,/:%@$|*\'()\[\]]~i', '', (string) $url); }
foreach ((require __DIR__ . '/cases.php')['files'] as $file) {
    if (!is_dir(dirname(ABSPATH . $file))) mkdir(dirname(ABSPATH . $file), 0700, true);
    touch(ABSPATH . $file);
}
$_SERVER['REMOTE_ADDR'] = '203.0.113.' . (int) ($_SERVER['HTTP_CLIENT_ID'] ?? 200);
$settings = ['profile' => $_SERVER['HTTP_PROFILE'] ?? 'monitor',
             'training' => in_array($scenario, ['cron', 'record'], true),
             'bot_lists' => $scenario === 'bot-lists'];
if ($scenario === 'unsafe') $settings['profile'] = 'monitor';
if ($scenario === 'exceptions') $settings['exceptions'] = ['/allowed'=>['ip_keyword_block']];
if ($scenario === 'disabled') $settings['disabled'] = ['ip_keyword_block'];
function wp_salt($scheme) { return 'fixture'; }
function get_current_blog_id() { return 1; }
function register_deactivation_hook($file, $callback) { $GLOBALS['deactivate'] = $callback; }
function get_option($name, $default = false) {
    return $name === 'aiwaf_wp_settings' ? $GLOBALS['settings'] : $default;
}
function update_option($name, $value, $autoload = null) { $GLOBALS['saved'][$name] = $value; }
function add_action($hook, $callback, ...$args) { $GLOBALS['hooks'][$hook][] = $callback; }
function do_action($hook) { foreach ($GLOBALS['hooks'][$hook] ?? [] as $cb) $cb(); }
function apply_filters($hook, $value) {
    if ($hook === 'aiwaf_wp_config' && $GLOBALS['scenario'] === 'rate') {
        $value['rate_limiting']['max_requests'] = 1;
    }
    return $value;
}
function is_admin() { return true; }
function is_user_logged_in() { return !empty($_SERVER['HTTP_LOGGED_IN']); }
function current_user_can($cap, $id = null) {
    return ($cap === 'manage_options' && $GLOBALS['scenario'] !== 'subscriber')
        || ($cap === 'edit_post' && $id === 12 && $GLOBALS['scenario'] !== 'no-edit');
}
function wp_verify_nonce($nonce, $action) { return $nonce === 'abc123' && $action === 'wp_rest'; }
function wp_schedule_event($time, $interval, $hook) { $GLOBALS['schedule'][] = [$interval, $hook]; }
function wp_next_scheduled($hook) { return in_array($hook, array_column($GLOBALS['schedule'] ?? [], 1), true); }
function wp_clear_scheduled_hook($hook) {
    $GLOBALS['schedule'] = array_values(array_filter($GLOBALS['schedule'] ?? [], static fn($event) => $event[1] !== $hook));
}
function wp_safe_remote_get($url, $args) {
    $GLOBALS['asked'][$url] = $args['user-agent'];
    return str_contains($url, 'perplexity') ? ['code' => 503, 'body' => '']
        : ['code' => 200, 'body' => '{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}'];
}
function is_wp_error($response) { return false; }
function wp_remote_retrieve_response_code($response) { return $response['code']; }
function wp_remote_retrieve_body($response) { return $response['body']; }
function add_options_page($title, $name, $cap, $slug, $callback) { $GLOBALS['page'] = $callback; }
function register_setting($group, $name, $args) { $GLOBALS['sanitize'] = $args['sanitize_callback']; }
function esc_html($text) { return htmlspecialchars((string)$text, ENT_QUOTES); }
// Translation functions: English, as WordPress returns without a translation.
function __($text, $domain = 'default') { return $text; }
function _n($single, $plural, $number, $domain = 'default') { return $number == 1 ? $single : $plural; }
function esc_html__($text, $domain = 'default') { return esc_html($text); }
function esc_html_e($text, $domain = 'default') { echo esc_html($text); }
function esc_attr__($text, $domain = 'default') { return esc_attr($text); }
function esc_attr_e($text, $domain = 'default') { echo esc_attr($text); }
function number_format_i18n($number, $decimals = 0) { return number_format((float)$number, $decimals); }
function esc_attr($text) { return esc_html($text); }
function esc_url($url) { return htmlspecialchars((string)$url, ENT_QUOTES); }
function checked($a, $b = true, $display = true) { $r = $a == $b ? 'checked' : ''; if ($display) echo $r; return $r; }
function selected($a, $b = true, $display = true) { $r = $a == $b ? 'selected' : ''; if ($display) echo $r; return $r; }
function wp_unslash($s) { return $s; }
function sanitize_text_field($s) { return trim((string)$s); }
function sanitize_key($s) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower((string)$s)); }
function absint($n) { return abs((int)$n); }
function wp_kses($s, $allowed) { return (string)$s; }
function wp_parse_url($url, $component = -1) { return parse_url((string)$url, $component); }
function wp_strip_all_tags($s) { return trim(strip_tags((string)$s)); }
function admin_url($s) { return '/wp-admin/'.$s; }
function wp_create_nonce($s) { return 'nonce'; }
function wp_nonce_field($s) { echo 'nonce'; }
function settings_fields($group) { echo 'settings-' . $group; }
function submit_button() { echo 'Save changes'; }

require ABSPATH . 'aiwaf/aiwaf.php';
do_action('plugins_loaded');
if (in_array($scenario, ['bypass','unsafe'], true)) {
    do_action('admin_notices');
    return;
}
if (empty($hooks['init'])) throw new RuntimeException('Missing protection hook');
if ($scenario === 'cron') {
    do_action('update_option_aiwaf_wp_settings');
    $before = $schedule;
    do_action('aiwaf_wp_training');
    $deactivate();
    echo json_encode([$before, $schedule, $saved['aiwaf_wp_last_training']]);
    return;
}
if ($scenario === 'bot-lists') {
    do_action('update_option_aiwaf_wp_settings');
    $before = $schedule;
    do_action('aiwaf_wp_bot_lists');
    $lists = json_decode((string) file_get_contents(DATA_DIR . '/bot_lists.json'), true)['lists'];
    unlink(DATA_DIR . '/bot_lists.json');
    $deactivate();
    echo json_encode([$before, $schedule, $asked, array_keys($lists), $saved['aiwaf_wp_bot_lists_result']['failed']]);
    return;
}
if ($scenario === 'sanitize') {
    do_action('admin_init');
    echo json_encode([$sanitize(['profile'=>'bad']), $sanitize(['profile'=>'strict','training'=>'1','bot_lists'=>'1'])]);
    return;
}
if (in_array($scenario, ['admin', 'subscriber'], true)) {
    do_action('admin_menu');
    $page();
    return;
}
do_action('init');
do_action('shutdown');
if ($scenario === 'record') {
    do_action('shutdown');
    echo count(file(DATA_DIR . '/aiwaf_access.log'));
    return;
}
echo 'allowed';
