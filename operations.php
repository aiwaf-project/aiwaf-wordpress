<?php
namespace AayushGauba\WordPress;

use AIWAF\Core\PathManifest;
use AIWAF\Core\StorageBackend;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

function rotateLogs(string $dir, int $days): void
{
    $lock = @fopen($dir . '/rotation.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) return;
    try {
        $cutoff = time() - $days * DAY_IN_SECONDS;
        foreach (['events.jsonl' => 1048576, 'aiwaf_access.log' => 16777216] as $file => $limit) {
            $path = $dir . '/' . $file;
            clearstatcache(true, $path);
            $marker = $path . '.started';
            if (is_file($path) && !is_file($marker)) touch($marker, filemtime($path));
            if (is_file($path) && (filemtime($path) < $cutoff || filesize($path) >= $limit
                || (is_file($marker) && filemtime($marker) < $cutoff))) {
                if (filemtime($path) < $cutoff) {
                    unlink($path);
                } else {
                    for ($i = 3; $i >= 1; --$i) {
                        $from = $i === 1 ? $path : $path . '.' . ($i - 1);
                        if (is_file($from)) rename($from, $path . '.' . $i);
                    }
                }
            }
            if (!is_file($path) && is_file($marker)) unlink($marker);
            for ($i = 1; $i <= 3; ++$i) {
                $archive = $path . '.' . $i;
                if (is_file($archive) && filemtime($archive) < $cutoff) unlink($archive);
            }
        }
        $last = $dir . '/last-event.txt';
        if (is_file($last) && filemtime($last) < $cutoff) unlink($last);
        // Deleting old rows is a write transaction: once an hour is enough, not on every request.
        $pruned = $dir . '/prune.stamp';
        if (!is_file($pruned) || filemtime($pruned) < time() - 3600) {
            @touch($pruned);
            pruneEventDb($dir, $days);
        }
    } finally {
        fclose($lock);
    }
}

function recordEvent(string $dir, array $event): void
{
    $settings = options();
    traffic($dir, 'events', (int) $settings['days']);
    if ($event['status'] >= 500) {
        alert(__('Protection failure', 'aiwaf'), __('An AIWAF check was unavailable.', 'aiwaf'));
    } elseif (in_array($event['rule'], ['sql_injection', 'injection_risk', 'Flood pattern'], true)) {
        $threshold = max(1, min(1000, (int) ($settings['alert_attack_threshold'] ?? 1)));
        $hitCount = 1;
        if ($threshold > 1 && function_exists('get_transient') && function_exists('set_transient')) {
            $hitKey = 'aiwaf_attack_hits';
            $hitCount = ((int) get_transient($hitKey)) + 1;
            set_transient($hitKey, $hitCount >= $threshold ? 0 : $hitCount, 300);
        }
        if ($hitCount >= $threshold) {
            alert(__('Attack detected', 'aiwaf'), sprintf(
                /* translators: %s: firewall rule name */
                __('Rule triggered: %s. Review the AIWAF dashboard.', 'aiwaf'), $event['rule']));
        }
    }
    $mode = $event['monitor'] ? 'Monitor' : 'Blocked';
    $rule = substr(sanitize_text_field((string) $event['rule']), 0, 100);
    $status = (int) $event['status'];
    $time = time();
    // Encoded first, so esc_url_raw() has no unusual characters to delete from the record.
    $rawPath = esc_url_raw(encodeUrlText((string) ($event['path'] ?? '/'))) ?: '/';
    [$cleanPath, $rawQuery] = array_pad(explode('?', $rawPath, 2), 2, '');
    $query = ($settings['privacy_query'] ?? 'strip') === 'redacted' ? substr(redactEventQuery($rawQuery), 0, 240) : '';
    $row = compact('time', 'mode', 'rule', 'status') + [
        'ip' => applyPrivacyIp((string) ($event['ip'] ?? ''), $settings),
        'method' => substr(sanitize_text_field((string) ($event['method'] ?? 'CLI')), 0, 12),
        'path' => substr($cleanPath, 0, 180),
        'query' => $query,
    ];
    storeEventRow($dir, $row);
    $lastFile = $dir . '/last-event.txt';
    @file_put_contents($lastFile, gmdate('c') . " $mode $status $rule", LOCK_EX);
    @chmod($lastFile, 0600);
}

function history(string $dir, int $days, string $search, array $filters = []): array
{
    $filters['search'] = $search;
    return queryEvents($dir, $days, $filters);
}

/**
 * Build the WordPress REST route policy manifest in memory without writing to disk.
 *
 * @param array<string, array<int, array<string, mixed>>>|null $rawRoutes Optional override for testing.
 * @return array{manifest:array<string, mixed>, routes:array<string, array<string, mixed>>, skipped:array<int, string>}
 */
function buildRestManifest(?array $rawRoutes = null, ?string $base = null): array
{
    $routes = [];
    $skipped = [];
    if ($rawRoutes === null) {
        if (!get_option('permalink_structure')) {
            throw new \RuntimeException(esc_html__('Enable pretty permalinks before generating a REST manifest.', 'aiwaf'));
        }
        $base = rtrim((string) wp_parse_url(rest_url(), PHP_URL_PATH), '/');
        $rawRoutes = rest_get_server()->get_routes();
    } else {
        $base = rtrim((string) ($base ?? '/wp-json'), '/');
    }
    foreach ($rawRoutes as $pattern => $handlers) {
        $template = preg_replace('~\(\?P<(\w+)>[^()]+\)~', '{$1}', (string) $pattern);
        if (!$template || preg_match('~[^a-z0-9_./{}-]~i', $template)) {
            $skipped[] = (string) $pattern;
            continue;
        }
        $methods = $types = [];
        foreach ((array) $handlers as $handler) {
            foreach (array_keys(array_filter((array) ($handler['methods'] ?? []))) as $method) {
                if (!is_string($method) || in_array($method, ['HEAD', 'OPTIONS'], true)) continue;
                $methods[$method] = true;
                foreach ((array) ($handler['args'] ?? []) as $key => $arg) {
                    $types[$method][$key] = match ($arg['type'] ?? null) {
                        'integer'=>'int', 'number'=>'float', 'boolean'=>'bool', default=>'text',
                    };
                }
            }
        }
        if (!$methods) continue;
        [$path, $entry] = PathManifest::buildRouteEntry($base . $template, array_keys($methods));
        $names = array_map('array_keys', $types);
        $entry['inputs'] = [];
        foreach ($types as $fields) {
            foreach ($fields as $key => $type) {
                $previous = $entry['inputs'][$key] ?? $type;
                $entry['inputs'][$key] = $previous === $type ? $type : 'text';
            }
        }
        $entry['inputs_by_method'] = $names;
        $entry['inputs_types_by_method'] = $types;
        $entry['inputs_complete'] = false;
        $routes[$path] = $entry;
    }
    if (!$routes) throw new \RuntimeException('No REST routes discovered.');
    $manifest = PathManifest::buildManifest('wordpress', $routes);
    if (PathManifest::validateManifest($manifest) || strlen((string) json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) >= 2000000) {
        throw new \RuntimeException('REST manifest is invalid or exceeds the PHP engine size limit.');
    }
    return ['manifest' => $manifest, 'routes' => $routes, 'skipped' => $skipped];
}

/**
 * Compare a freshly built REST manifest with the saved paths.json file (like `aiwaf init --check`).
 *
 * @param array{manifest:array<string, mixed>, routes:array<string, array<string, mixed>>, skipped:array<int, string>} $built
 * @return array{status:string, checked_at:string, added:array<int, string>, removed:array<int, string>, changed:array<string, array<int, string>>, skipped_count:int, skipped:array<int, string>, route_count:int}
 */
function compareRestManifest(string $dir, array $built): array
{
    $file = $dir . '/paths.json';
    $live = $built['routes'];
    $report = [
        'status' => 'missing',
        'checked_at' => gmdate('Y-m-d H:i:s') . ' UTC',
        'added' => [],
        'removed' => [],
        'changed' => [],
        'skipped_count' => count($built['skipped']),
        'skipped' => array_slice($built['skipped'], 0, 50),
        'route_count' => count($live),
    ];
    if (!is_file($file)) {
        $report['added'] = array_keys($live);
        sort($report['added']);
        return $report;
    }
    $savedRaw = @file_get_contents($file);
    $savedDoc = is_string($savedRaw) ? json_decode($savedRaw, true) : null;
    $saved = is_array($savedDoc['routes'] ?? null) ? $savedDoc['routes'] : [];
    foreach ($live as $path => $entry) {
        if (!isset($saved[$path])) {
            $report['added'][] = $path;
            continue;
        }
        $diffs = [];
        $lm = array_values(array_map('strval', (array) ($entry['methods'] ?? [])));
        $sm = array_values(array_map('strval', (array) ($saved[$path]['methods'] ?? [])));
        sort($lm);
        sort($sm);
        foreach (array_diff($lm, $sm) as $m) $diffs[] = 'methods +' . $m;
        foreach (array_diff($sm, $lm) as $m) $diffs[] = 'methods -' . $m;

        $li = array_keys((array) ($entry['inputs'] ?? []));
        $si = array_keys((array) ($saved[$path]['inputs'] ?? []));
        sort($li);
        sort($si);
        foreach (array_diff($li, $si) as $k) $diffs[] = 'inputs +' . $k;
        foreach (array_diff($si, $li) as $k) $diffs[] = 'inputs -' . $k;
        foreach (array_intersect($li, $si) as $k) {
            $lt = (string) ($entry['inputs'][$k] ?? '');
            $st = (string) ($saved[$path]['inputs'][$k] ?? '');
            if ($lt !== $st) {
                $diffs[] = 'type ' . $k . ':' . $st . '->' . $lt;
            }
        }
        if ($diffs !== []) {
            $report['changed'][$path] = $diffs;
        }
    }
    foreach (array_keys($saved) as $path) {
        if (!isset($live[$path])) {
            $report['removed'][] = (string) $path;
        }
    }
    sort($report['added']);
    sort($report['removed']);
    ksort($report['changed']);
    $report['status'] = ($report['added'] === [] && $report['removed'] === [] && $report['changed'] === [])
        ? 'in_sync' : 'out_of_date';
    return $report;
}

function discover(string $dir): int
{
    $built = buildRestManifest();
    PathManifest::writeManifest($built['manifest'], $dir . '/paths.json');
    @chmod($dir . '/paths.json', 0600);
    $count = count($built['routes']);
    update_option('aiwaf_wp_routes_updated', gmdate('Y-m-d H:i:s') . ' UTC', false);
    update_option('aiwaf_wp_routes_skipped', array_slice($built['skipped'], 0, 50), false);
    update_option('aiwaf_wp_routes_skipped_count', count($built['skipped']), false);
    update_option('aiwaf_wp_init_report', [
        'status' => 'in_sync',
        'checked_at' => gmdate('Y-m-d H:i:s') . ' UTC',
        'added' => [],
        'removed' => [],
        'changed' => [],
        'skipped_count' => count($built['skipped']),
        'skipped' => array_slice($built['skipped'], 0, 50),
        'route_count' => $count,
    ], false);
    return $count;
}

function manage(string $dir): void
{
    if (!current_user_can('manage_options') || sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') wp_die(esc_html__('Forbidden', 'aiwaf'), '', ['response'=>403]);
    check_admin_referer('aiwaf_manage');
    $op = sanitize_key(wp_unslash($_POST['operation'] ?? ''));
    $store = StorageBackend::resolve(\AIWAF\Config::toRuntimeConfig());
    if ($op === 'train') {
        train();
    } elseif ($op === 'discover') {
        try {
            update_option('aiwaf_wp_routes', discover($dir), false);
            update_option('aiwaf_wp_route_error', '', false);
        } catch (\RuntimeException $e) {
            wp_die(esc_html($e->getMessage()));
        }
    } elseif ($op === 'init_check') {
        try {
            $built = buildRestManifest();
            update_option('aiwaf_wp_init_report', compareRestManifest($dir, $built), false);
            update_option('aiwaf_wp_route_error', '', false);
        } catch (\RuntimeException $e) {
            update_option('aiwaf_wp_route_error', $e->getMessage(), false);
        }
    } elseif ($op === 'rollback') {
        $version = sanitize_text_field(wp_unslash($_POST['model_id'] ?? ''));
        if (!rollbackModel($dir, $version)) {
            wp_die(esc_html__('Model snapshot not found or invalid.', 'aiwaf'));
        }
    } elseif ($op === 'temp_allow') {
        $target = sanitize_text_field(wp_unslash($_POST['temp_target'] ?? ''));
        $minutes = max(1, min(60 * 24 * 30, absint(wp_unslash($_POST['temp_minutes'] ?? 60))));
        $note = sanitize_text_field(wp_unslash($_POST['temp_note'] ?? ''));
        if (!addTempExemption($dir, $target, $minutes, $note)) {
            wp_die(esc_html__('Enter a valid IPv4/IPv6 address or CIDR range.', 'aiwaf'));
        }
    } elseif ($op === 'temp_remove') {
        removeTempExemption($dir, sanitize_text_field(wp_unslash($_POST['temp_target'] ?? '')));
    } elseif ($op === 'test_alert') {
        dispatchNotifications(__('Test notification', 'aiwaf'), __('This is a test alert sent from Settings → AIWAF.', 'aiwaf'), true);
    } elseif ($op === 'geo_download') {
        $result = downloadGeoDatabase();
        update_option('aiwaf_wp_geo_result', gmdate('Y-m-d H:i') . ' UTC — ' . $result['message'], false);
    } elseif ($op === 'geo_delete') {
        deleteGeoDatabase();
        update_option('aiwaf_wp_geo_result', gmdate('Y-m-d H:i') . ' UTC — ' . __('Country database removed.', 'aiwaf'), false);
    } elseif ($op === 'test_smtp') {
        $check = checkSmtpConnection();
        update_option('aiwaf_wp_smtp_check', gmdate('Y-m-d H:i') . ' UTC — ' . $check['message'], false);
    } else {
        $ip = filter_var(sanitize_text_field(wp_unslash($_POST['ip'] ?? '')), FILTER_VALIDATE_IP);
        if (!$ip) wp_die(esc_html__('Enter one valid IPv4 or IPv6 address.', 'aiwaf'));
        switch ($op) {
            case 'block':
                if ($ip === \AIWAF\Utils::getClientIp()) wp_die(esc_html__('Cannot block your current address.', 'aiwaf'));
                $store->updateExemption('remove', $ip);
                $store->blockIp($ip, 'WordPress administrator', DAY_IN_SECONDS, null, false);
                break;
            case 'unblock': $store->unblockIp($ip); break;
            case 'allow':
                $store->unblockIp($ip);
                $store->updateExemption('add', $ip);
                break;
            case 'remove': $store->updateExemption('remove', $ip); break;
            default: wp_die(esc_html__('Unknown operation.', 'aiwaf'));
        }
    }
    wp_safe_redirect(admin_url('options-general.php?page=aiwaf'));
    exit;
}

function exportEventsAction(string $dir): void
{
    if (!current_user_can('manage_options')) {
        wp_die(esc_html__('Forbidden', 'aiwaf'), '', ['response' => 403]);
    }
    check_admin_referer('aiwaf_export');
    $settings = options();
    $requested = sanitize_key(wp_unslash($_GET['format'] ?? 'csv'));
    if ($requested === 'manifest') {
        $manifestFile = $dir . '/paths.json';
        if (!is_file($manifestFile)) {
            wp_die(esc_html__('No paths.json manifest generated yet. Run Refresh REST schemas first.', 'aiwaf'), '', ['response' => 404]);
        }
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="paths.json"');
        header('X-Content-Type-Options: nosniff');
        readfile($manifestFile);
        exit;
    }
    $format = $requested === 'json' ? 'json' : 'csv';
    $filters = [
        'search' => sanitize_text_field(wp_unslash($_GET['aiwaf_search'] ?? '')),
        'from' => sanitize_text_field(wp_unslash($_GET['aiwaf_from'] ?? '')),
        'to' => sanitize_text_field(wp_unslash($_GET['aiwaf_to'] ?? '')),
        'mode' => sanitize_text_field(wp_unslash($_GET['aiwaf_mode'] ?? '')),
        'rule' => sanitize_text_field(wp_unslash($_GET['aiwaf_rule'] ?? '')),
        'ip' => sanitize_text_field(wp_unslash($_GET['aiwaf_ip'] ?? '')),
        'limit' => 10000,
    ];
    [, $rows] = queryEvents($dir, (int) $settings['days'], $filters);
    $body = formatExport($rows, $format);
    $ext = $format === 'json' ? 'json' : 'csv';
    $mime = $format === 'json' ? 'application/json; charset=utf-8' : 'text/csv; charset=utf-8';
    header('Content-Type: ' . $mime);
    header('Content-Disposition: attachment; filename="aiwaf-events-' . gmdate('Ymd') . '.' . $ext . '"');
    header('X-Content-Type-Options: nosniff');
    echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A CSV or JSON file download (Content-Disposition: attachment, nosniff), not HTML.
    exit;
}
