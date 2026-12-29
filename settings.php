<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

/**
 * Sanitize the settings array: numbers are bounded, choices come from fixed lists, and the text
 * settings (proxies, rules, ranges, countries, webhooks) are sanitized and validated entry by entry
 * in controlSettings().
 */
function sanitizeSettings($value): array
{
    $value = is_array($value) ? $value : [];
    $bounded = static fn($key, $max) => max(0, min($max, (int)($value[$key] ?? 0)));
    $max = $bounded('max', 10000);
    $flood = $bounded('flood', 100000);
    if ($flood && $flood <= ($max ?: 20)) $flood = ($max ?: 20) + 1;
    if (!$flood && $max) $flood = 2 * $max;
    if (function_exists('add_settings_error') && hasInvalidProxies(settingLines($value['proxies'] ?? ''))) {
        add_settings_error(OPTION, 'proxies', __('Some trusted proxies were left out. Use default, cloudflare, IP addresses or CIDR ranges.', 'aiwaf'), 'warning');
    }
    return controlSettings($value) + [
        'rate' => !empty($value['rate']),
        'max' => $max, 'window' => $bounded('window', 86400), 'flood' => $flood,
        'days' => max(1, min(90, (int)($value['days'] ?? 14))),
        'profile' => in_array($value['profile'] ?? '', ['monitor', 'balanced', 'strict'], true)
            ? $value['profile'] : options()['profile'],
        'training' => !empty($value['training']),
        'bot_lists' => !empty($value['bot_lists']),
        'logs' => !empty($value['logs']),
    ];
}

add_action('admin_init', static function () {
    register_setting(OPTION, OPTION, ['type' => 'array', 'sanitize_callback' => __NAMESPACE__ . '\\sanitizeSettings']);
});

add_action('admin_menu', static function () use ($dir) {
    add_options_page('AIWAF', 'AIWAF', 'manage_options', 'aiwaf', static function () use ($dir) {
        if (!current_user_can('manage_options')) {
            return;
        }
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only page state and search filters; nothing is changed.
        $wizardParam = sanitize_key(wp_unslash($_GET['wizard'] ?? ''));
        if ($wizardParam !== '' && $wizardParam !== 'done') {
            $wizardStep = max(1, min(WIZARD_STEPS, (int) $wizardParam));
            renderWizard($dir, $wizardStep);
            return;
        }
        $settings = options();
        $event = is_file($dir . '/last-event.txt') ? file_get_contents($dir . '/last-event.txt', false, null, 0, 256) : '';
        $config = \AIWAF\Config::toRuntimeConfig();
        ?>
        <div class="wrap">
        <div style="display:flex;align-items:center;gap:12px;margin:8px 0 4px">
        <?php if (function_exists('plugins_url')): ?>
            <img src="<?php echo esc_url(plugins_url('assets/aiwaf-logo.png', __DIR__ . '/aiwaf.php')); ?>" alt="AIWAF" width="136" height="44" style="display:block;height:36px;width:auto">
            <h1 class="screen-reader-text">AIWAF</h1>
        <?php else: ?>
            <h1 style="margin:0;padding:0">AIWAF</h1>
        <?php endif; ?>
        </div>
        <?php if ($wizardParam === 'done'): ?>
        <div class="notice notice-success is-dismissible"><p>
            <strong><?php esc_html_e('Setup complete.', 'aiwaf'); ?></strong>
            <?php if (!empty($_GET['init'])): ?><?php echo esc_html(sprintf(
                /* translators: %s: result of the REST route scan */
                __('REST route scan: %s.', 'aiwaf'),
                sanitize_text_field(wp_unslash($_GET['init']))
            )); ?><?php endif; ?>
            <a href="<?php echo esc_url(admin_url('post-new.php')); ?>"><?php esc_html_e('Test Gutenberg editor →', 'aiwaf'); ?></a>
        </p></div>
        <?php elseif (!get_option(SETUP_COMPLETE_OPTION, false)): ?>
        <div class="notice notice-info" style="display:flex;align-items:center;justify-content:space-between;padding:10px 14px">
            <span><strong><?php esc_html_e('First-time setup:', 'aiwaf'); ?></strong> <?php printf(
                /* translators: %s: command name */
                esc_html__('Walk through the setup wizard to check your environment, choose a profile, configure proxy/privacy and country rules, and run %s.', 'aiwaf'),
                '<code>aiwaf init</code>'
            ); ?></span>
            <a class="button button-primary" href="<?php echo esc_url(admin_url('options-general.php?page=aiwaf&wizard=1')); ?>"><?php esc_html_e('Start setup wizard', 'aiwaf'); ?></a>
        </div>
        <?php endif; ?>
        <p><?php esc_html_e('Active profile', 'aiwaf'); ?> <strong><?php echo esc_html($config->get('profile')); ?></strong>
        &middot; <?php esc_html_e('Rate limiting', 'aiwaf'); ?> <strong><?php echo esc_html($config->get('rate_limiting.enabled') ? $config->get('rate_limiting.backend') : __('off', 'aiwaf')); ?></strong>
        &middot; <?php esc_html_e('Event store', 'aiwaf'); ?> <strong><?php echo extension_loaded('pdo_sqlite') ? 'SQLite' : 'JSONL'; ?></strong>
        &middot; <?php printf(
            /* translators: 1: resolved client IP address, 2: IP address of the connecting peer */
            esc_html__('Resolved client IP %1$s (peer %2$s)', 'aiwaf'),
            '<strong>' . esc_html(\AIWAF\Utils::getClientIp()) . '</strong>',
            esc_html(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? __('unknown', 'aiwaf'))))
        ); ?>
        &middot; <a href="<?php echo esc_url(admin_url('options-general.php?page=aiwaf&wizard=1')); ?>"><?php esc_html_e('Run setup wizard', 'aiwaf'); ?></a></p>
        <?php
        $filters = [
            'search' => sanitize_text_field(wp_unslash($_GET['aiwaf_search'] ?? '')),
            'from' => sanitize_text_field(wp_unslash($_GET['aiwaf_from'] ?? '')),
            'to' => sanitize_text_field(wp_unslash($_GET['aiwaf_to'] ?? '')),
            'mode' => sanitize_text_field(wp_unslash($_GET['aiwaf_mode'] ?? '')),
            'rule' => sanitize_text_field(wp_unslash($_GET['aiwaf_rule'] ?? '')),
            'ip' => sanitize_text_field(wp_unslash($_GET['aiwaf_ip'] ?? '')),
        ];
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        [$counts, $rows, $ips, $rules] = history($dir, $settings['days'], $filters['search'], $filters);
        $store = \AIWAF\Core\StorageBackend::resolve($config);
        $blocked = $store->allBlockedIps();
        $allowed = $store->readAllowlist();
        $model = \AIWAF\Core\ModelStorage::exists($config);
        $modelInfo = inspectModelConfidence(activeModelFile($dir) ?? '');
        $versions = modelHistory($dir);
        $tempList = tempExemptions($dir);
        $exportBase = admin_url('admin-post.php?action=aiwaf_export&_wpnonce=' . wp_create_nonce('aiwaf_export'));
        $exportQuery = http_build_query(array_filter([
            'aiwaf_search' => $filters['search'],
            'aiwaf_from' => $filters['from'],
            'aiwaf_to' => $filters['to'],
            'aiwaf_mode' => $filters['mode'],
            'aiwaf_rule' => $filters['rule'],
            'aiwaf_ip' => $filters['ip'],
        ]));
        $exportSuffix = $exportQuery !== '' ? '&' . $exportQuery : '';
        $none = __('None', 'aiwaf');
        ?>
        <h2><?php esc_html_e('Security overview', 'aiwaf'); ?></h2>
        <div style="display:flex;gap:16px;flex-wrap:wrap">
        <?php foreach ([
            [__('Monitored detections', 'aiwaf'), $counts['Monitor']],
            [__('Blocked events', 'aiwaf'), $counts['Blocked']],
            [__('Blocked addresses', 'aiwaf'), count($blocked)],
            [__('Allowed addresses', 'aiwaf'), count($allowed)],
        ] as [$label, $number]): ?>
            <div class="card" style="margin:0;min-width:160px"><strong style="font-size:24px"><?php echo (int)$number; ?></strong><br><?php echo esc_html($label); ?></div>
        <?php endforeach; ?>
        </div>
        <p><?php echo esc_html(sprintf(
            /* translators: %d: number of days */
            _n('Counts cover retained events from the last %d day. One request may trigger several rules.',
               'Counts cover retained events from the last %d days. One request may trigger several rules.', (int)$settings['days'], 'aiwaf'),
            (int)$settings['days']
        )); ?></p>
        <p><?php esc_html_e('Latest detection', 'aiwaf'); ?> &mdash; <?php echo esc_html($event ?: __('None recorded', 'aiwaf')); ?></p>
        <p><?php esc_html_e('Last training', 'aiwaf'); ?> &mdash; <?php echo esc_html(get_option('aiwaf_wp_last_training', __('Never', 'aiwaf'))); ?></p>
        <?php trends($dir, $ips, $rules, $settings['days']); ?>
        <h2><?php esc_html_e('Detection history', 'aiwaf'); ?></h2>
        <form method="get" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px">
        <input type="hidden" name="page" value="aiwaf">
        <input type="search" aria-label="<?php esc_attr_e('Search detections', 'aiwaf'); ?>" name="aiwaf_search" value="<?php echo esc_attr($filters['search']); ?>" placeholder="<?php esc_attr_e('Address, path or rule', 'aiwaf'); ?>">
        <input type="date" aria-label="<?php esc_attr_e('From date', 'aiwaf'); ?>" name="aiwaf_from" value="<?php echo esc_attr($filters['from']); ?>">
        <input type="date" aria-label="<?php esc_attr_e('To date', 'aiwaf'); ?>" name="aiwaf_to" value="<?php echo esc_attr($filters['to']); ?>">
        <select aria-label="<?php esc_attr_e('Decision', 'aiwaf'); ?>" name="aiwaf_mode">
            <option value=""><?php esc_html_e('All decisions', 'aiwaf'); ?></option>
            <option value="Monitor" <?php selected($filters['mode'], 'Monitor'); ?>><?php esc_html_e('Monitor', 'aiwaf'); ?></option>
            <option value="Blocked" <?php selected($filters['mode'], 'Blocked'); ?>><?php esc_html_e('Blocked', 'aiwaf'); ?></option>
        </select>
        <input type="text" aria-label="<?php esc_attr_e('Rule filter', 'aiwaf'); ?>" name="aiwaf_rule" value="<?php echo esc_attr($filters['rule']); ?>" placeholder="<?php esc_attr_e('Rule', 'aiwaf'); ?>">
        <input type="text" aria-label="<?php esc_attr_e('IP filter', 'aiwaf'); ?>" name="aiwaf_ip" value="<?php echo esc_attr($filters['ip']); ?>" placeholder="<?php esc_attr_e('IP', 'aiwaf'); ?>">
        <button class="button"><?php esc_html_e('Filter', 'aiwaf'); ?></button>
        <a class="button" href="<?php echo esc_url($exportBase . '&format=csv' . $exportSuffix); ?>"><?php esc_html_e('Export CSV', 'aiwaf'); ?></a>
        <a class="button" href="<?php echo esc_url($exportBase . '&format=json' . $exportSuffix); ?>"><?php esc_html_e('Export JSON', 'aiwaf'); ?></a>
        </form>
        <table class="widefat striped"><thead><tr><th><?php esc_html_e('UTC', 'aiwaf'); ?></th><th><?php esc_html_e('Decision', 'aiwaf'); ?></th><th><?php esc_html_e('Address', 'aiwaf'); ?></th><th><?php esc_html_e('Request', 'aiwaf'); ?></th><th><?php esc_html_e('Rule', 'aiwaf'); ?></th></tr></thead><tbody>
        <?php if (!$rows): ?><tr><td colspan="5"><?php esc_html_e('No matching events', 'aiwaf'); ?></td></tr><?php endif; ?>
        <?php foreach ($rows as $row): ?>
        <tr><td><?php echo esc_html(gmdate('Y-m-d H:i:s', $row['time'])); ?></td>
        <td><?php echo esc_html($row['mode'].' '.$row['status']); ?></td><td><?php echo esc_html($row['ip']); ?></td>
        <td><?php echo esc_html($row['method'].' '.$row['path']); ?></td><td><?php echo esc_html($row['rule']); ?></td></tr>
        <?php endforeach; ?></tbody></table>
        <form method="post" action="<?php echo esc_attr(admin_url('admin-post.php')); ?>">
        <?php wp_nonce_field('aiwaf_manage'); ?>
        <input type="hidden" name="action" value="aiwaf_manage">
        <h2><?php esc_html_e('IP management', 'aiwaf'); ?></h2>
        <p><?php esc_html_e('Blocked', 'aiwaf'); ?> &mdash; <?php echo esc_html(implode(', ', $blocked) ?: $none); ?></p>
        <p><?php esc_html_e('Allowed', 'aiwaf'); ?> &mdash; <?php echo esc_html(implode(', ', $allowed) ?: $none); ?></p>
        <input name="ip" aria-label="<?php esc_attr_e('IP address', 'aiwaf'); ?>" placeholder="<?php esc_attr_e('IPv4 or IPv6', 'aiwaf'); ?>">
        <?php foreach ([
            'block' => __('Block for 24 hours', 'aiwaf'),
            'unblock' => __('Unblock', 'aiwaf'),
            'allow' => __('Allow', 'aiwaf'),
            'remove' => __('Remove from allowlist', 'aiwaf'),
        ] as $op=>$label): ?>
        <button class="button" name="operation" value="<?php echo esc_attr($op); ?>"><?php echo esc_html($label); ?></button>
        <?php endforeach; ?>
        <p><?php esc_html_e('Allowing an address exempts it from IP-based checks. Blocking is enforced in balanced and strict modes.', 'aiwaf'); ?></p>
        <h3><?php esc_html_e('Temporary exemptions', 'aiwaf'); ?></h3>
        <p><input name="temp_target" aria-label="<?php esc_attr_e('IP or CIDR', 'aiwaf'); ?>" placeholder="<?php esc_attr_e('IP or CIDR', 'aiwaf'); ?>">
        <label><input type="number" min="1" max="43200" name="temp_minutes" value="60" style="width:80px"> <?php esc_html_e('min', 'aiwaf'); ?></label>
        <input name="temp_note" aria-label="<?php esc_attr_e('Note', 'aiwaf'); ?>" placeholder="<?php esc_attr_e('Note', 'aiwaf'); ?>"> <button class="button" name="operation" value="temp_allow"><?php esc_html_e('Add temporary exemption', 'aiwaf'); ?></button></p>
        <?php if ($tempList): ?>
        <ul><?php foreach ($tempList as $ex): ?>
        <li><?php echo esc_html($ex['note']
            ? sprintf(/* translators: 1: IP address or range, 2: date and time, 3: administrator's note */ __('%1$s until %2$s UTC — %3$s', 'aiwaf'), $ex['target'], gmdate('Y-m-d H:i', (int)$ex['expires']), $ex['note'])
            : sprintf(/* translators: 1: IP address or range, 2: date and time */ __('%1$s until %2$s UTC', 'aiwaf'), $ex['target'], gmdate('Y-m-d H:i', (int)$ex['expires']))); ?></li>
        <?php endforeach; ?></ul>
        <?php endif; ?>
        <h2><?php printf(
            /* translators: %s: command name */
            esc_html__('Route policy (%s)', 'aiwaf'), '<code>aiwaf init</code>'
        ); ?></h2>
        <?php
        $manifestFile = $dir . '/paths.json';
        $savedManifest = is_file($manifestFile) ? (json_decode((string) @file_get_contents($manifestFile), true) ?: []) : [];
        $savedRoutes = is_array($savedManifest['routes'] ?? null) ? $savedManifest['routes'] : [];
        $initReport = (array) get_option('aiwaf_wp_init_report', []);
        $initStatus = (string) ($initReport['status'] ?? (is_file($manifestFile) ? 'present' : 'missing'));
        $statusLabel = match ($initStatus) {
            'in_sync' => __('In sync', 'aiwaf'),
            'out_of_date' => __('Out of date', 'aiwaf'),
            'missing' => __('Not generated yet', 'aiwaf'),
            default => __('Saved', 'aiwaf'),
        };
        $statusColor = match ($initStatus) {
            'in_sync' => '#00a32a',
            'out_of_date' => '#dba617',
            'missing' => '#d63638',
            default => '#2271b1',
        };
        $skippedRoutes = (array) ($initReport['skipped'] ?? get_option('aiwaf_wp_routes_skipped', []));
        $skippedCount = (int) ($initReport['skipped_count'] ?? get_option('aiwaf_wp_routes_skipped_count', count($skippedRoutes)));
        $routesUpdated = (string) get_option('aiwaf_wp_routes_updated', '');
        $routeErr = (string) get_option('aiwaf_wp_route_error', '');
        ?>
        <p>
            <?php esc_html_e('Status', 'aiwaf'); ?> <strong style="color:<?php echo esc_attr($statusColor); ?>"><?php echo esc_html($statusLabel); ?></strong>
            &middot; <?php echo esc_html(sprintf(
                /* translators: %d: number of routes */
                _n('%d saved route', '%d saved routes', count($savedRoutes), 'aiwaf'), count($savedRoutes))); ?>
            <?php if ($routesUpdated !== ''): ?>&middot; <?php echo esc_html(sprintf(
                /* translators: %s: date and time */
                __('Last generated %s', 'aiwaf'), $routesUpdated)); ?><?php endif; ?>
            <?php if ($skippedCount > 0): ?>&middot; <?php echo esc_html(sprintf(
                /* translators: %d: number of routes */
                _n('%d skipped regex route', '%d skipped regex routes', $skippedCount, 'aiwaf'), $skippedCount)); ?><?php endif; ?>
        </p>
        <?php if ($routeErr !== ''): ?>
        <p style="color:#d63638"><strong><?php esc_html_e('Init error:', 'aiwaf'); ?></strong> <?php echo esc_html($routeErr); ?></p>
        <?php endif; ?>
        <p style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
            <button class="button" name="operation" value="init_check"><?php esc_html_e('Check drift (preview)', 'aiwaf'); ?></button>
            <button class="button button-primary" name="operation" value="discover"><?php esc_html_e('Refresh REST schemas', 'aiwaf'); ?></button>
            <?php if (is_file($manifestFile)): ?>
            <a class="button" href="<?php echo esc_url($exportBase . '&format=manifest'); ?>"><?php printf(
                /* translators: %s: file name */
                esc_html__('Download %s', 'aiwaf'), 'paths.json'
            ); ?></a>
            <?php endif; ?>
        </p>
        <?php if (!empty($initReport['added']) || !empty($initReport['removed']) || !empty($initReport['changed'])): ?>
        <div class="card" style="max-width:780px;margin:8px 0;padding:8px 14px">
            <strong><?php esc_html_e('Drift preview', 'aiwaf'); ?></strong>
            <?php if (!empty($initReport['checked_at'])): ?><?php echo esc_html(sprintf(
                /* translators: %s: date and time */
                __('(checked %s)', 'aiwaf'), (string) $initReport['checked_at'])); ?><?php endif; ?>
            <ul style="margin:6px 0 0 18px;list-style:disc">
                <?php foreach ((array) ($initReport['added'] ?? []) as $p): ?>
                <li><strong style="color:#00a32a"><?php esc_html_e('+ Added', 'aiwaf'); ?></strong> <code><?php echo esc_html((string) $p); ?></code></li>
                <?php endforeach; ?>
                <?php foreach ((array) ($initReport['removed'] ?? []) as $p): ?>
                <li><strong style="color:#d63638"><?php esc_html_e('- Removed', 'aiwaf'); ?></strong> <code><?php echo esc_html((string) $p); ?></code></li>
                <?php endforeach; ?>
                <?php foreach ((array) ($initReport['changed'] ?? []) as $p => $diffs): ?>
                <li><strong style="color:#996800"><?php esc_html_e('~ Changed', 'aiwaf'); ?></strong> <code><?php echo esc_html((string) $p); ?></code> — <?php echo esc_html(implode(', ', (array) $diffs)); ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
        <?php endif; ?>
        <?php if ($savedRoutes): ?>
        <details style="margin:8px 0">
            <summary style="cursor:pointer;font-weight:600"><?php echo esc_html(sprintf(
                /* translators: %d: number of routes */
                _n('Inspect %d saved route', 'Inspect %d saved routes', count($savedRoutes), 'aiwaf'), count($savedRoutes))); ?></summary>
            <p style="margin:8px 0"><input type="search" aria-label="<?php esc_attr_e('Filter routes', 'aiwaf'); ?>" placeholder="<?php esc_attr_e('Filter routes...', 'aiwaf'); ?>" oninput="var q=this.value.toLowerCase();this.closest('details').querySelectorAll('tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(q)>=0?'':'none';});"></p>
            <table class="widefat striped" style="max-width:960px"><thead><tr><th><?php esc_html_e('Route', 'aiwaf'); ?></th><th><?php esc_html_e('Methods', 'aiwaf'); ?></th><th><?php esc_html_e('Typed inputs', 'aiwaf'); ?></th></tr></thead><tbody>
            <?php foreach ($savedRoutes as $rPath => $rEntry):
                $methodsList = implode(', ', (array) ($rEntry['methods'] ?? []));
                $inputsParts = [];
                foreach ((array) ($rEntry['inputs'] ?? []) as $k => $t) {
                    $inputsParts[] = $k . ':' . $t;
                }
                $inputsLabel = $inputsParts ? implode(', ', array_slice($inputsParts, 0, 12)) . (count($inputsParts) > 12 ? '…' : '') : '—';
            ?>
            <tr>
                <td><code><?php echo esc_html((string) $rPath); ?></code></td>
                <td><?php echo esc_html($methodsList); ?></td>
                <td><?php echo esc_html($inputsLabel); ?></td>
            </tr>
            <?php endforeach; ?></tbody></table>
        </details>
        <?php endif; ?>
        <?php if ($skippedRoutes): ?>
        <details style="margin:8px 0">
            <summary style="cursor:pointer"><?php echo esc_html(sprintf(
                /* translators: %d: number of routes */
                __('Skipped unsupported regex routes (%d)', 'aiwaf'), $skippedCount)); ?></summary>
            <ul style="margin:6px 0 0 18px;list-style:disc">
                <?php foreach ($skippedRoutes as $pat): ?>
                <li><code><?php echo esc_html((string) $pat); ?></code></li>
                <?php endforeach; ?>
            </ul>
        </details>
        <?php endif; ?>

        <h2><?php esc_html_e('AI model and training', 'aiwaf'); ?></h2>
        <p><?php echo esc_html($model ? __('Model available', 'aiwaf') : __('Model not trained', 'aiwaf')); ?>
        <?php if ($modelInfo['threshold'] !== null): ?>&middot; <?php esc_html_e('Cutoff', 'aiwaf'); ?> <strong><?php echo esc_html(sprintf('%.4f', $modelInfo['threshold'])); ?></strong><?php endif; ?>
        <?php if ($modelInfo['contamination'] !== null): ?>&middot; <?php esc_html_e('Contamination', 'aiwaf'); ?> <strong><?php echo esc_html((string)$modelInfo['contamination']); ?></strong><?php endif; ?>
        <?php if ($modelInfo['estimators'] !== null): ?>&middot; <?php esc_html_e('Trees', 'aiwaf'); ?> <strong><?php echo (int)$modelInfo['estimators']; ?></strong><?php endif; ?>
        &middot; <?php echo esc_html(sprintf(
            /* translators: %d: number of routes */
            _n('%d REST route saved', '%d REST routes saved', (int)get_option('aiwaf_wp_routes', 0), 'aiwaf'),
            (int)get_option('aiwaf_wp_routes', 0))); ?></p>
        <button class="button" name="operation" value="train"><?php esc_html_e('Train now', 'aiwaf'); ?></button>
        <button class="button" name="operation" value="test_alert"><?php esc_html_e('Send test alert', 'aiwaf'); ?></button>
        <?php $transport = mailTransport(); if ($transport['kind'] === 'smtp'): ?>
        <button class="button" name="operation" value="test_smtp"><?php esc_html_e('Check SMTP connection', 'aiwaf'); ?></button>
        <?php endif; ?>
        <p><?php esc_html_e('Email delivery', 'aiwaf'); ?> &mdash; <strong style="color:<?php echo $transport['ok'] ? '#00a32a' : '#d63638'; ?>"><?php echo esc_html($transport['detail']); ?></strong>
        <?php if ($smtpCheck = (string) get_option('aiwaf_wp_smtp_check', '')): ?>&middot; <?php echo esc_html(sprintf(
            /* translators: %s: time and result of the last SMTP check */
            __('Last SMTP check: %s', 'aiwaf'), $smtpCheck)); ?><?php endif; ?>
        <?php if (!$transport['ok']): ?><br><?php esc_html_e('This site can\'t send email. Install an SMTP plugin, or use the Slack or webhook channel below.', 'aiwaf'); ?><?php endif; ?></p>
        <p><?php esc_html_e('Training uses existing access logs. Run Check drift (preview) or Refresh REST schemas after changing plugins or permalinks.', 'aiwaf'); ?></p>
        <?php if ($versions): ?>
        <table class="widefat striped" style="max-width:780px"><thead><tr><th><?php esc_html_e('Version', 'aiwaf'); ?></th><th><?php esc_html_e('Trained (UTC)', 'aiwaf'); ?></th><th><?php esc_html_e('Status', 'aiwaf'); ?></th><th><?php esc_html_e('Lines', 'aiwaf'); ?></th><th><?php esc_html_e('Cutoff', 'aiwaf'); ?></th><th><?php esc_html_e('Action', 'aiwaf'); ?></th></tr></thead><tbody>
        <?php foreach (array_slice($versions, 0, 10) as $ver): ?>
        <tr>
            <td><?php echo esc_html((string)($ver['id'] ?? '')); ?><?php if (!empty($ver['active'])): ?> <strong><?php esc_html_e('(active)', 'aiwaf'); ?></strong><?php endif; ?></td>
            <td><?php echo esc_html((string)($ver['created_at'] ?? '')); ?></td>
            <td><?php echo esc_html((string)($ver['status'] ?? '')); ?></td>
            <td><?php echo (int)($ver['lines'] ?? 0); ?></td>
            <td><?php echo isset($ver['threshold']) && $ver['threshold'] !== null ? esc_html(sprintf('%.4f', (float)$ver['threshold'])) : '&mdash;'; ?></td>
            <td><?php if (!empty($ver['has_snapshot']) && empty($ver['active'])): ?>
                <button class="button button-small" name="operation" value="rollback" formnovalidate onclick="this.form.model_id.value='<?php echo esc_attr((string)$ver['id']); ?>'"><?php esc_html_e('Rollback', 'aiwaf'); ?></button>
            <?php else: ?>&mdash;<?php endif; ?></td>
        </tr>
        <?php endforeach; ?></tbody></table>
        <input type="hidden" name="model_id" value="">
        <?php endif; ?>
        <h2><?php esc_html_e('Country database', 'aiwaf'); ?></h2>
        <?php $geo = geoDatabaseStatus(); $geoSource = geoDatabaseSource(); $geoMb = number_format_i18n($geo['size'] / 1048576, 1); ?>
        <p><?php echo esc_html(!$geo['installed'] ? __('Not downloaded. Country rules have no effect without it.', 'aiwaf')
            : ($geo['date'] !== ''
                ? sprintf(/* translators: 1: size in megabytes, 2: download date and time */ __('Installed, %1$s MB, downloaded %2$s.', 'aiwaf'), $geoMb, $geo['date'])
                : sprintf(/* translators: %s: size in megabytes */ __('Installed, %s MB.', 'aiwaf'), $geoMb))); ?>
        <?php if ($geo['installed'] && $geo['available'] && !$geo['current']): ?> <?php esc_html_e('A newer version is available.', 'aiwaf'); ?><?php endif; ?>
        <?php if ($geoResult = (string) get_option('aiwaf_wp_geo_result', '')): ?><br><?php echo esc_html(sprintf(
            /* translators: %s: time and result of the last download or removal */
            __('Last action: %s', 'aiwaf'), $geoResult)); ?><?php endif; ?></p>
        <?php if ($geoSource !== null && !$geo['current']): ?>
        <button class="button" name="operation" value="geo_download"><?php echo esc_html(sprintf($geo['installed']
            ? /* translators: 1: size in megabytes, 2: host name */ __('Download the current version (about %1$s MB from %2$s)', 'aiwaf')
            : /* translators: 1: size in megabytes, 2: host name */ __('Download country database (about %1$s MB from %2$s)', 'aiwaf'),
            number_format_i18n(max(1, round($geoSource['size'] / 1048576))), (string) wp_parse_url($geoSource['url'], PHP_URL_HOST))); ?></button>
        <?php endif; ?>
        <?php if ($geo['installed']): ?>
        <button class="button" name="operation" value="geo_delete"><?php esc_html_e('Remove country database', 'aiwaf'); ?></button>
        <?php endif; ?>
        <p class="description"><?php esc_html_e('IPinfo Lite data is provided by IPinfo under CC BY-SA 4.0. The download is checked against a fixed SHA-256.', 'aiwaf'); ?></p>
        </form>
        <form action="options.php" method="post">
        <?php settings_fields(OPTION); ?>
        <h2><?php esc_html_e('Request protection', 'aiwaf'); ?></h2>
        <?php foreach (['monitor' => __('Monitor — record decisions and allow requests', 'aiwaf'),
            'balanced' => __('Balanced — block suspicious requests', 'aiwaf'),
            'strict' => __('Strict — enforce tighter limits', 'aiwaf')] as $key => $label): ?>
        <p><label><input type="radio" name="aiwaf_wp_settings[profile]" value="<?php echo esc_attr($key); ?>" <?php checked($settings['profile'], $key); ?>> <?php echo esc_html($label); ?></label></p>
        <?php endforeach; ?>
        <h2><?php esc_html_e('Rate limits', 'aiwaf'); ?></h2>
        <label><input type="checkbox" name="aiwaf_wp_settings[rate]" value="1" <?php checked($settings['rate']); ?>> <?php esc_html_e('Enable shared rate limits (requires PDO SQLite)', 'aiwaf'); ?></label>
        <p><?php esc_html_e('Leave values at zero for profile defaults. A custom request limit defaults to twice that limit for flood blocking.', 'aiwaf'); ?></p>
        <?php foreach (['max' => __('Requests', 'aiwaf'), 'window' => __('Window in seconds', 'aiwaf'),
            'flood' => __('Flood threshold', 'aiwaf'), 'days' => __('Log retention in days (1–90)', 'aiwaf')] as $key=>$label): ?>
        <p><label><?php echo esc_html($label); ?> <input type="number" min="0" name="aiwaf_wp_settings[<?php echo esc_attr($key); ?>]" value="<?php echo (int)$settings[$key]; ?>"></label></p>
        <?php endforeach; ?>
        <h2><?php esc_html_e('Training and logs', 'aiwaf'); ?></h2>
        <p><label><input type="checkbox" name="aiwaf_wp_settings[training]" value="1" <?php checked($settings['training']); ?>> <?php esc_html_e('Record access logs and train daily with WP-Cron', 'aiwaf'); ?></label></p>
        <p class="description"><?php esc_html_e('Logs contain client addresses and request paths. Configure log rotation on your server.', 'aiwaf'); ?></p>
        <p><label><input type="checkbox" name="aiwaf_wp_settings[logs]" value="1" <?php checked($settings['logs']); ?>> <?php esc_html_e('Send firewall messages to the PHP error log', 'aiwaf'); ?></label></p>
        <h2><?php esc_html_e('AI search bots and assistants', 'aiwaf'); ?></h2>
        <p><label><input type="checkbox" name="aiwaf_wp_settings[bot_lists]" value="1" <?php checked($settings['bot_lists']); ?>> <?php esc_html_e('Update the IP lists of AI search bots and assistants daily with WP-Cron', 'aiwaf'); ?></label></p>
        <p class="description"><?php esc_html_e('AIWAF recognises AI search bots and assistants, such as ChatGPT-User, by the addresses their companies publish. The lists it comes with are updated with each release. Tick this to download them daily from openai.com, perplexity.ai and claude.com. No site or visitor data is sent.', 'aiwaf'); ?></p>
        <?php $botLists = get_option('aiwaf_wp_bot_lists_result', null); if ($settings['bot_lists'] && is_array($botLists)): ?>
        <p><?php echo esc_html(sprintf(empty($botLists['failed'])
            ? /* translators: %s: date and time */ __('Last updated %s.', 'aiwaf')
            : /* translators: %s: date and time */ __('The last update, %s, could not download every list. The earlier ones stay in use for seven days, then the ones that came with the plugin.', 'aiwaf'),
            (string) wp_date(get_option('date_format', 'Y-m-d') . ' ' . get_option('time_format', 'H:i'), (int) ($botLists['time'] ?? 0)))); ?></p>
        <?php endif; ?>
        <?php controls($settings); submit_button(); ?>
        </form></div>
        <?php
    });
});
