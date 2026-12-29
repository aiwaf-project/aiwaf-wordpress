<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

/**
 * Page views counted in APCu since the last write, taken for writing at most every ten seconds.
 * Returns how many to write now (0: keep collecting), or null without APCu.
 */
function batchedPageViews(string $dir): ?int
{
    if (!function_exists('apcu_enabled') || !apcu_enabled()) {
        return null;
    }
    $key = 'aiwaf_wp_views:' . md5($dir) . ':' . gmdate('Y-m-d');
    apcu_add($key, 0, 2 * DAY_IN_SECONDS);
    if (apcu_inc($key) === false) {
        return null;
    }
    // One request per ten seconds wins this and writes what has gathered.
    if (!apcu_add($key . ':flush', 1, 10)) {
        return 0;
    }
    $pending = (int) apcu_fetch($key);
    apcu_dec($key, $pending);
    return $pending;
}

function traffic(string $dir, string $metric, int $days): void
{
    $amount = 1;
    if ($metric === 'requests') {
        $batched = batchedPageViews($dir);
        if ($batched === 0) {
            return;
        }
        $amount = $batched ?? 1;
    }
    // With SQLite one small upsert counts the request; WAL mode keeps readers unblocked.
    $pdo = eventDb($dir);
    if ($pdo !== null && in_array($metric, ['requests', 'events'], true)) {
        try {
            $pdo->prepare("INSERT INTO traffic (day, $metric) VALUES (?, ?)
                ON CONFLICT(day) DO UPDATE SET $metric = $metric + excluded.$metric")->execute([gmdate('Y-m-d'), $amount]);
            return;
        } catch (\Throwable $e) {
            logError('[AIWAF] Traffic count failed: ' . $e->getMessage());
        }
    }
    $file = $dir . '/traffic.json';
    $lock = @fopen($file . '.lock', 'c');
    // Page views don't wait for the file lock: under contention a request goes uncounted rather
    // than queueing every visitor behind one file. Detections still wait, so none is lost.
    if (!$lock || !flock($lock, $metric === 'requests' ? LOCK_EX | LOCK_NB : LOCK_EX)) {
        if ($lock) fclose($lock);
        return;
    }
    try {
        $stats = is_file($file) ? (json_decode((string) file_get_contents($file), true) ?: []) : [];
        $today = gmdate('Y-m-d');
        $stats[$today][$metric] = ($stats[$today][$metric] ?? 0) + $amount;
        $tmp = $file . '.' . bin2hex(random_bytes(6));
        if (@file_put_contents($tmp, json_encode(array_slice($stats, -$days, null, true)), LOCK_EX) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $file);
        } else {
            @unlink($tmp);
        }
    } finally {
        fclose($lock);
    }
}

/** @return array<string, array{requests?:int, events?:int}> Daily counts by UTC date. */
function trafficStats(string $dir): array
{
    $stats = is_file($dir.'/traffic.json') ? (json_decode((string) file_get_contents($dir.'/traffic.json'), true) ?: []) : [];
    $pdo = eventDb($dir);
    if ($pdo !== null) {
        try {
            foreach ($pdo->query('SELECT day, requests, events FROM traffic ORDER BY day DESC LIMIT 90') as $row) {
                $day = (string) $row['day'];
                $stats[$day]['requests'] = ($stats[$day]['requests'] ?? 0) + (int) $row['requests'];
                $stats[$day]['events'] = ($stats[$day]['events'] ?? 0) + (int) $row['events'];
            }
        } catch (\Throwable $e) {
            logError('[AIWAF] Traffic stats unavailable: ' . $e->getMessage());
        }
    }
    return $stats;
}

function trends(string $dir, array $ips, array $rules, int $days): void
{
    $stats = trafficStats($dir);
    echo '<h2>'.esc_html__('Traffic and detection trends', 'aiwaf').'</h2><p>'
        .esc_html__('Daily counts in UTC for requests reaching WordPress. Click any bar, IP or rule to drill down.', 'aiwaf').'</p>';
    $values = [];
    $span = max(1, min(30, $days));
    for ($i = $span - 1; $i >= 0; $i--) {
        $date = gmdate('Y-m-d', time()-$i*86400);
        $values[$date] = $stats[$date] ?? [];
    }
    $maxReq = max([1, ...array_map(static fn($r) => (int)($r['requests'] ?? 0), $values)]);
    $maxEvt = max([1, ...array_map(static fn($r) => (int)($r['events'] ?? 0), $values)]);
    $peak = max($maxReq, $maxEvt);
    $barW = max(14, intdiv(560, max(1, count($values))));
    $chartW = max(320, count($values) * ($barW + 6) + 20);
    $baseUrl = admin_url('options-general.php?page=aiwaf');

    echo '<div class="card" style="max-width:100%;overflow-x:auto;padding:12px">';
    echo '<svg role="img" aria-label="'.esc_attr__('Daily requests and detections', 'aiwaf').'" width="'.(int) $chartW.'" height="165" viewBox="0 0 '.(int) $chartW.' 165" style="display:block;font-family:sans-serif;font-size:10px">';
    $x = 12;
    foreach ($values as $date => $row) {
        $req = (int)($row['requests'] ?? 0);
        $evt = (int)($row['events'] ?? 0);
        $reqH = (int) round(($req / $peak) * 115);
        $evtH = (int) round(($evt / $peak) * 115);
        $half = max(5, intdiv($barW - 2, 2));
        $dayUrl = $baseUrl . '&aiwaf_from=' . rawurlencode($date) . '&aiwaf_to=' . rawurlencode($date);
        $tip = (sprintf(
            /* translators: 1: date, 2: number of requests, 3: number of detections */
            __('%1$s: %2$d requests, %3$d detections', 'aiwaf'), $date, $req, $evt));
        echo '<a href="'.esc_url($dayUrl).'"><g><title>'.esc_html($tip).'</title>';
        echo '<rect x="'.(int) $x.'" y="'.(int) (130 - $reqH).'" width="'.(int) $half.'" height="'.(int) $reqH.'" fill="#2271b1" rx="2"></rect>';
        echo '<rect x="'.(int) ($x + $half + 2).'" y="'.(int) (130 - $evtH).'" width="'.(int) $half.'" height="'.(int) $evtH.'" fill="#d63638" rx="2"></rect>';
        echo '<text x="'.(int) ($x + intdiv($barW, 2)).'" y="148" text-anchor="middle" fill="#50575e">'.esc_html(substr($date, 5)).'</text>';
        echo '</g></a>';
        $x += $barW + 6;
    }
    echo '</svg>';
    echo '<p style="margin:6px 0 0"><span style="color:#2271b1">&#9632;</span> '.esc_html__('Requests', 'aiwaf')
        .' &nbsp; <span style="color:#d63638">&#9632;</span> '.esc_html__('Detections', 'aiwaf').'</p>';
    echo '</div>';

    echo '<div style="display:flex;flex-wrap:wrap;gap:20px">';
    $paramMap = [__('Most flagged addresses', 'aiwaf') => ['ip', $ips], __('Rules triggered', 'aiwaf') => ['rule', $rules]];
    foreach ($paramMap as $title => [$param, $items]) {
        arsort($items);
        echo '<div class="card" style="flex:1;min-width:240px"><h3>'.esc_html($title).'</h3>';
        if (!$items) echo esc_html__('No detections', 'aiwaf');
        foreach (array_slice($items, 0, 8, true) as $name => $count) {
            $link = $baseUrl . '&aiwaf_' . $param . '=' . rawurlencode((string)$name);
            echo '<p><strong>'.(int)$count.'</strong> &nbsp; <a href="'.esc_url($link).'">'.esc_html((string)$name).'</a></p>';
        }
        echo '</div>';
    }
    echo '</div>';
}

/**
 * A list setting as the text the settings form sends. Saved settings hold arrays (code that saves
 * the option directly, like the setup wizard, passes those), the form sends text; both must
 * come through the sanitizer unchanged.
 */
function settingLines($value): string
{
    if (!is_array($value)) {
        return (string) $value;
    }
    $lines = [];
    foreach ($value as $key => $item) {
        if (is_array($item) && isset($item['pattern'])) {
            $lines[] = ($item['action'] ?? 'monitor') . ' ' . ($item['method'] ?? '*') . ' ' . $item['pattern'];
        } elseif (is_array($item) && is_string($key)) {
            $lines[] = $key . ' ' . implode(',', array_map('strval', $item));
        } elseif (is_scalar($item)) {
            $lines[] = (string) $item;
        }
    }
    return implode("\n", $lines);
}

function controlSettings(array $value): array
{
    $except = [];
    $checks = array_keys(CHECKS);
    foreach (explode("\n", settingLines($value['exceptions'] ?? '')) as $line) {
        [$path, $list] = array_pad(explode(' ', trim($line), 2), 2, '');
        $names = array_intersect($checks, array_map('trim', explode(',', $list)));
        if ($names && preg_match('~^/[a-zA-Z0-9_./-]*$~D', $path) && !str_contains($path, '..')) {
            $except[$path] = array_values($names);
        }
    }
    $privacyIp = in_array($value['privacy_ip'] ?? '', ['full', 'anonymize', 'hash'], true)
        ? $value['privacy_ip'] : 'full';
    $privacyQuery = in_array($value['privacy_query'] ?? '', ['strip', 'redacted'], true)
        ? $value['privacy_query'] : 'strip';
    $proxyHeader = in_array($value['proxy_header'] ?? '', ['auto', 'x-forwarded-for', 'x-real-ip'], true)
        ? $value['proxy_header'] : 'auto';
    $slack = esc_url_raw(settingLines($value['slack_webhook'] ?? ''));
    $webhook = esc_url_raw(settingLines($value['webhook_url'] ?? ''));
    return [
        'alerts' => !empty($value['alerts']),
        'alert_login_threshold' => max(1, min(100, (int)($value['alert_login_threshold'] ?? 5))),
        'alert_attack_threshold' => max(1, min(1000, (int)($value['alert_attack_threshold'] ?? 1))),
        'alert_cooldown_minutes' => max(1, min(1440, (int)($value['alert_cooldown_minutes'] ?? 60))),
        'slack_webhook' => $slack !== '' ? (validateWebhookUrl($slack) ?? '') : '',
        'webhook_url' => $webhook !== '' ? (validateWebhookUrl($webhook) ?? '') : '',
        'privacy_ip' => $privacyIp,
        'privacy_query' => $privacyQuery,
        'proxies' => sanitizeProxies(settingLines($value['proxies'] ?? '')),
        'proxy_header' => $proxyHeader,
        'geo_enabled' => !empty($value['geo_enabled']),
        'geo_block' => parseCountryCodes(settingLines($value['geo_block'] ?? '')),
        'geo_allow' => parseCountryCodes(settingLines($value['geo_allow'] ?? '')),
        'cidr_allow' => parseCidrLines(settingLines($value['cidr_allow'] ?? '')),
        'cidr_block' => parseCidrLines(settingLines($value['cidr_block'] ?? '')),
        'custom_rules' => parseCustomRules(settingLines($value['custom_rules'] ?? '')),
        'exceptions' => $except,
        'disabled' => array_values(array_intersect($checks, (array)($value['disabled'] ?? []))),
    ];
}

function controls(array $settings): void
{
    echo '<h2>'.esc_html__('Privacy & logging', 'aiwaf').'</h2>';
    echo '<p><label>'.esc_html__('IP storage', 'aiwaf').' <select name="aiwaf_wp_settings[privacy_ip]">';
    foreach (['full' => __('Full IP', 'aiwaf'), 'anonymize' => __('Anonymized (/24 or /48)', 'aiwaf'), 'hash' => __('HMAC-SHA256 hash', 'aiwaf')] as $k => $lbl) {
        echo '<option value="'.esc_attr($k).'" '.selected($settings['privacy_ip'] ?? 'full', $k, false).'>'.esc_html($lbl).'</option>';
    }
    echo '</select></label> &nbsp; <label>'.esc_html__('Query string', 'aiwaf').' <select name="aiwaf_wp_settings[privacy_query]">';
    foreach (['strip' => __('Strip query strings', 'aiwaf'), 'redacted' => __('Keep redacted query strings', 'aiwaf')] as $k => $lbl) {
        echo '<option value="'.esc_attr($k).'" '.selected($settings['privacy_query'] ?? 'strip', $k, false).'>'.esc_html($lbl).'</option>';
    }
    echo '</select></label></p>';

    echo '<h2>'.esc_html__('Reverse proxy', 'aiwaf').'</h2>';
    /* translators: %s: example setting value */
    echo '<p><label>'.sprintf(esc_html__('Trusted proxies (e.g. %s or CIDRs)', 'aiwaf'), '<code>default,cloudflare</code>').' <input class="regular-text" name="aiwaf_wp_settings[proxies]" value="'.esc_attr((string)($settings['proxies'] ?? '')).'"></label></p>';
    echo '<p><label>'.esc_html__('Forwarded header', 'aiwaf').' <select name="aiwaf_wp_settings[proxy_header]">';
    foreach (['auto' => __('Auto', 'aiwaf'), 'x-forwarded-for' => 'X-Forwarded-For', 'x-real-ip' => 'X-Real-IP'] as $k => $lbl) {
        echo '<option value="'.esc_attr($k).'" '.selected($settings['proxy_header'] ?? 'auto', $k, false).'>'.esc_html($lbl).'</option>';
    }
    echo '</select></label></p>';

    echo '<h2>'.esc_html__('Country blocking & CIDR ranges', 'aiwaf').'</h2>';
    echo '<p><label><input type="checkbox" name="aiwaf_wp_settings[geo_enabled]" value="1" '.checked(!empty($settings['geo_enabled']), true, false).'> '.esc_html__('Enable country rules (IPinfo Lite database)', 'aiwaf').'</label></p>';
    $geo = geoDatabaseStatus();
    $geoMb = number_format_i18n($geo['size'] / 1048576, 1);
    if ($geo['installed']) {
        $geoText = $geo['date'] !== ''
            ? sprintf(/* translators: 1: size in megabytes, 2: download date and time */ __('Country database — installed, %1$s MB, %2$s.', 'aiwaf'), $geoMb, $geo['date'])
            : sprintf(/* translators: %s: size in megabytes */ __('Country database — installed, %s MB.', 'aiwaf'), $geoMb);
        if ($geo['available'] && !$geo['current']) {
            $geoText .= ' ' . __('A newer version is available.', 'aiwaf');
        }
        $geoHtml = esc_html($geoText);
    } else {
        $geoHtml = '<span style="color:#996800">'.esc_html(!empty($settings['geo_enabled'])
            ? __('Country database — not downloaded: country rules have no effect until it is.', 'aiwaf')
            : __('Country database — not downloaded.', 'aiwaf')).'</span>';
    }
    echo '<p>'.wp_kses($geoHtml, ['span' => ['style' => true]]).' '.esc_html__('Download and removal are under Operations.', 'aiwaf').'</p>';
    echo '<p><label>'.esc_html__('Blocked countries (ISO-2, comma-separated)', 'aiwaf').' <input class="regular-text" name="aiwaf_wp_settings[geo_block]" value="'.esc_attr(implode(',', (array)($settings['geo_block'] ?? []))).'"></label></p>';
    echo '<p><label>'.esc_html__('Allowed countries (ISO-2, optional allowlist)', 'aiwaf').' <input class="regular-text" name="aiwaf_wp_settings[geo_allow]" value="'.esc_attr(implode(',', (array)($settings['geo_allow'] ?? []))).'"></label></p>';
    echo '<p><label>'.esc_html__('Allowed IP/CIDR ranges (one per line or comma-separated)', 'aiwaf').'<br><textarea class="large-text code" rows="2" name="aiwaf_wp_settings[cidr_allow]" placeholder="203.0.113.0/24">'.esc_html(implode("\n", (array)($settings['cidr_allow'] ?? []))).'</textarea></label></p>';
    echo '<p><label>'.esc_html__('Blocked IP/CIDR ranges (one per line or comma-separated)', 'aiwaf').'<br><textarea class="large-text code" rows="2" name="aiwaf_wp_settings[cidr_block]" placeholder="198.51.100.0/24">'.esc_html(implode("\n", (array)($settings['cidr_block'] ?? []))).'</textarea></label></p>';

    $ruleLines = [];
    foreach ((array)($settings['custom_rules'] ?? []) as $r) {
        if (is_array($r)) $ruleLines[] = ($r['action'] ?? 'monitor').' '.($r['method'] ?? '*').' '.($r['pattern'] ?? '/');
    }
    /* translators: %s: rule syntax */
    echo '<p><label>'.sprintf(esc_html__('Custom firewall rules (%s)', 'aiwaf'), '<code>block|allow|monitor METHOD /path*</code>').'<br><textarea class="large-text code" rows="3" name="aiwaf_wp_settings[custom_rules]" placeholder="block POST /xmlrpc.php">'.esc_html(implode("\n", $ruleLines)).'</textarea></label></p>';

    echo '<h2>'.esc_html__('Disable individual checks', 'aiwaf').'</h2><p>'.esc_html__('Checked items are disabled across this site. Other firewall rules stay active.', 'aiwaf').'</p>';
    foreach (checkLabels() as $key=>$label) {
        echo '<p><label><input type="checkbox" name="aiwaf_wp_settings[disabled][]" value="'.esc_attr($key).'" ';
        checked(in_array($key, $settings['disabled'] ?? [], true));
        echo '> '.esc_html($label).' <code>'.esc_html($key).'</code></label></p>';
    }
    $lines = [];
    foreach ($settings['exceptions'] ?? [] as $path=>$names) $lines[] = $path.' '.implode(',', $names);
    echo '<label>'.esc_html__('Exact path exceptions, one per line', 'aiwaf').'<br><textarea class="large-text code" rows="4" name="aiwaf_wp_settings[exceptions]" placeholder="/example/ honeypot,header_validation">'.esc_html(implode("\n",$lines)).'</textarea></label>';
    echo '<p>'.esc_html__('Enter the exact path and comma-separated check names. Query strings are ignored. Invalid entries are discarded.', 'aiwaf').'</p>';

    echo '<h2>'.esc_html__('Notifications', 'aiwaf').'</h2>';
    echo '<p><label><input type="checkbox" name="aiwaf_wp_settings[alerts]" value="1" ';
    checked(!empty($settings['alerts']));
    echo '> '.esc_html__('Email the site administrator about attacks and protection failures', 'aiwaf').'</label></p>';
    echo '<p><label>'.esc_html__('Login failure threshold', 'aiwaf').' <input type="number" min="1" max="100" name="aiwaf_wp_settings[alert_login_threshold]" value="'.(int)($settings['alert_login_threshold'] ?? 5).'"></label> &nbsp; ';
    echo '<label>'.esc_html__('Attack alert threshold', 'aiwaf').' <input type="number" min="1" max="1000" name="aiwaf_wp_settings[alert_attack_threshold]" value="'.(int)($settings['alert_attack_threshold'] ?? 1).'"></label> &nbsp; ';
    echo '<label>'.esc_html__('Cooldown (minutes)', 'aiwaf').' <input type="number" min="1" max="1440" name="aiwaf_wp_settings[alert_cooldown_minutes]" value="'.(int)($settings['alert_cooldown_minutes'] ?? 60).'"></label></p>';
    echo '<p><label>'.esc_html__('Slack Incoming Webhook URL (HTTPS only)', 'aiwaf').' <input class="large-text" type="url" name="aiwaf_wp_settings[slack_webhook]" value="'.esc_attr((string)($settings['slack_webhook'] ?? '')).'"></label></p>';
    echo '<p><label>'.esc_html__('Generic JSON Webhook URL (HTTPS only)', 'aiwaf').' <input class="large-text" type="url" name="aiwaf_wp_settings[webhook_url]" value="'.esc_attr((string)($settings['webhook_url'] ?? '')).'"></label></p>';
    echo '<p>'.esc_html__('Latest notification', 'aiwaf').' &mdash; '.esc_html(get_option('aiwaf_wp_mail', __('None', 'aiwaf'))).'</p>';
    if (!empty($settings['alerts']) && !mailTransport()['ok']) {
        echo '<p style="color:#d63638">'.esc_html(sprintf(
            /* translators: %s: why the site can't send email */
            __('Email alerts are on, but this site has no way to send email: %s.', 'aiwaf'), mailTransport()['detail'])).'</p>';
    }
    if ($error = get_option('aiwaf_wp_route_error')) echo '<p>'.esc_html__('REST discovery failed', 'aiwaf').' &mdash; '.esc_html($error).'</p>';
}
