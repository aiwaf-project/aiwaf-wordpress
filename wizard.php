<?php
namespace AayushGauba\WordPress;

const WIZARD_STEPS = 6;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

const WIZARD_DRAFT_OPTION = 'aiwaf_wp_wizard_draft';
const SETUP_COMPLETE_OPTION = 'aiwaf_wp_setup_complete';

/**
 * Run read-only environment readiness checks for Step 1 of the setup wizard.
 *
 * @return array<int, array{label:string, ok:bool, detail:string, severity:string}>
 */
function wizardEnvironmentChecks(string $dir): array
{
    $checks = [];

    $phpOk = version_compare(PHP_VERSION, '8.3.0', '>=');
    $checks[] = [
        'label' => __('PHP version', 'aiwaf'),
        'ok' => $phpOk,
        'detail' => $phpOk
            ? sprintf(/* translators: %s: PHP version */ __('PHP %s (supported)', 'aiwaf'), PHP_VERSION)
            : sprintf(/* translators: %s: PHP version */ __('PHP %s (PHP 8.3 or later is required)', 'aiwaf'), PHP_VERSION),
        'severity' => $phpOk ? 'ok' : 'error',
    ];

    $sqliteOk = extension_loaded('pdo_sqlite');
    $checks[] = [
        'label' => 'PDO SQLite',
        'ok' => $sqliteOk,
        'detail' => $sqliteOk
            ? __('Available — enables shared rate limits and SQLite event history.', 'aiwaf')
            : __('Missing — falling back to file storage and JSONL logs; rate limits disabled.', 'aiwaf'),
        'severity' => $sqliteOk ? 'ok' : 'warn',
    ];

    $perms = is_dir($dir) ? (fileperms($dir) & 0777) : 0;
    $permsOk = is_dir($dir) && is_writable($dir) && ($perms & 0077) === 0;
    $checks[] = [
        'label' => __('Private data directory', 'aiwaf'),
        'ok' => $permsOk,
        'detail' => ($perms & 0077) === 0
            ? sprintf(/* translators: 1: folder path, 2: permission bits such as 0700 */ __('%1$s (mode %2$s, private)', 'aiwaf'), $dir, sprintf('%04o', $perms))
            : sprintf(/* translators: 1: folder path, 2: permission bits such as 0755 */ __('%1$s (mode %2$s; chmod 0700 is recommended)', 'aiwaf'), $dir, sprintf('%04o', $perms)),
        'severity' => $permsOk ? 'ok' : 'warn',
    ];

    $pretty = (bool) get_option('permalink_structure');
    $checks[] = [
        'label' => __('Pretty permalinks', 'aiwaf'),
        'ok' => $pretty,
        'detail' => $pretty
            ? __('Enabled — live REST route discovery (aiwaf init) is ready.', 'aiwaf')
            : __('Disabled — enable pretty permalinks in Settings → Permalinks for REST schema discovery.', 'aiwaf'),
        'severity' => $pretty ? 'ok' : 'warn',
    ];

    $mail = mailTransport();
    $checks[] = [
        'label' => __('Email delivery', 'aiwaf'),
        'ok' => $mail['ok'],
        'detail' => $mail['ok'] ? $mail['detail']
            : sprintf(/* translators: %s: how the site sends email, or why it can't */ __('%s — email alerts will not arrive; install an SMTP plugin or use Slack or a webhook.', 'aiwaf'), $mail['detail']),
        'severity' => $mail['ok'] ? 'ok' : 'warn',
    ];

    $reachable = dataFolderWebReachable();
    if ($reachable !== null) {
        $checks[] = [
            'label' => __('Data folder web access', 'aiwaf'),
            'ok' => !$reachable,
            'detail' => $reachable
                ? __('The web server serves the data folder, which holds logs with IP addresses. Deny it in the server configuration. On nginx, add: location ~ /uploads/aiwaf-[0-9a-f]+/ { return 403; }', 'aiwaf')
                : __('Blocked — the web server refuses requests for it.', 'aiwaf'),
            'severity' => $reachable ? 'warn' : 'ok',
        ];
    }

    return $checks;
}

/**
 * Sanitize one wizard step payload into the draft array.
 *
 * @param array<string, mixed> $draft
 * @param array<string, mixed> $input
 * @return array<string, mixed>
 */
function wizardMergeStep(array $draft, int $step, array $input): array
{
    if ($step === 2) {
        $profile = (string) ($input['profile'] ?? 'monitor');
        $draft['profile'] = in_array($profile, ['monitor', 'balanced', 'strict'], true) ? $profile : 'monitor';
    } elseif ($step === 3) {
        $preset = (string) ($input['proxy_preset'] ?? 'none');
        if ($preset === 'cloudflare') {
            $draft['proxies'] = 'default,cloudflare';
        } elseif ($preset === 'default') {
            $draft['proxies'] = 'default';
        } elseif ($preset === 'custom') {
            $draft['proxies'] = sanitizeProxies((string) ($input['proxies_custom'] ?? ''));
        } else {
            $draft['proxies'] = '';
        }
        $draft['proxies_invalid'] = $preset === 'custom' && hasInvalidProxies((string) ($input['proxies_custom'] ?? ''));
        $draft['proxy_preset'] = in_array($preset, ['none', 'default', 'cloudflare', 'custom'], true) ? $preset : 'none';
        $header = (string) ($input['proxy_header'] ?? 'auto');
        $draft['proxy_header'] = in_array($header, ['auto', 'x-forwarded-for', 'x-real-ip'], true) ? $header : 'auto';
        $privacyIp = (string) ($input['privacy_ip'] ?? 'full');
        $draft['privacy_ip'] = in_array($privacyIp, ['full', 'anonymize', 'hash'], true) ? $privacyIp : 'full';
        $privacyQuery = (string) ($input['privacy_query'] ?? 'strip');
        $draft['privacy_query'] = in_array($privacyQuery, ['strip', 'redacted'], true) ? $privacyQuery : 'strip';
    } elseif ($step === 4) {
        $draft['training'] = !empty($input['training']);
        $draft['bot_lists'] = !empty($input['bot_lists']);
        $draft['alerts'] = !empty($input['alerts']);
        $slack = trim((string) ($input['slack_webhook'] ?? ''));
        $draft['slack_webhook'] = $slack !== '' ? (validateWebhookUrl($slack) ?? '') : '';
        $draft['slack_invalid'] = $slack !== '' && $draft['slack_webhook'] === '';
    } elseif ($step === 5) {
        $draft['geo_enabled'] = !empty($input['geo_enabled']);
        $draft['geo_block'] = parseCountryCodes((string) ($input['geo_block'] ?? ''));
        $draft['geo_allow'] = parseCountryCodes((string) ($input['geo_allow'] ?? ''));
    }
    return $draft;
}

function handleWizardPost(string $dir): void
{
    if (!current_user_can('manage_options') || sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
        wp_die(esc_html__('Forbidden', 'aiwaf'), '', ['response' => 403]);
    }
    check_admin_referer('aiwaf_wizard');

    $action = sanitize_key(wp_unslash($_POST['wizard_action'] ?? 'next'));
    $step = max(1, min(WIZARD_STEPS, absint(wp_unslash($_POST['step'] ?? 1))));

    if ($action === 'skip') {
        update_option(SETUP_COMPLETE_OPTION, 1, false);
        delete_option(WIZARD_DRAFT_OPTION);
        wp_safe_redirect(admin_url('options-general.php?page=aiwaf'));
        exit;
    }

    $current = options();
    $draft = array_merge($current, (array) get_option(WIZARD_DRAFT_OPTION, []));
    $input = [
        'profile' => sanitize_key(wp_unslash($_POST['profile'] ?? 'monitor')),
        'proxy_preset' => sanitize_key(wp_unslash($_POST['proxy_preset'] ?? 'none')),
        'proxies_custom' => sanitize_text_field(wp_unslash($_POST['proxies_custom'] ?? '')),
        'proxy_header' => sanitize_key(wp_unslash($_POST['proxy_header'] ?? 'auto')),
        'privacy_ip' => sanitize_key(wp_unslash($_POST['privacy_ip'] ?? 'full')),
        'privacy_query' => sanitize_key(wp_unslash($_POST['privacy_query'] ?? 'strip')),
        'training' => !empty($_POST['training']),
        'bot_lists' => !empty($_POST['bot_lists']),
        'alerts' => !empty($_POST['alerts']),
        'slack_webhook' => esc_url_raw(wp_unslash($_POST['slack_webhook'] ?? '')),
        'geo_enabled' => !empty($_POST['geo_enabled']),
        'geo_block' => sanitize_text_field(wp_unslash($_POST['geo_block'] ?? '')),
        'geo_allow' => sanitize_text_field(wp_unslash($_POST['geo_allow'] ?? '')),
    ];
    $draft = wizardMergeStep($draft, $step, $input);
    // The download is a separate, explicit choice: one request to the fixed source, checked by SHA-256.
    if ($step === 5 && $action !== 'back' && !empty($_POST['geo_download'])) {
        $draft['geo_download'] = downloadGeoDatabase();
    }
    update_option(WIZARD_DRAFT_OPTION, $draft, false);

    if ($action === 'finish') {
        $newSettings = $current;
        foreach (['profile', 'proxies', 'proxy_header', 'privacy_ip', 'privacy_query', 'training', 'bot_lists', 'alerts', 'slack_webhook',
                  'geo_enabled', 'geo_block', 'geo_allow'] as $key) {
            if (array_key_exists($key, $draft)) {
                $newSettings[$key] = $draft[$key];
            }
        }
        update_option(OPTION, $newSettings, false);
        schedule();

        $initSummary = __('skipped', 'aiwaf');
        if (!empty($_POST['run_init'])) {
            try {
                $count = discover($dir);
                update_option('aiwaf_wp_routes', $count, false);
                update_option('aiwaf_wp_route_error', '', false);
                /* translators: %d: number of routes */
                $initSummary = sprintf(_n('%d route saved', '%d routes saved', $count, 'aiwaf'), $count);
            } catch (\RuntimeException $e) {
                update_option('aiwaf_wp_route_error', $e->getMessage(), false);
                /* translators: %s: error message */
                $initSummary = sprintf(__('failed: %s', 'aiwaf'), $e->getMessage());
            }
        }

        update_option(SETUP_COMPLETE_OPTION, 1, false);
        delete_option(WIZARD_DRAFT_OPTION);
        wp_safe_redirect(admin_url('options-general.php?page=aiwaf&wizard=done&init=' . rawurlencode($initSummary)));
        exit;
    }

    $nextStep = $action === 'back' ? max(1, $step - 1) : min(WIZARD_STEPS, $step + 1);
    if ($step === 5 && isset($draft['geo_download']) && empty($draft['geo_download']['ok']) && $action !== 'back') {
        $nextStep = 5; // Show why the download failed.
    } elseif ($step === 3 && !empty($draft['proxies_invalid']) && $action !== 'back') {
        $nextStep = 3; // Show that some proxies were left out.
    }
    wp_safe_redirect(admin_url('options-general.php?page=aiwaf&wizard=' . $nextStep));
    exit;
}

function renderWizard(string $dir, int $step): void
{
    $step = max(1, min(WIZARD_STEPS, $step));
    $draft = array_merge(options(), (array) get_option(WIZARD_DRAFT_OPTION, []));
    $labels = [
        1 => __('Welcome & Check', 'aiwaf'),
        2 => __('Protection Mode', 'aiwaf'),
        3 => __('Proxy & Privacy', 'aiwaf'),
        4 => __('AI & Alerts', 'aiwaf'),
        5 => __('Countries', 'aiwaf'),
        6 => __('Scan & Finish', 'aiwaf'),
    ];
    $pct = (int) round(($step / WIZARD_STEPS) * 100);
    ?>
    <div class="wrap" style="max-width:780px">
        <div style="display:flex;align-items:center;gap:12px;margin:8px 0 4px">
            <?php if (function_exists('plugins_url')): ?>
                <img src="<?php echo esc_url(plugins_url('assets/aiwaf-logo.png', __DIR__ . '/aiwaf.php')); ?>" alt="AIWAF" width="136" height="44" style="display:block;height:36px;width:auto">
            <?php endif; ?>
            <h1 style="margin:0;padding:0"><?php esc_html_e('Setup Wizard', 'aiwaf'); ?></h1>
        </div>
        <div style="margin:12px 0 18px">
            <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:6px">
                <?php foreach ($labels as $num => $lbl): ?>
                    <span style="font-weight:<?php echo $num === $step ? '700' : '400'; ?>;color:<?php echo $num <= $step ? '#2271b1' : '#8c8f94'; ?>">
                        <?php echo (int) $num; ?>. <?php echo esc_html($lbl); ?>
                    </span>
                <?php endforeach; ?>
            </div>
            <div style="background:#dcdcde;height:8px;border-radius:4px;overflow:hidden">
                <div style="background:#2271b1;height:8px;width:<?php echo (int) $pct; ?>%;transition:width .2s"></div>
            </div>
        </div>

        <form method="post" action="<?php echo esc_attr(admin_url('admin-post.php')); ?>" class="card" style="max-width:100%;padding:20px 24px">
            <?php wp_nonce_field('aiwaf_wizard'); ?>
            <input type="hidden" name="action" value="aiwaf_wizard">
            <input type="hidden" name="step" value="<?php echo (int) $step; ?>">

            <?php if ($step === 1): ?>
                <h2><?php esc_html_e('Step 1: Environment check', 'aiwaf'); ?></h2>
                <p><?php esc_html_e('AIWAF verifies your WordPress environment before enabling protection.', 'aiwaf'); ?></p>
                <table class="widefat striped" style="margin:12px 0">
                    <tbody>
                    <?php foreach (wizardEnvironmentChecks($dir) as $chk):
                        $color = $chk['severity'] === 'ok' ? '#00a32a' : ($chk['severity'] === 'warn' ? '#996800' : '#d63638');
                        $icon = $chk['severity'] === 'ok' ? '✓' : ($chk['severity'] === 'warn' ? '!' : '✗');
                    ?>
                        <tr>
                            <td style="width:28px;font-weight:700;color:<?php echo esc_attr($color); ?>"><?php echo esc_html($icon); ?></td>
                            <td style="width:190px"><strong><?php echo esc_html($chk['label']); ?></strong></td>
                            <td><?php echo esc_html($chk['detail']); ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php elseif ($step === 2): ?>
                <h2><?php esc_html_e('Step 2: Choose protection profile', 'aiwaf'); ?></h2>
                <p><?php esc_html_e('You can change this anytime in Settings → AIWAF.', 'aiwaf'); ?></p>
                <?php
                $profiles = [
                    'monitor' => [__('Monitor (recommended first)', 'aiwaf'), __('Logs what would be blocked without denying visitors or editors. Great for testing Gutenberg, forms, and checkout safely.', 'aiwaf')],
                    'balanced' => [__('Balanced', 'aiwaf'), __('Blocks SQLi, RCE, probe paths, bad headers, and floods while keeping normal WordPress editing working.', 'aiwaf')],
                    'strict' => [__('Strict', 'aiwaf'), __('Tighter rate/flood thresholds and full enforcement across header, UUID, SQL/RCE, and route rules.', 'aiwaf')],
                ];
                foreach ($profiles as $key => [$title, $desc]): ?>
                    <label style="display:block;border:1px solid #c3c4c7;border-radius:4px;padding:12px 14px;margin:10px 0;cursor:pointer">
                        <input type="radio" name="profile" value="<?php echo esc_attr($key); ?>" <?php checked($draft['profile'] ?? 'monitor', $key); ?>>
                        <strong><?php echo esc_html($title); ?></strong><br>
                        <span class="description" style="margin-left:22px;display:inline-block"><?php echo esc_html($desc); ?></span>
                    </label>
                <?php endforeach; ?>
            <?php elseif ($step === 3): ?>
                <h2><?php esc_html_e('Step 3: Reverse proxy & privacy', 'aiwaf'); ?></h2>
                <p><?php printf(
                    /* translators: 1: detected client IP address, 2: IP address of the connecting peer */
                    esc_html__('Detected client IP right now: %1$s (connecting peer %2$s)', 'aiwaf'),
                    '<strong>' . esc_html(\AIWAF\Utils::getClientIp()) . '</strong>',
                    '<code>' . esc_html(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? __('unknown', 'aiwaf')))) . '</code>'
                ); ?></p>
                <?php
                $currentPreset = (string) ($draft['proxy_preset'] ?? '');
                if ($currentPreset === '') {
                    $p = (string) ($draft['proxies'] ?? '');
                    $currentPreset = $p === 'default,cloudflare' ? 'cloudflare' : ($p === 'default' ? 'default' : ($p !== '' ? 'custom' : 'none'));
                }
                ?>
                <p><strong><?php esc_html_e('Is your site behind Cloudflare or a reverse proxy?', 'aiwaf'); ?></strong></p>
                <?php foreach ([
                    'none' => __('No / Direct connection (use connecting peer IP only)', 'aiwaf'),
                    'default' => __('Local reverse proxy (Nginx / Apache / Docker private networks)', 'aiwaf'),
                    'cloudflare' => __('Cloudflare + local proxy (default,cloudflare)', 'aiwaf'),
                    'custom' => __('Custom proxy CIDRs', 'aiwaf'),
                ] as $val => $lbl): ?>
                    <p><label><input type="radio" name="proxy_preset" value="<?php echo esc_attr($val); ?>" <?php checked($currentPreset, $val); ?>> <?php echo esc_html($lbl); ?></label></p>
                <?php endforeach; ?>
                <p><label><?php esc_html_e('Custom CIDRs (if selected)', 'aiwaf'); ?> <input class="regular-text" name="proxies_custom" value="<?php echo esc_attr((string) ($draft['proxies'] ?? '')); ?>" placeholder="10.0.0.0/8,203.0.113.10"></label></p>
                <?php if (!empty($draft['proxies_invalid'])): ?>
                    <p style="color:#d63638"><?php esc_html_e('Some trusted proxies were left out. Use default, cloudflare, IP addresses or CIDR ranges.', 'aiwaf'); ?></p>
                <?php endif; ?>
                <p><label><?php esc_html_e('Forwarded header', 'aiwaf'); ?> <select name="proxy_header">
                    <?php foreach (['auto' => __('Auto', 'aiwaf'), 'x-forwarded-for' => 'X-Forwarded-For', 'x-real-ip' => 'X-Real-IP'] as $k => $lbl): ?>
                        <option value="<?php echo esc_attr($k); ?>" <?php selected($draft['proxy_header'] ?? 'auto', $k); ?>><?php echo esc_html($lbl); ?></option>
                    <?php endforeach; ?>
                </select></label></p>
                <hr>
                <p><strong><?php esc_html_e('Event log privacy', 'aiwaf'); ?></strong></p>
                <p><label><?php esc_html_e('IP storage', 'aiwaf'); ?> <select name="privacy_ip">
                    <?php foreach (['full' => __('Full IP', 'aiwaf'), 'anonymize' => __('Anonymized (/24 or /48)', 'aiwaf'), 'hash' => __('HMAC-SHA256 hash', 'aiwaf')] as $k => $lbl): ?>
                        <option value="<?php echo esc_attr($k); ?>" <?php selected($draft['privacy_ip'] ?? 'full', $k); ?>><?php echo esc_html($lbl); ?></option>
                    <?php endforeach; ?>
                </select></label> &nbsp;
                <label><?php esc_html_e('Query string', 'aiwaf'); ?> <select name="privacy_query">
                    <?php foreach (['strip' => __('Strip query strings (recommended)', 'aiwaf'), 'redacted' => __('Keep redacted query strings', 'aiwaf')] as $k => $lbl): ?>
                        <option value="<?php echo esc_attr($k); ?>" <?php selected($draft['privacy_query'] ?? 'strip', $k); ?>><?php echo esc_html($lbl); ?></option>
                    <?php endforeach; ?>
                </select></label></p>
            <?php elseif ($step === 4): ?>
                <h2><?php esc_html_e('Step 4: AI training & alerts', 'aiwaf'); ?></h2>
                <p><label><input type="checkbox" name="training" value="1" <?php checked(!empty($draft['training'])); ?>>
                    <strong><?php esc_html_e('Enable access logging & daily AI training (opt-in)', 'aiwaf'); ?></strong><br>
                    <span class="description"><?php printf(
                        /* translators: %s: log file name */
                        esc_html__('Records request metadata to %s and trains via WP-Cron.', 'aiwaf'), '<code>aiwaf_access.log</code>'
                    ); ?></span></label></p>
                <p><label><input type="checkbox" name="bot_lists" value="1" <?php checked(!empty($draft['bot_lists'])); ?>>
                    <strong><?php echo esc_html(($draft['profile'] ?? 'monitor') === 'monitor'
                        ? __('Update the IP lists of AI search bots and assistants daily (opt-in)', 'aiwaf')
                        : __('Update the IP lists of AI search bots and assistants daily (opt-in, recommended for Balanced and Strict)', 'aiwaf')); ?></strong><br>
                    <span class="description"><?php esc_html_e('Downloads the addresses their companies publish from openai.com, perplexity.ai and claude.com, so new ones aren\'t blocked. No site or visitor data is sent.', 'aiwaf'); ?></span></label></p>
                <p><label><input type="checkbox" name="alerts" value="1" <?php checked(!empty($draft['alerts'])); ?>>
                    <strong><?php esc_html_e('Email alerts to site administrator', 'aiwaf'); ?></strong> (<?php echo esc_html((string) get_option('admin_email', '')); ?>)</label></p>
                <p><label><?php esc_html_e('Optional Slack Incoming Webhook URL (HTTPS only)', 'aiwaf'); ?><br>
                    <input class="large-text" type="url" name="slack_webhook" value="<?php echo esc_attr((string) ($draft['slack_webhook'] ?? '')); ?>" placeholder="https://hooks.slack.com/services/..."></label></p>
                <?php if (!mailTransport()['ok']): ?>
                    <p style="color:#996800"><?php echo esc_html(sprintf(
                        /* translators: %s: why the site can't send email */
                        __('This site can\'t send email right now (%s). Email alerts need an SMTP plugin; the Slack webhook works without one.', 'aiwaf'),
                        mailTransport()['detail']
                    )); ?></p>
                <?php endif; ?>
                <?php if (!empty($draft['slack_invalid'])): ?>
                    <p style="color:#d63638"><?php esc_html_e('The webhook URL was ignored because it must be a public HTTPS URL.', 'aiwaf'); ?></p>
                <?php endif; ?>
            <?php elseif ($step === 5): ?>
                <?php $geo = geoDatabaseStatus(); $source = geoDatabaseSource(); ?>
                <h2><?php esc_html_e('Step 5: Country blocking (optional)', 'aiwaf'); ?></h2>
                <p><?php esc_html_e('AIWAF can refuse or allow visitors by country. This needs the IPinfo Lite country database, which isn\'t included in the plugin because of its size.', 'aiwaf'); ?></p>
                <p><label><input type="checkbox" name="geo_enabled" value="1" <?php checked(!empty($draft['geo_enabled'])); ?>>
                    <strong><?php esc_html_e('Use country rules', 'aiwaf'); ?></strong></label></p>
                <p><label><?php esc_html_e('Blocked countries (two-letter codes, comma-separated)', 'aiwaf'); ?><br>
                    <input class="regular-text" name="geo_block" value="<?php echo esc_attr(implode(',', (array) ($draft['geo_block'] ?? []))); ?>" placeholder="XX,YY"></label></p>
                <p><label><?php esc_html_e('Allowed countries only (optional; everyone else is refused)', 'aiwaf'); ?><br>
                    <input class="regular-text" name="geo_allow" value="<?php echo esc_attr(implode(',', (array) ($draft['geo_allow'] ?? []))); ?>"></label></p>
                <hr>
                <p><strong><?php esc_html_e('Country database', 'aiwaf'); ?></strong> &mdash;
                <?php if ($geo['installed']): ?>
                    <span style="color:#00a32a"><?php echo esc_html($geo['date'] !== ''
                        ? sprintf(/* translators: 1: size in megabytes, 2: download date and time */ __('installed (%1$s MB, %2$s)', 'aiwaf'), number_format_i18n($geo['size'] / 1048576, 1), $geo['date'])
                        : sprintf(/* translators: %s: size in megabytes */ __('installed (%s MB)', 'aiwaf'), number_format_i18n($geo['size'] / 1048576, 1))); ?></span>
                    <?php if ($geo['available'] && !$geo['current']): ?> &middot; <?php esc_html_e('a newer version is available', 'aiwaf'); ?><?php endif; ?>
                <?php else: ?>
                    <span style="color:#996800"><?php esc_html_e('not downloaded', 'aiwaf'); ?></span>
                <?php endif; ?></p>
                <?php if ($source !== null): ?>
                    <p><label><input type="checkbox" name="geo_download" value="1" <?php checked(!$geo['current'] && !empty($draft['geo_enabled'])); ?>>
                        <?php echo esc_html(sprintf($geo['installed']
                            ? /* translators: %s: size in megabytes */ __('Download the current version now (about %s MB)', 'aiwaf')
                            : /* translators: %s: size in megabytes */ __('Download the country database now (about %s MB)', 'aiwaf'),
                            number_format_i18n(max(1, round($source['size'] / 1048576))))); ?></label><br>
                        <span class="description"><?php printf(
                            /* translators: %s: host name the database is downloaded from */
                            esc_html__('One download from %s, checked against a fixed SHA-256 and saved in the private data folder. IPinfo Lite data is provided by IPinfo under CC BY-SA 4.0. Nothing is downloaded unless you tick this.', 'aiwaf'),
                            '<code>' . esc_html((string) wp_parse_url($source['url'], PHP_URL_HOST)) . '</code>'
                        ); ?></span></p>
                <?php endif; ?>
                <?php if (!empty($draft['geo_download']['message'])): ?>
                    <p style="color:<?php echo !empty($draft['geo_download']['ok']) ? '#00a32a' : '#d63638'; ?>"><?php echo esc_html((string) $draft['geo_download']['message']); ?></p>
                <?php endif; ?>
                <?php if (!empty($draft['geo_enabled']) && !$geo['installed']): ?>
                    <p style="color:#996800"><?php esc_html_e('Country rules have no effect until the database is downloaded.', 'aiwaf'); ?></p>
                <?php endif; ?>
            <?php else: ?>
                <h2><?php esc_html_e('Step 6: Scan REST routes & finish', 'aiwaf'); ?></h2>
                <p><?php esc_html_e('Review your setup:', 'aiwaf'); ?></p>
                <ul style="list-style:disc;margin-left:20px">
                    <li><?php esc_html_e('Profile:', 'aiwaf'); ?> <strong><?php echo esc_html((string) ($draft['profile'] ?? 'monitor')); ?></strong></li>
                    <li><?php esc_html_e('Trusted proxies:', 'aiwaf'); ?> <strong><?php echo esc_html(($draft['proxies'] ?? '') !== '' ? (string) $draft['proxies'] : __('None (peer IP only)', 'aiwaf')); ?></strong> (<?php echo esc_html((string) ($draft['proxy_header'] ?? 'auto')); ?>)</li>
                    <li><?php printf(
                        /* translators: 1: how IP addresses are stored, 2: how query strings are stored */
                        esc_html__('Privacy: IP %1$s, query %2$s', 'aiwaf'),
                        '<strong>' . esc_html((string) ($draft['privacy_ip'] ?? 'full')) . '</strong>',
                        '<strong>' . esc_html((string) ($draft['privacy_query'] ?? 'strip')) . '</strong>'
                    ); ?></li>
                    <li><?php esc_html_e('Daily AI training:', 'aiwaf'); ?> <strong><?php echo esc_html(!empty($draft['training']) ? __('Enabled', 'aiwaf') : __('Disabled', 'aiwaf')); ?></strong></li>
                    <li><?php esc_html_e('Daily AI bot lists:', 'aiwaf'); ?> <strong><?php echo esc_html(!empty($draft['bot_lists']) ? __('Enabled', 'aiwaf') : __('Disabled', 'aiwaf')); ?></strong></li>
                    <li><?php esc_html_e('Country rules:', 'aiwaf'); ?> <strong><?php echo esc_html(!empty($draft['geo_enabled']) ? (geoDatabasePath() !== null ? __('Enabled', 'aiwaf') : __('Enabled, but the database is not downloaded', 'aiwaf')) : __('Disabled', 'aiwaf')); ?></strong></li>
                    <li><?php esc_html_e('Email alerts:', 'aiwaf'); ?> <strong><?php echo esc_html(!empty($draft['alerts']) ? __('Enabled', 'aiwaf') : __('Disabled', 'aiwaf')); ?></strong>
                        <?php echo !empty($draft['slack_webhook']) ? esc_html(' + ' . __('Slack webhook', 'aiwaf')) : ''; ?></li>
                </ul>
                <p style="margin-top:14px"><label><input type="checkbox" name="run_init" value="1" checked>
                    <?php printf(
                        /* translators: 1: command name, 2: file name */
                        esc_html__('%1$s — scan live WordPress REST routes and save %2$s', 'aiwaf'),
                        '<strong>' . sprintf(
                            /* translators: %s: command name */
                            esc_html__('Run %s now', 'aiwaf'), '<code>aiwaf init</code>') . '</strong>',
                        '<code>paths.json</code>'
                    ); ?></label></p>
            <?php endif; ?>

            <div style="display:flex;justify-content:space-between;align-items:center;margin-top:20px;padding-top:14px;border-top:1px solid #dcdcde">
                <div>
                    <?php if ($step > 1): ?>
                        <button class="button" name="wizard_action" value="back"><?php esc_html_e('← Back', 'aiwaf'); ?></button>
                    <?php endif; ?>
                    <button class="button button-link" name="wizard_action" value="skip" style="margin-left:8px;color:#646970"><?php esc_html_e('Skip setup wizard', 'aiwaf'); ?></button>
                </div>
                <div>
                    <?php if ($step < WIZARD_STEPS): ?>
                        <button class="button button-primary" name="wizard_action" value="next"><?php esc_html_e('Continue →', 'aiwaf'); ?></button>
                    <?php else: ?>
                        <button class="button button-primary" name="wizard_action" value="finish"><?php esc_html_e('Save & finish setup', 'aiwaf'); ?></button>
                    <?php endif; ?>
                </div>
            </div>
        </form>
    </div>
    <?php
}
