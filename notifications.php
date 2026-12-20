<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

function validateWebhookUrl(string $url): ?string
{
    $url = trim($url);
    if ($url === '') {
        return null;
    }
    $parts = @wp_parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return null;
    }
    $scheme = strtolower((string) $parts['scheme']);
    if ($scheme !== 'https') {
        return null;
    }
    $host = strtolower((string) $parts['host']);
    if ($host === 'localhost' || str_ends_with($host, '.local')) {
        return null;
    }
    if (filter_var($host, FILTER_VALIDATE_IP) && !filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return null;
    }
    return $url;
}

/**
 * Send Slack or generic webhook notification using WordPress's safe HTTP API.
 *
 * @param array<string, mixed> $payload
 */
function postWebhook(string $url, array $payload): bool
{
    $safe = validateWebhookUrl($url);
    if ($safe === null || !function_exists('wp_safe_remote_post')) {
        return false;
    }
    $response = wp_safe_remote_post($safe, [
        'timeout' => 5,
        'redirection' => 0,
        'headers' => ['Content-Type' => 'application/json'],
        'body' => json_encode($payload, JSON_UNESCAPED_SLASHES),
    ]);
    if (function_exists('is_wp_error') && is_wp_error($response)) {
        return false;
    }
    $code = function_exists('wp_remote_retrieve_response_code') ? (int) wp_remote_retrieve_response_code($response) : 200;
    return $code >= 200 && $code < 300;
}

/** Seconds before a category is tried again after every channel failed. */
const ALERT_RETRY_SECONDS = 300;
/** Option holding the latest undelivered alert: ['time' => int, 'category' => string]. */
const ALERT_FAILED_OPTION = 'aiwaf_wp_mail_failed';

/**
 * A WordPress mailer configured the way wp_mail() would configure it, without sending anything:
 * SMTP plugins set it up through the phpmailer_init action.
 */
function configuredMailer(): ?object
{
    if (!defined('ABSPATH') || !defined('WPINC') || !function_exists('do_action_ref_array')) {
        return null;
    }
    if (!class_exists(\PHPMailer\PHPMailer\PHPMailer::class)) {
        foreach (['PHPMailer', 'SMTP', 'Exception'] as $file) {
            $path = ABSPATH . WPINC . '/PHPMailer/' . $file . '.php';
            if (!is_file($path)) {
                return null;
            }
            require_once $path;
        }
    }
    $mailer = new \PHPMailer\PHPMailer\PHPMailer(true);
    $mailer->isMail();
    try {
        // WordPress's own hook, run on a mailer that is never sent, to see how SMTP plugins configure it.
        do_action_ref_array('phpmailer_init', [&$mailer]); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
    } catch (\Throwable $e) {
        return null;
    }
    return $mailer;
}

/**
 * How this site sends email, from strongest evidence down. Nothing is sent.
 *
 * @return array{kind:string, detail:string, ok:bool} kind: api, replaced, smtp, mail or none.
 */
function mailTransport(): array
{
    static $found = null;
    return $found ??= detectMailTransport();
}

/** @return array{kind:string, detail:string, ok:bool} */
function detectMailTransport(): array
{
    // Mail services' plugins take over before PHPMailer (pre_wp_mail) or replace wp_mail() itself.
    if (function_exists('has_filter') && has_filter('pre_wp_mail')) {
        return ['kind' => 'api', 'detail' => __('Sent by another plugin (pre_wp_mail)', 'aiwaf'), 'ok' => true];
    }
    if (function_exists('wp_mail') && defined('ABSPATH') && defined('WPINC')) {
        $file = (string) (new \ReflectionFunction('wp_mail'))->getFileName();
        if (realpath($file) !== realpath(ABSPATH . WPINC . '/pluggable.php')) {
            return ['kind' => 'replaced', 'detail' => sprintf(
                /* translators: %s: file that defines wp_mail() */
                __('wp_mail() is replaced by %s', 'aiwaf'), basename(dirname($file)) . '/' . basename($file)), 'ok' => true];
        }
    }
    $mailer = configuredMailer();
    if ($mailer !== null && $mailer->Mailer === 'smtp') {
        return ['kind' => 'smtp', 'detail' => sprintf(
            /* translators: 1: SMTP host, 2: port */
            __('SMTP via %1$s:%2$s', 'aiwaf'), $mailer->Host, $mailer->Port), 'ok' => $mailer->Host !== ''];
    }
    if ($mailer !== null && in_array($mailer->Mailer, ['sendmail', 'qmail'], true)) {
        $program = strtok((string) $mailer->Sendmail, ' ');
        return ['kind' => 'mail', 'detail' => sprintf(
            /* translators: 1: Sendmail or Qmail, 2: program path */
            __('%1$s at %2$s', 'aiwaf'), ucfirst($mailer->Mailer), $program),
                'ok' => is_string($program) && is_executable($program)];
    }
    if (!function_exists('mail')) {
        return ['kind' => 'none', 'detail' => __('PHP mail() is disabled on this server', 'aiwaf'), 'ok' => false];
    }
    if (PHP_OS_FAMILY === 'Windows') {
        $host = (string) ini_get('SMTP');
        return ['kind' => 'mail', 'detail' => sprintf(
            /* translators: 1: mail server host, 2: port */
            __('PHP mail() through %1$s:%2$s', 'aiwaf'), $host, ini_get('smtp_port')), 'ok' => $host !== ''];
    }
    $program = strtok((string) ini_get('sendmail_path'), ' ');
    if (!is_string($program) || $program === '' || !is_executable($program)) {
        return ['kind' => 'none', 'detail' => $program
            ? sprintf(/* translators: %s: program path */ __('No mail program at %s and no SMTP plugin', 'aiwaf'), $program)
            : __('No mail program in the sendmail_path setting and no SMTP plugin', 'aiwaf'), 'ok' => false];
    }
    return ['kind' => 'mail', 'detail' => sprintf(
        /* translators: %s: program path */
        __('PHP mail() through %s', 'aiwaf'), $program), 'ok' => true];
}

/**
 * Connect and sign in to the configured SMTP server, then disconnect. Sends nothing.
 *
 * @return array{ok:bool, message:string}
 */
function checkSmtpConnection(): array
{
    $mailer = configuredMailer();
    if ($mailer === null || $mailer->Mailer !== 'smtp') {
        return ['ok' => false, 'message' => __('No SMTP server is configured.', 'aiwaf')];
    }
    $mailer->Timeout = 10;
    try {
        $mailer->smtpConnect();
        $mailer->smtpClose();
        return ['ok' => true, 'message' => sprintf($mailer->SMTPAuth
            ? /* translators: 1: SMTP host, 2: port */ __('Connected to %1$s:%2$s and signed in.', 'aiwaf')
            : /* translators: 1: SMTP host, 2: port */ __('Connected to %1$s:%2$s.', 'aiwaf'), $mailer->Host, $mailer->Port)];
    } catch (\Throwable $e) {
        return ['ok' => false, 'message' => sprintf(
            /* translators: 1: SMTP host, 2: port, 3: error message */
            __('Could not connect to %1$s:%2$s: %3$s', 'aiwaf'), $mailer->Host, $mailer->Port, substr(wp_strip_all_tags($e->getMessage()), 0, 200))];
    }
}

/**
 * Dispatch an alert across enabled channels (email, Slack, generic webhook)
 * honoring configurable cooldown and thresholds.
 */
function dispatchNotifications(string $category, string $message, bool $ignoreCooldown = false): array
{
    $settings = options();
    $channels = ['email' => false, 'slack' => false, 'webhook' => false];
    $cooldown = max(1, min(1440, (int) ($settings['alert_cooldown_minutes'] ?? 60))) * 60;
    $key = 'aiwaf_alert_' . substr(hash('sha256', $category), 0, 24);
    if (!$ignoreCooldown && function_exists('get_transient') && get_transient($key)) {
        return $channels;
    }
    // Hold the category briefly while sending; the full cooldown starts only once a channel succeeds,
    // so an alert that couldn't go out is tried again after ALERT_RETRY_SECONDS.
    if (!$ignoreCooldown && function_exists('set_transient')) {
        set_transient($key, 1, min($cooldown, ALERT_RETRY_SECONDS));
    }

    $title = '[AIWAF] ' . $category . ' — ' . home_url('/');
    if (!empty($settings['alerts']) && function_exists('wp_mail')) {
        $channels['email'] = (bool) wp_mail(get_option('admin_email'), $title, $message);
    }
    if (!empty($settings['slack_webhook'])) {
        $channels['slack'] = postWebhook((string) $settings['slack_webhook'], [
            'text' => '*' . $title . "*\n" . $message,
        ]);
    }
    if (!empty($settings['webhook_url'])) {
        $channels['webhook'] = postWebhook((string) $settings['webhook_url'], [
            'event' => 'aiwaf.alert',
            'category' => $category,
            'site' => home_url('/'),
            'message' => $message,
            'timestamp' => gmdate('c'),
        ]);
    }

    $summary = array_keys(array_filter($channels));
    $status = $summary
        ? sprintf(/* translators: 1: date and time, 2: list of channels such as email, slack */ __('%1$s sent: %2$s', 'aiwaf'), gmdate('c'), implode(', ', $summary))
        : sprintf(/* translators: %s: date and time */ __('%s delivery failed or no channel configured', 'aiwaf'), gmdate('c'));
    update_option('aiwaf_wp_mail', $status, false);
    if ($summary) {
        if (!$ignoreCooldown && function_exists('set_transient')) {
            set_transient($key, 1, $cooldown);
        }
        update_option(ALERT_FAILED_OPTION, [], false);
    } else {
        logError('[AIWAF] Notification could not be sent: ' . $category);
        update_option(ALERT_FAILED_OPTION, ['time' => time(), 'category' => $category], false);
    }
    return $channels;
}

/** Admin notice for an alert no channel could deliver in the last seven days. */
function deliveryNotice(): void
{
    $failed = (array) get_option(ALERT_FAILED_OPTION, []);
    if (empty($failed['time']) || (int) $failed['time'] < time() - 7 * 86400
        || !function_exists('current_user_can') || !current_user_can('manage_options')) {
        return;
    }
    $transport = mailTransport();
    echo '<div class="notice notice-warning"><p>' . esc_html(sprintf(
        /* translators: 1: alert category, 2: date and time, 3: how the site sends email */
        __('AIWAF could not deliver the alert "%1$s" at %2$s UTC. Email delivery: %3$s.', 'aiwaf'),
        (string) ($failed['category'] ?? ''), gmdate('Y-m-d H:i', (int) $failed['time']), $transport['detail']
    )) . ' <a href="' . esc_url(admin_url('options-general.php?page=aiwaf')) . '">'
        . esc_html__('Check notifications', 'aiwaf') . '</a></p></div>';
}
