<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

function ipInCidr(string $ip, string $cidr): bool
{
    $cidr = trim($cidr);
    if ($cidr === '') {
        return false;
    }
    if (!str_contains($cidr, '/')) {
        return $ip === $cidr;
    }
    [$network, $bitsRaw] = explode('/', $cidr, 2);
    if (!ctype_digit($bitsRaw)) {
        return false;
    }
    $ipBin = @inet_pton($ip);
    $netBin = @inet_pton($network);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    $maxBits = strlen($ipBin) * 8;
    $bits = (int) $bitsRaw;
    if ($bits < 0 || $bits > $maxBits) {
        return false;
    }
    $fullBytes = intdiv($bits, 8);
    $remBits = $bits % 8;
    if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
        return false;
    }
    if ($remBits > 0) {
        $mask = (0xFF << (8 - $remBits)) & 0xFF;
        if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

/**
 * Parse CIDR/IP lines, keeping only valid IPv4/IPv6 addresses or CIDR blocks.
 *
 * @return array<int, string>
 */
function parseCidrLines(string $raw): array
{
    $out = [];
    foreach (preg_split('/[\r\n,]+/', $raw) ?: [] as $item) {
        $entry = trim($item);
        if ($entry === '') {
            continue;
        }
        if (str_contains($entry, '/')) {
            [$addr, $bits] = explode('/', $entry, 2);
            if (!ctype_digit($bits)) {
                continue;
            }
            $b = (int) $bits;
            if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $b >= 0 && $b <= 32) {
                $out[] = $addr . '/' . $b;
            } elseif (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && $b >= 0 && $b <= 128) {
                $out[] = $addr . '/' . $b;
            }
        } elseif (filter_var($entry, FILTER_VALIDATE_IP)) {
            $out[] = $entry;
        }
    }
    return array_values(array_unique($out));
}

/**
 * Keep only what the trusted proxy setting supports: "default", "cloudflare", IP addresses and
 * CIDR ranges, comma-separated.
 */
function sanitizeProxies(string $raw): string
{
    $out = [];
    foreach (preg_split('/[\s,]+/', sanitize_text_field($raw)) ?: [] as $entry) {
        $entry = strtolower($entry);
        if (in_array($entry, ['default', 'cloudflare'], true)) {
            $out[] = $entry;
        } else {
            $out = array_merge($out, parseCidrLines($entry));
        }
    }
    return implode(',', array_slice(array_values(array_unique($out)), 0, 200));
}

/** Whether sanitizeProxies() would drop part of $raw. */
function hasInvalidProxies(string $raw): bool
{
    $entries = array_unique(preg_split('/[\s,]+/', strtolower(trim($raw)), -1, PREG_SPLIT_NO_EMPTY) ?: []);
    return count($entries) !== count(array_filter(explode(',', sanitizeProxies($raw)), 'strlen'));
}

/**
 * Parse ISO 3166-1 alpha-2 country codes.
 *
 * @return array<int, string>
 */
function parseCountryCodes(string $raw): array
{
    $out = [];
    foreach (preg_split('/[\s,]+/', strtoupper($raw)) ?: [] as $code) {
        $code = trim($code);
        if (preg_match('/^[A-Z]{2}$/', $code) === 1) {
            $out[] = $code;
        }
    }
    return array_values(array_unique($out));
}

/**
 * Parse custom rules: "ACTION METHOD PATH_PATTERN" (one per line).
 * ACTION: block | allow | monitor
 * METHOD: * | GET | POST | PUT | PATCH | DELETE
 * PATH_PATTERN: exact path or trailing '*' prefix wildcard, as decoded text (no %, quotes or tags)
 *
 * @return array<int, array{action:string, method:string, pattern:string}>
 */
function parseCustomRules(string $raw): array
{
    $out = [];
    foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || $trimmed[0] === '#') {
            continue;
        }
        $parts = preg_split('/\s+/', $trimmed, 3);
        if (!is_array($parts) || count($parts) < 3) {
            continue;
        }
        $action = strtolower($parts[0]);
        $method = strtoupper($parts[1]);
        $pattern = $parts[2];
        if (!in_array($action, ['block', 'allow', 'monitor'], true)) {
            continue;
        }
        if (!in_array($method, ['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'], true)) {
            continue;
        }
        // Rules match the decoded path, so a percent-encoded pattern could never match.
        if (preg_match('~^/[^\x00-\x1f\x7f<>"\\\\%]*$~Du', $pattern) !== 1 || str_contains($pattern, '..')) {
            continue;
        }
        $out[] = ['action' => $action, 'method' => $method, 'pattern' => sanitize_text_field($pattern)];
    }
    return $out;
}

/**
 * Return active (unexpired) temporary exemptions.
 *
 * @return array<int, array{target:string, expires:int, note:string}>
 */
function tempExemptions(string $dir): array
{
    $file = $dir . '/temp-exemptions.json';
    if (!is_file($file)) {
        return [];
    }
    $items = json_decode((string) @file_get_contents($file), true);
    if (!is_array($items)) {
        return [];
    }
    $now = time();
    return array_values(array_filter($items, static function ($item) use ($now): bool {
        return is_array($item) && isset($item['target'], $item['expires']) && (int) $item['expires'] > $now;
    }));
}

/**
 * @param array<int, array{target:string, expires:int, note:string}> $items
 */
function saveTempExemptions(string $dir, array $items): void
{
    $file = $dir . '/temp-exemptions.json';
    $tmp = $file . '.' . bin2hex(random_bytes(6));
    if (@file_put_contents($tmp, json_encode(array_values($items), JSON_PRETTY_PRINT), LOCK_EX) !== false) {
        @chmod($tmp, 0600);
        @rename($tmp, $file);
    }
}

function addTempExemption(string $dir, string $target, int $minutes, string $note = ''): bool
{
    $valid = parseCidrLines($target);
    if ($valid === []) {
        return false;
    }
    $ttl = max(1, min(60 * 24 * 30, $minutes)) * 60;
    $items = array_filter(tempExemptions($dir), static fn(array $i): bool => $i['target'] !== $valid[0]);
    $items[] = ['target' => $valid[0], 'expires' => time() + $ttl, 'note' => substr($note, 0, 120)];
    saveTempExemptions($dir, $items);
    return true;
}

function removeTempExemption(string $dir, string $target): void
{
    $items = array_filter(tempExemptions($dir), static fn(array $i): bool => $i['target'] !== trim($target));
    saveTempExemptions($dir, $items);
}

/**
 * The path the web server resolves: percent-decoded once, backslashes as slashes, repeated
 * slashes collapsed and "." and ".." segments resolved. Rules match this, not the raw request
 * line, so /public/../wp-login.php is /wp-login.php and //wp-login.php can't dodge a block rule.
 */
function normalizeRequestPath(string $raw): string
{
    $decoded = str_replace('\\', '/', rawurldecode($raw));
    $trailing = str_ends_with($decoded, '/');
    $parts = [];
    foreach (explode('/', $decoded) as $segment) {
        if ($segment === '' || $segment === '.') {
            continue;
        }
        if ($segment === '..') {
            array_pop($parts);
            continue;
        }
        $parts[] = $segment;
    }
    $path = '/' . implode('/', $parts);
    return $trailing && $path !== '/' ? $path . '/' : $path;
}

/**
 * Evaluate temporary exemptions, CIDR allow/block ranges, and custom rules.
 *
 * @return array{action:string, rule:string}|null
 */
function evaluateCustomPolicy(string $dir, array $settings, string $ip, string $method, string $path): ?array
{
    foreach (tempExemptions($dir) as $ex) {
        if (ipInCidr($ip, $ex['target'])) {
            return ['action' => 'allow', 'rule' => 'temp_exemption'];
        }
    }
    foreach ((array) ($settings['cidr_allow'] ?? []) as $cidr) {
        if (ipInCidr($ip, (string) $cidr)) {
            return ['action' => 'allow', 'rule' => 'cidr_allow'];
        }
    }
    foreach ((array) ($settings['cidr_block'] ?? []) as $cidr) {
        if (ipInCidr($ip, (string) $cidr)) {
            return ['action' => 'block', 'rule' => 'cidr_block'];
        }
    }
    $methodUpper = strtoupper($method);
    $normalized = normalizeRequestPath($path);
    // An allow rule turns the firewall off, so it applies only when the request line already names
    // the path plainly: no encoding, dot segments, backslashes or repeated slashes to reinterpret.
    $plain = $normalized === $path && strpbrk($path, "\0") === false;
    foreach ((array) ($settings['custom_rules'] ?? []) as $rule) {
        if (!is_array($rule)) {
            continue;
        }
        $rm = (string) ($rule['method'] ?? '*');
        if ($rm !== '*' && $rm !== $methodUpper) {
            continue;
        }
        $pat = (string) ($rule['pattern'] ?? '');
        $action = (string) ($rule['action'] ?? 'monitor');
        if ($action === 'allow' && !$plain) {
            continue;
        }
        $matched = str_ends_with($pat, '*')
            ? str_starts_with($normalized, substr($pat, 0, -1))
            // A PHP file also runs for /file.php/anything (PATH_INFO), so that counts as a match.
            : ($normalized === $pat || (str_ends_with($pat, '.php') && str_starts_with($normalized, $pat . '/')));
        if ($matched) {
            return ['action' => $action, 'rule' => 'custom_rule'];
        }
    }
    return null;
}
