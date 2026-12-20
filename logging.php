<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions
// The event history is a separate SQLite file in that folder, not the WordPress database.
// phpcs:disable WordPress.DB.RestrictedClasses.mysql__PDO

/**
 * Write a firewall problem to the PHP error log. A firewall has to report failures (storage it can't
 * write, a check that couldn't run) somewhere an administrator will see them even when WordPress
 * itself can't show a notice, so this is deliberate production logging, not debug output.
 */
function logError(string $message): void
{
    error_log($message); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Deliberate: see above.
}

function eventDb(string $dir): ?\PDO
{
    static $handles = [];
    if (!extension_loaded('pdo_sqlite')) {
        return null;
    }
    $path = $dir . '/events.sqlite';
    if (isset($handles[$path])) {
        return $handles[$path];
    }
    try {
        $pdo = new \PDO('sqlite:' . $path, null, null, [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
        ]);
        $pdo->exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;');
        $pdo->exec('CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time INTEGER NOT NULL,
            mode TEXT NOT NULL,
            status INTEGER NOT NULL,
            ip TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            rule TEXT NOT NULL,
            query TEXT NOT NULL DEFAULT ""
        )');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_events_time ON events(time DESC)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip)');
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule)');
        $pdo->exec('CREATE TABLE IF NOT EXISTS traffic (
            day TEXT PRIMARY KEY,
            requests INTEGER NOT NULL DEFAULT 0,
            events INTEGER NOT NULL DEFAULT 0
        )');
        @chmod($path, 0600);
        $handles[$path] = $pdo;
        return $pdo;
    } catch (\Throwable $e) {
        logError('[AIWAF] Event DB unavailable: ' . $e->getMessage());
        return null;
    }
}

function applyPrivacyIp(string $ip, array $settings): string
{
    $mode = (string) ($settings['privacy_ip'] ?? 'full');
    if ($mode === 'hash') {
        $salt = function_exists('wp_salt') ? wp_salt('auth') : 'aiwaf-default-salt';
        return 'h:' . substr(hash_hmac('sha256', $ip, $salt), 0, 16);
    }
    if ($mode === 'anonymize') {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            $parts[3] = '0';
            return implode('.', $parts);
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $bin = @inet_pton($ip);
            if ($bin !== false && strlen($bin) === 16) {
                $masked = substr($bin, 0, 6) . str_repeat("\0", 10);
                $text = @inet_ntop($masked);
                if (is_string($text)) {
                    return $text;
                }
            }
        }
    }
    return $ip;
}

function redactEventQuery(string $query): string
{
    if ($query === '') {
        return '';
    }
    return (string) preg_replace_callback('/(^|&)([^=&]*)=([^&]*)/', static function (array $m): string {
        $name = strtolower(urldecode($m[2]));
        if (preg_match('/token|key|secret|passw|auth|session|sig|code|jwt|cookie|nonce/', $name) === 1) {
            return $m[1] . $m[2] . '=[redacted]';
        }
        return $m[0];
    }, $query);
}

function storeEventRow(string $dir, array $row): void
{
    $pdo = eventDb($dir);
    if ($pdo !== null) {
        try {
            $stmt = $pdo->prepare(
                'INSERT INTO events (time, mode, status, ip, method, path, rule, query) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                (int) $row['time'],
                (string) $row['mode'],
                (int) $row['status'],
                (string) $row['ip'],
                (string) $row['method'],
                (string) $row['path'],
                (string) $row['rule'],
                (string) ($row['query'] ?? ''),
            ]);
            return;
        } catch (\Throwable $e) {
            logError('[AIWAF] Event DB insert failed: ' . $e->getMessage());
        }
    }
    $path = $dir . '/events.jsonl';
    $existed = is_file($path);
    @file_put_contents($path, json_encode($row, JSON_INVALID_UTF8_SUBSTITUTE) . "\n", FILE_APPEND | LOCK_EX);
    if (!$existed) {
        @chmod($path, 0600);
    }
}

function pruneEventDb(string $dir, int $days): void
{
    $pdo = eventDb($dir);
    if ($pdo === null) {
        return;
    }
    try {
        $cutoff = time() - max(1, $days) * DAY_IN_SECONDS;
        $stmt = $pdo->prepare('DELETE FROM events WHERE time < ?');
        $stmt->execute([$cutoff]);
        $pdo->prepare('DELETE FROM traffic WHERE day < ?')->execute([gmdate('Y-m-d', $cutoff)]);
    } catch (\Throwable $e) {
        logError('[AIWAF] Event DB prune failed: ' . $e->getMessage());
    }
}

/**
 * Query retained events from SQLite (with JSONL fallback).
 *
 * @param array{search?:string,from?:string,to?:string,mode?:string,rule?:string,ip?:string,limit?:int} $filters
 * @return array{0:array{Monitor:int,Blocked:int},1:array<int,array<string,mixed>>,2:array<string,int>,3:array<string,int>}
 */
function queryEvents(string $dir, int $days, array $filters = []): array
{
    $cutoff = time() - max(1, $days) * DAY_IN_SECONDS;
    $limit = max(1, min(10000, (int) ($filters['limit'] ?? 50)));
    $search = trim((string) ($filters['search'] ?? ''));
    $modeFilter = (string) ($filters['mode'] ?? '');
    $ruleFilter = trim((string) ($filters['rule'] ?? ''));
    $ipFilter = trim((string) ($filters['ip'] ?? ''));
    $fromTs = !empty($filters['from']) ? (strtotime($filters['from'] . ' 00:00:00 UTC') ?: 0) : 0;
    $toTs = !empty($filters['to']) ? (strtotime($filters['to'] . ' 23:59:59 UTC') ?: 0) : 0;
    $minTime = max($cutoff, $fromTs);

    $pdo = eventDb($dir);
    if ($pdo !== null) {
        $counts = ['Monitor' => 0, 'Blocked' => 0];
        $ips = [];
        $rules = [];
        $params = [$minTime];
        $where = 'time >= ?';
        if ($toTs > 0) {
            $where .= ' AND time <= ?';
            $params[] = $toTs;
        }
        $agg = $pdo->prepare("SELECT mode, COUNT(*) AS c FROM events WHERE {$where} GROUP BY mode");
        $agg->execute($params);
        foreach ($agg->fetchAll() as $r) {
            if (isset($counts[$r['mode']])) {
                $counts[$r['mode']] = (int) $r['c'];
            }
        }
        $ipStmt = $pdo->prepare("SELECT ip, COUNT(*) AS c FROM events WHERE {$where} GROUP BY ip ORDER BY c DESC LIMIT 16");
        $ipStmt->execute($params);
        foreach ($ipStmt->fetchAll() as $r) {
            $ips[(string) $r['ip']] = (int) $r['c'];
        }
        $ruleStmt = $pdo->prepare("SELECT rule, COUNT(*) AS c FROM events WHERE {$where} GROUP BY rule ORDER BY c DESC LIMIT 16");
        $ruleStmt->execute($params);
        foreach ($ruleStmt->fetchAll() as $r) {
            $rules[(string) $r['rule']] = (int) $r['c'];
        }

        if ($modeFilter === 'Monitor' || $modeFilter === 'Blocked') {
            $where .= ' AND mode = ?';
            $params[] = $modeFilter;
        }
        if ($ruleFilter !== '') {
            $where .= ' AND rule = ?';
            $params[] = $ruleFilter;
        }
        if ($ipFilter !== '') {
            $where .= ' AND ip = ?';
            $params[] = $ipFilter;
        }
        if ($search !== '') {
            $where .= ' AND (ip LIKE ? OR path LIKE ? OR rule LIKE ? OR mode LIKE ?)';
            $like = '%' . $search . '%';
            array_push($params, $like, $like, $like, $like);
        }
        $rowStmt = $pdo->prepare("SELECT time, mode, status, ip, method, path, rule, query FROM events WHERE {$where} ORDER BY time DESC, id DESC LIMIT {$limit}");
        $rowStmt->execute($params);
        $rows = $rowStmt->fetchAll();

        // Keep backwards compatibility if events exist only in legacy JSONL before migration.
        if ($counts['Monitor'] === 0 && $counts['Blocked'] === 0 && is_file($dir . '/events.jsonl')) {
            return queryEventsJsonl($dir, $minTime, $toTs, $modeFilter, $ruleFilter, $ipFilter, $search, $limit);
        }
        return [$counts, $rows, $ips, $rules];
    }

    return queryEventsJsonl($dir, $minTime, $toTs, $modeFilter, $ruleFilter, $ipFilter, $search, $limit);
}

/**
 * @return array{0:array{Monitor:int,Blocked:int},1:array<int,array<string,mixed>>,2:array<string,int>,3:array<string,int>}
 */
function queryEventsJsonl(
    string $dir,
    int $minTime,
    int $toTs,
    string $modeFilter,
    string $ruleFilter,
    string $ipFilter,
    string $search,
    int $limit
): array {
    $counts = ['Monitor' => 0, 'Blocked' => 0];
    $rows = $ips = $rules = [];
    for ($i = 3; $i >= 0; --$i) {
        $file = $dir . '/events.jsonl' . ($i ? ".$i" : '');
        if (!is_file($file)) {
            continue;
        }
        foreach (new \SplFileObject($file) as $line) {
            $row = json_decode((string) $line, true);
            if (!is_array($row) || ($row['time'] ?? 0) < $minTime || !isset($counts[$row['mode'] ?? ''])) {
                continue;
            }
            if ($toTs > 0 && $row['time'] > $toTs) {
                continue;
            }
            $ips[$row['ip']] = ($ips[$row['ip']] ?? 0) + 1;
            $rules[$row['rule']] = ($rules[$row['rule']] ?? 0) + 1;
            ++$counts[$row['mode']];
            if (($modeFilter === 'Monitor' || $modeFilter === 'Blocked') && $row['mode'] !== $modeFilter) {
                continue;
            }
            if ($ruleFilter !== '' && $row['rule'] !== $ruleFilter) {
                continue;
            }
            if ($ipFilter !== '' && $row['ip'] !== $ipFilter) {
                continue;
            }
            if ($search !== '' && stripos(implode(' ', $row), $search) === false) {
                continue;
            }
            $rows[] = $row;
            if (count($rows) > $limit) {
                array_shift($rows);
            }
        }
    }
    return [$counts, array_reverse($rows), $ips, $rules];
}

function csvSafeCell(string $value): string
{
    if ($value !== '' && strpbrk($value[0], "=+-@\t\r") !== false) {
        return "'" . $value;
    }
    return $value;
}

/**
 * Format filtered events as CSV (formula-injection safe) or JSON.
 *
 * @param array<int, array<string, mixed>> $rows
 */
function formatExport(array $rows, string $format): string
{
    if ($format === 'json') {
        return (string) json_encode($rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }
    $fh = fopen('php://temp', 'r+');
    if ($fh === false) {
        return '';
    }
    fputcsv($fh, ['time_utc', 'mode', 'status', 'ip', 'method', 'path', 'rule', 'query']);
    foreach ($rows as $row) {
        fputcsv($fh, [
            gmdate('Y-m-d\TH:i:s\Z', (int) ($row['time'] ?? 0)),
            csvSafeCell((string) ($row['mode'] ?? '')),
            (int) ($row['status'] ?? 0),
            csvSafeCell((string) ($row['ip'] ?? '')),
            csvSafeCell((string) ($row['method'] ?? '')),
            csvSafeCell((string) ($row['path'] ?? '')),
            csvSafeCell((string) ($row['rule'] ?? '')),
            csvSafeCell((string) ($row['query'] ?? '')),
        ]);
    }
    rewind($fh);
    $output = (string) stream_get_contents($fh);
    fclose($fh);
    return $output;
}
