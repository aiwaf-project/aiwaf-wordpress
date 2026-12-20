#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Concurrency stress test: simultaneous subprocesses writing to SQLite event DB,
 * traffic.json, and SQLite sliding-window rate limiter.
 */

$lib = getenv('AIWAF_PHP_DIR') ?: (getenv('HOME') . '/aiwaf-php');
if (!defined('ABSPATH')) define('ABSPATH', sys_get_temp_dir() . '/');
if (!defined('DAY_IN_SECONDS')) define('DAY_IN_SECONDS', 86400);

if (($argv[1] ?? '') === '--worker') {
    $dir = $argv[2];
    $count = (int) $argv[3];
    $workerId = (int) $argv[4];
    require_once $lib . '/vendor/autoload.php';
    require_once __DIR__ . '/../logging.php';
    require_once __DIR__ . '/../dashboard.php';
    $pdo = new \PDO('sqlite:' . $dir . '/rates.sqlite', null, null, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
    $pdo->exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
    $driver = new \AIWAF\RateLimit\SqliteSlidingDriver($pdo);
    $allowed = 0;
    for ($i = 0; $i < $count; $i++) {
        \AayushGauba\WordPress\storeEventRow($dir, [
            'time' => time(),
            'mode' => 'Blocked',
            'status' => 403,
            'ip' => '198.51.100.' . $workerId,
            'method' => 'GET',
            'path' => '/probe/' . $i,
            'rule' => 'sql_injection',
            'query' => '',
        ]);
        \AayushGauba\WordPress\traffic($dir, 'events', 14);
        if ($driver->increment('rl:shared', 60) <= 50) {
            $allowed++;
        }
    }
    echo $allowed . "\n";
    exit(0);
}

$workers = 8;
$perWorker = 25;
$dir = sys_get_temp_dir() . '/aiwaf_wp_conc_' . bin2hex(random_bytes(4));
mkdir($dir, 0700, true);
require_once $lib . '/vendor/autoload.php';
require_once __DIR__ . '/../logging.php';

try {
    $procs = [];
    for ($w = 1; $w <= $workers; $w++) {
        $cmd = [PHP_BINARY, __FILE__, '--worker', $dir, (string) $perWorker, (string) $w];
        $procs[] = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes[$w]);
    }
    $totalAllowed = 0;
    $errors = '';
    foreach ($procs as $idx => $proc) {
        $w = $idx + 1;
        $out = stream_get_contents($pipes[$w][1]);
        $err = stream_get_contents($pipes[$w][2]);
        fclose($pipes[$w][1]);
        fclose($pipes[$w][2]);
        $code = proc_close($proc);
        if ($code !== 0 || trim((string) $err) !== '') {
            $errors .= "worker {$w} exit={$code} err={$err}\n";
        }
        $totalAllowed += (int) trim((string) $out);
    }

    [$counts] = \AayushGauba\WordPress\queryEvents($dir, 14, ['limit' => 1000]);
    $traffic = json_decode((string) file_get_contents($dir . '/traffic.json'), true);
    $todayEvents = (int) ($traffic[gmdate('Y-m-d')]['events'] ?? 0);
    $expected = $workers * $perWorker;

    printf("Concurrency test (%d workers x %d ops = %d total)\n", $workers, $perWorker, $expected);
    printf("  SQLite events stored: %d / %d\n", $counts['Blocked'], $expected);
    printf("  traffic.json events:  %d / %d\n", $todayEvents, $expected);
    printf("  Rate-limit allowed:   %d / 50\n", $totalAllowed);

    if ($errors !== '' || $counts['Blocked'] !== $expected || $todayEvents !== $expected || $totalAllowed !== 50) {
        fwrite(STDERR, "FAIL\n" . $errors);
        exit(1);
    }
    echo "PASS: zero lost writes, exact rate limit enforcement.\n";
} finally {
    foreach (glob($dir . '/*') ?: [] as $f) @unlink($f);
    @rmdir($dir);
}
