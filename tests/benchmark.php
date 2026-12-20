#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Benchmark CPU, memory, SQLite operations, and latency (p50/p95/p99)
 * across clean, SQLi, and REST save requests.
 */

$lib = getenv('AIWAF_PHP_DIR') ?: (getenv('HOME') . '/aiwaf-php');
require_once $lib . '/vendor/autoload.php';
if (!defined('ABSPATH')) define('ABSPATH', sys_get_temp_dir() . '/');
if (!defined('DAY_IN_SECONDS')) define('DAY_IN_SECONDS', 86400);
require_once __DIR__ . '/../logging.php';
require_once __DIR__ . '/../rules.php';

use AIWAF\Core\HeaderValidation;
use AIWAF\Core\SqlInjectionPolicy;

$iterations = (int) ($argv[1] ?? 500);
$dir = sys_get_temp_dir() . '/aiwaf_wp_bench_' . bin2hex(random_bytes(4));
mkdir($dir, 0700, true);

$server = [
    'REQUEST_METHOD' => 'GET',
    'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36',
    'HTTP_ACCEPT' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'HTTP_ACCEPT_LANGUAGE' => 'en-US,en;q=0.9',
    'HTTP_ACCEPT_ENCODING' => 'gzip, deflate, br',
    'HTTP_CONNECTION' => 'keep-alive',
];

function percentile(array $sorted, float $p): float
{
    $idx = (int) min(count($sorted) - 1, floor($p * count($sorted)));
    return $sorted[$idx];
}

try {
    $memBefore = memory_get_usage(true);
    $cpuBefore = getrusage();
    $cleanTimes = [];
    for ($i = 0; $i < $iterations; $i++) {
        $t0 = hrtime(true);
        HeaderValidation::validate($server, ['HTTP_USER_AGENT', 'HTTP_ACCEPT'], 3, 'GET');
        SqlInjectionPolicy::inspectSql('s=wordpress+performance', '', 65536, false);
        \AayushGauba\WordPress\evaluateCustomPolicy($dir, ['cidr_block' => ['192.0.2.0/24']], '198.51.100.1', 'GET', '/2026/12/post/');
        $cleanTimes[] = (hrtime(true) - $t0) / 1e6;
    }

    $sqliTimes = [];
    for ($i = 0; $i < $iterations; $i++) {
        $t0 = hrtime(true);
        SqlInjectionPolicy::inspectSql("id=1'%20OR%201=1--", '', 65536, false);
        \AayushGauba\WordPress\storeEventRow($dir, [
            'time' => time(),
            'mode' => 'Blocked',
            'status' => 403,
            'ip' => '198.51.100.' . ($i % 250),
            'method' => 'GET',
            'path' => '/wp-login.php',
            'rule' => 'sql_injection',
            'query' => '',
        ]);
        $sqliTimes[] = (hrtime(true) - $t0) / 1e6;
    }

    $cpuAfter = getrusage();
    $peakMem = memory_get_peak_usage(true) / (1024 * 1024);
    sort($cleanTimes);
    sort($sqliTimes);

    $userMs = (($cpuAfter['ru_utime.tv_sec'] - $cpuBefore['ru_utime.tv_sec']) * 1000.0)
        + (($cpuAfter['ru_utime.tv_usec'] - $cpuBefore['ru_utime.tv_usec']) / 1000.0);
    $sysMs = (($cpuAfter['ru_stime.tv_sec'] - $cpuBefore['ru_stime.tv_sec']) * 1000.0)
        + (($cpuAfter['ru_stime.tv_usec'] - $cpuBefore['ru_stime.tv_usec']) / 1000.0);

    printf("AIWAF-WordPress Benchmark (%d iterations)\n", $iterations);
    printf("  Clean inspect: p50=%.3fms  p95=%.3fms  p99=%.3fms\n",
        percentile($cleanTimes, 0.50), percentile($cleanTimes, 0.95), percentile($cleanTimes, 0.99));
    printf("  SQLi + SQLite: p50=%.3fms  p95=%.3fms  p99=%.3fms\n",
        percentile($sqliTimes, 0.50), percentile($sqliTimes, 0.95), percentile($sqliTimes, 0.99));
    printf("  CPU user=%.1fms sys=%.1fms  Memory delta=%.2fMB  peak=%.2fMB\n",
        $userMs, $sysMs, (memory_get_usage(true) - $memBefore) / (1024 * 1024), $peakMem);
} finally {
    foreach (glob($dir . '/*') ?: [] as $f) @unlink($f);
    @rmdir($dir);
}
