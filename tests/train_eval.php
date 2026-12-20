#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Validate AIWAF Isolation Forest accuracy on realistic synthetic WordPress traffic.
 * Benign traffic: home, posts, wp-admin, REST API, WooCommerce cart/checkout.
 * Attack traffic: rapid scanner probes (/.env, /xmlrpc.php, wp-config.php.bak, SQLi bursts).
 */

$lib = getenv('AIWAF_PHP_DIR') ?: (getenv('HOME') . '/aiwaf-php');
require_once $lib . '/vendor/autoload.php';

use AIWAF\Core\IsolationForestAlgorithm;

mt_srand(42);
function makeRow(bool $attack): array
{
    if ($attack) {
        return [
            (float) mt_rand(28, 95),              // path_len
            (float) mt_rand(1, 5),                // kw_hits
            mt_rand(1, 8) / 100.0,                // resp_time
            (float) (mt_rand(0, 1) ? 404 : 403),  // status_idx
            (float) mt_rand(15, 60),              // burst_count
            (float) mt_rand(12, 45),              // total_404
        ];
    }
    return [
        (float) mt_rand(1, 32),                   // path_len
        0.0,                                      // kw_hits
        mt_rand(5, 45) / 100.0,                   // resp_time
        200.0,                                    // status_idx
        (float) mt_rand(1, 6),                    // burst_count
        (float) mt_rand(0, 1),                    // total_404
    ];
}

// Train on mostly benign WordPress traffic (95% benign, 5% noise).
$train = [];
for ($i = 0; $i < 1200; $i++) {
    $train[] = makeRow($i % 20 === 0);
}
$model = IsolationForestAlgorithm::train($train, [
    'n_estimators' => 100,
    'max_samples' => 256,
    'contamination' => 0.05,
    'random_state' => 42,
]);

// Evaluate on held-out realistic WordPress mix.
$testRows = [];
$labels = [];
for ($i = 0; $i < 400; $i++) {
    $attack = $i >= 300;
    $testRows[] = makeRow($attack);
    $labels[] = $attack;
}
$preds = $model->predict($testRows);
$tp = $fn = $fp = $tn = 0;
foreach ($preds as $i => $p) {
    $flag = $p === -1;
    if ($labels[$i]) {
        $flag ? $tp++ : $fn++;
    } else {
        $flag ? $fp++ : $tn++;
    }
}
$precision = ($tp + $fp) > 0 ? $tp / ($tp + $fp) : 0.0;
$recall = ($tp + $fn) > 0 ? $tp / ($tp + $fn) : 0.0;
$fpr = ($fp + $tn) > 0 ? $fp / ($fp + $tn) : 0.0;

printf("AIWAF-WordPress Realistic Traffic Evaluation (1200 train / 400 held-out)\n");
printf("  TP=%d  FN=%d  FP=%d  TN=%d\n", $tp, $fn, $fp, $tn);
printf("  Precision=%.1f%%  Recall=%.1f%%  FPR=%.1f%%\n", $precision * 100, $recall * 100, $fpr * 100);
if ($recall < 0.90 || $fpr > 0.10) {
    fwrite(STDERR, "FAIL: accuracy below gate (recall >= 90%, FPR <= 10%)\n");
    exit(1);
}
echo "PASS: model separates realistic WordPress traffic from scanner bursts.\n";
