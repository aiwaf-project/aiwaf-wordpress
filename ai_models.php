<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

/**
 * List saved versioned AI models and their training metadata (newest first).
 *
 * @return array<int, array<string, mixed>>
 */
function modelHistory(string $dir): array
{
    $file = $dir . '/models/history.json';
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    if (!is_array($data)) {
        return [];
    }
    return array_values($data);
}

/**
 * Summarize threshold/confidence metadata from a saved IsolationForest JSON file.
 *
 * @return array{threshold:?float, contamination:?float, estimators:?int, samples:?int}
 */
function inspectModelConfidence(string $modelPath): array
{
    $empty = ['threshold' => null, 'contamination' => null, 'estimators' => null, 'samples' => null];
    if (!is_file($modelPath)) {
        return $empty;
    }
    $raw = @file_get_contents($modelPath);
    $decoded = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($decoded)) {
        return $empty;
    }
    $state = is_array($decoded['model_state'] ?? null) ? $decoded['model_state'] : $decoded;
    $threshold = $state['offset'] ?? ($decoded['threshold'] ?? ($state['threshold'] ?? null));
    $contamination = $state['contamination'] ?? null;
    $estimators = $state['nEstimators'] ?? ($state['n_estimators'] ?? null);
    $samples = $state['maxSamples'] ?? ($state['max_samples'] ?? null);
    return [
        'threshold' => is_numeric($threshold) ? (float) $threshold : null,
        'contamination' => is_numeric($contamination) ? (float) $contamination : null,
        'estimators' => is_numeric($estimators) ? (int) $estimators : null,
        'samples' => is_numeric($samples) ? (int) $samples : null,
    ];
}

/**
 * The model the engine uses, as a file to read. With file storage that's ModelStorage::path(),
 * which boot() fixes to the data folder. With database storage
 * (AIWAF_MODEL_STORAGE=db) the stored model is exported to a file in $dir. Null when there's none.
 */
function activeModelFile(string $dir): ?string
{
    $storage = \AIWAF\Core\ModelStorage::class;
    try {
        if ($storage::mode() === 'file') {
            $path = $storage::path();
            return is_file($path) ? $path : null;
        }
        $config = \AIWAF\Config::toRuntimeConfig();
        if (!$storage::exists($config)) {
            return null;
        }
        $forest = new \AIWAF\IsolationForest();
        $storage::load($forest, $config);
        $copy = $dir . '/models/stored-model.json';
        if (!is_dir(dirname($copy)) && !@mkdir(dirname($copy), 0700, true) && !is_dir(dirname($copy))) {
            return null;
        }
        if (@file_put_contents($copy, json_encode($forest->exportArtifact()), LOCK_EX) === false) {
            return null;
        }
        @chmod($copy, 0600);
        return $copy;
    } catch (\Throwable $e) {
        logError('[AIWAF] Model lookup failed: ' . $e->getMessage());
        return null;
    }
}

/**
 * Record a training run and snapshot the active model if present (retaining up to 10 versions).
 *
 * @param array<string, mixed> $telemetry
 * @return array<string, mixed>
 */
function snapshotTrainedModel(string $dir, string $status, array $telemetry = []): array
{
    $modelsDir = $dir . '/models';
    if (!is_dir($modelsDir) && !@mkdir($modelsDir, 0700, true) && !is_dir($modelsDir)) {
        return [];
    }
    $modelFile = activeModelFile($dir);
    $history = modelHistory($dir);
    $id = gmdate('Ymd-His') . '-' . bin2hex(random_bytes(2));
    $hasModel = $modelFile !== null;
    $sha = null;
    $confidence = ['threshold' => null, 'contamination' => null, 'estimators' => null, 'samples' => null];
    if ($hasModel) {
        $snapshot = $modelsDir . '/' . $id . '.json';
        if (@copy($modelFile, $snapshot)) {
            @chmod($snapshot, 0600);
            $sha = hash_file('sha256', $snapshot) ?: null;
            $confidence = inspectModelConfidence($snapshot);
            foreach ($history as &$existing) {
                $existing['active'] = false;
            }
            unset($existing);
        } else {
            $hasModel = false;
        }
    }
    $entry = [
        'id' => $id,
        'created_at' => gmdate('Y-m-d H:i:s') . ' UTC',
        'status' => $status,
        'lines' => (int) ($telemetry['lines_total'] ?? ($telemetry['parsed_rows'] ?? 0)),
        'anomalies' => (int) ($telemetry['anomalous_ips'] ?? 0),
        'has_snapshot' => $hasModel,
        'sha256' => $sha,
        'active' => $hasModel,
        'threshold' => $confidence['threshold'],
        'contamination' => $confidence['contamination'],
        'estimators' => $confidence['estimators'],
    ];
    array_unshift($history, $entry);

    // Keep up to 10 snapshots and 30 history entries.
    $snapshotsKept = 0;
    $trimmed = [];
    foreach ($history as $item) {
        if (!empty($item['has_snapshot'])) {
            $snapshotsKept++;
            if ($snapshotsKept > 10) {
                @unlink($modelsDir . '/' . basename((string) $item['id']) . '.json');
                $item['has_snapshot'] = false;
                $item['active'] = false;
            }
        }
        $trimmed[] = $item;
        if (count($trimmed) >= 30) {
            break;
        }
    }
    $tmp = $modelsDir . '/history.json.' . bin2hex(random_bytes(4));
    if (@file_put_contents($tmp, json_encode($trimmed, JSON_PRETTY_PRINT), LOCK_EX) !== false) {
        @chmod($tmp, 0600);
        @rename($tmp, $modelsDir . '/history.json');
    }
    return $entry;
}

function rollbackModel(string $dir, string $id): bool
{
    if (preg_match('/^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$/', $id) !== 1) {
        return false;
    }
    $modelsDir = $dir . '/models';
    $snapshot = $modelsDir . '/' . $id . '.json';
    if (!is_file($snapshot) || is_link($snapshot)) {
        return false;
    }
    // Restore where the engine reads the model: its model file, or the database.
    try {
        $storage = \AIWAF\Core\ModelStorage::class;
        if ($storage::mode() === 'db') {
            $artifact = json_decode((string) file_get_contents($snapshot), true, 512, JSON_THROW_ON_ERROR);
            $forest = new \AIWAF\IsolationForest();
            $forest->importArtifact(is_array($artifact) ? $artifact : []);
            $storage::save($forest, \AIWAF\Config::toRuntimeConfig());
        } else {
            // The plugin fixes this path to its data folder; never write a model anywhere else.
            $target = $storage::path();
            $folder = realpath(dirname($target));
            if ($folder === false || !str_starts_with($folder . '/', realpath($dir) . '/')) {
                return false;
            }
            $tmp = $target . '.' . bin2hex(random_bytes(6));
            if (!@copy($snapshot, $tmp)) {
                return false;
            }
            @chmod($tmp, 0600);
            if (!@rename($tmp, $target)) {
                @unlink($tmp);
                return false;
            }
        }
    } catch (\Throwable $e) {
        logError('[AIWAF] Model rollback failed: ' . $e->getMessage());
        return false;
    }
    $history = modelHistory($dir);
    foreach ($history as &$item) {
        $item['active'] = ($item['id'] ?? '') === $id;
    }
    unset($item);
    $htmp = $modelsDir . '/history.json.' . bin2hex(random_bytes(4));
    if (@file_put_contents($htmp, json_encode($history, JSON_PRETTY_PRINT), LOCK_EX) !== false) {
        @chmod($htmp, 0600);
        @rename($htmp, $modelsDir . '/history.json');
    }
    if (class_exists(\AIWAF\Core\ModelCache::class)) {
        \AIWAF\Core\ModelCache::reset();
    }
    return true;
}
