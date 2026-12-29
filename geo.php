<?php
namespace AayushGauba\WordPress;

defined('ABSPATH') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and updates it during requests with file locks and atomic renames. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

/**
 * The IPinfo Lite country database isn't in the plugin ZIP (about 43 MB). An administrator downloads it
 * once, from the setup wizard or Settings → AIWAF, to the private data folder in uploads. The source and its
 * SHA-256 are fixed at build time in geo-database.php; a download that doesn't match is discarded.
 */
const GEO_DATABASE_FILE = 'ipinfo_lite.mmdb';

/** @return array{url:string, sha256:string, size:int, version:string}|null */
function geoDatabaseSource(): ?array
{
    $source = is_file(__DIR__ . '/geo-database.php') ? include __DIR__ . '/geo-database.php' : null;
    $source = function_exists('apply_filters') ? apply_filters('aiwaf_geo_database_source', $source) : $source;
    if (!is_array($source) || !preg_match('/^[a-f0-9]{64}$/D', (string) ($source['sha256'] ?? ''))
        || !preg_match('~^https?://~i', (string) ($source['url'] ?? ''))) {
        return null;
    }
    return ['url' => (string) $source['url'], 'sha256' => (string) $source['sha256'],
            'size' => (int) ($source['size'] ?? 0), 'version' => (string) ($source['version'] ?? '')];
}

/** The folder for the database, inside the data folder: shared by every site of a network. */
function geoDatabaseDirectory(): ?string
{
    $dir = privateDirectory();
    if ($dir === null) {
        return null;
    }
    if (function_exists('is_multisite') && is_multisite()) {
        $dir = dirname($dir);
    }
    return $dir . '/geo';
}

/** Path of the downloaded database, or null when it isn't there. */
function geoDatabasePath(): ?string
{
    $dir = geoDatabaseDirectory();
    $path = $dir === null ? null : $dir . '/' . GEO_DATABASE_FILE;
    return $path !== null && is_file($path) && !is_link($path) ? $path : null;
}

/**
 * @return array{installed:bool, current:bool, size:int, date:string, sha256:string, available:bool}
 */
function geoDatabaseStatus(): array
{
    $path = geoDatabasePath();
    $meta = [];
    if ($path !== null && is_file($path . '.json')) {
        $meta = (array) json_decode((string) file_get_contents($path . '.json'), true);
    }
    $source = geoDatabaseSource();
    $sha = (string) ($meta['sha256'] ?? '');
    return [
        'installed' => $path !== null,
        // A file placed by hand has no record: it's used, but not called current.
        'current' => $path !== null && $source !== null && $sha === $source['sha256'],
        'size' => $path !== null ? (int) filesize($path) : 0,
        'date' => (string) ($meta['date'] ?? ''),
        'sha256' => $sha,
        'available' => $source !== null,
    ];
}

/**
 * Download, check and install the database. Sends one request to the fixed source.
 *
 * @return array{ok:bool, message:string}
 */
function downloadGeoDatabase(): array
{
    $source = geoDatabaseSource();
    $dir = geoDatabaseDirectory();
    if ($source === null) {
        return ['ok' => false, 'message' => __('This build of the plugin has no country database source.', 'aiwaf')];
    }
    if ($dir === null || (!is_dir($dir) && !@mkdir($dir, 0700, true)) || is_link($dir) || !is_writable($dir)) {
        return ['ok' => false, 'message' => __('The private data folder is not writable.', 'aiwaf')];
    }
    require_once ABSPATH . 'wp-admin/includes/file.php';
    if (function_exists('set_time_limit')) {
        @set_time_limit(300); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A 43 MB download an administrator started.
    }
    $tmp = download_url($source['url'], 300);
    if (is_wp_error($tmp)) {
        /* translators: %s: error message */
        return ['ok' => false, 'message' => sprintf(__('Download failed: %s', 'aiwaf'), $tmp->get_error_message())];
    }
    try {
        $size = (int) filesize($tmp);
        if (($source['size'] > 0 && $size !== $source['size']) || !hash_equals($source['sha256'], (string) hash_file('sha256', $tmp))) {
            return ['ok' => false, 'message' => __('The downloaded file did not match the expected checksum and was discarded.', 'aiwaf')];
        }
        $target = $dir . '/' . GEO_DATABASE_FILE;
        $staging = $target . '.part';
        if (!@copy($tmp, $staging) || !@chmod($staging, 0600) || !@rename($staging, $target)) {
            @unlink($staging);
            return ['ok' => false, 'message' => __('The database could not be saved in the private data folder.', 'aiwaf')];
        }
        file_put_contents($target . '.json', json_encode(['sha256' => $source['sha256'], 'size' => $size,
            'version' => $source['version'], 'date' => gmdate('Y-m-d H:i') . ' UTC']), LOCK_EX);
        /* translators: %s: size in megabytes */
        return ['ok' => true, 'message' => sprintf(__('Country database installed (%s MB).', 'aiwaf'), number_format($size / 1048576, 1))];
    } finally {
        @unlink($tmp);
    }
}

/** Remove the downloaded database. */
function deleteGeoDatabase(): void
{
    $dir = geoDatabaseDirectory();
    if ($dir !== null) {
        foreach ([GEO_DATABASE_FILE, GEO_DATABASE_FILE . '.json'] as $name) {
            if (is_file($dir . '/' . $name)) {
                wp_delete_file($dir . '/' . $name);
            }
        }
    }
}
