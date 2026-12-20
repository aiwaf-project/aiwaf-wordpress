<?php
/**
 * Runs when the plugin is deleted from Plugins (not on deactivation). Removes the plugin's options,
 * transients, scheduled events and its default private data folder on every site.
 *
 * To keep the data, add define('AIWAF_WP_KEEP_DATA', true); to wp-config.php before deleting.
 * A folder set with AIWAF_WP_DATA_DIR is the administrator's: it is left in place.
 */
defined('WP_UNINSTALL_PLUGIN') || exit;

// AIWAF keeps its runtime state (blocklists, counters, models, logs) in its own private data folder
// and removes it here with the same functions it was written with. WP_Filesystem may ask
// for credentials and has no locking, so this folder is managed with PHP's file functions.
// phpcs:disable WordPress.WP.AlternativeFunctions

if (defined('AIWAF_WP_KEEP_DATA') && AIWAF_WP_KEEP_DATA) {
    return;
}

function aiwaf_uninstall_site(): void
{
    global $wpdb;
    foreach (['aiwaf_wp_training', 'aiwaf_refresh_routes'] as $hook) {
        wp_clear_scheduled_hook($hook);
    }
    $like = static fn(string $prefix): string => $wpdb->esc_like($prefix) . '%';
    // No WordPress API deletes options by prefix; the query is prepared and runs once, at deletion.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
        $like('aiwaf_wp_'), $like('_transient_aiwaf_'), $like('_transient_timeout_aiwaf_')
    ));
    wp_cache_flush();
}

/** Delete a folder tree without following links. */
function aiwaf_uninstall_remove(string $path): void
{
    if (is_link($path) || is_file($path)) {
        @unlink($path);
        return;
    }
    if (!is_dir($path)) {
        return;
    }
    foreach (scandir($path) ?: [] as $name) {
        if ($name !== '.' && $name !== '..') {
            aiwaf_uninstall_remove($path . '/' . $name);
        }
    }
    @rmdir($path);
}

/** The default data folder under the main site's uploads, read before the options are deleted. */
function aiwaf_uninstall_uploads_folder(): ?string
{
    $name = get_site_option('aiwaf_wp_data_folder');
    if ((!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) && is_multisite()) {
        // A site converted to a network kept the name in the main site's own options.
        $name = get_blog_option(get_main_site_id(), 'aiwaf_wp_data_folder');
    }
    if (!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) {
        return null;
    }
    if (is_multisite()) {
        switch_to_blog(get_main_site_id());
    }
    $base = (string) (wp_upload_dir(null, false)['basedir'] ?? '');
    if (is_multisite()) {
        restore_current_blog();
    }
    return $base !== '' ? rtrim($base, '/') . '/' . $name : null;
}

function aiwaf_uninstall(): void
{
    $uploads_folder = aiwaf_uninstall_uploads_folder();
    if (is_multisite()) {
        foreach (get_sites(['fields' => 'ids', 'number' => 0]) as $site_id) {
            switch_to_blog((int) $site_id);
            aiwaf_uninstall_site();
            restore_current_blog();
        }
    } else {
        aiwaf_uninstall_site();
    }
    delete_site_option('aiwaf_wp_data_folder');
    // A folder set with AIWAF_WP_DATA_DIR belongs to the administrator and stays.
    if (defined('AIWAF_WP_DATA_DIR')) {
        return;
    }
    if ($uploads_folder !== null && is_dir($uploads_folder) && !is_link($uploads_folder)) {
        aiwaf_uninstall_remove($uploads_folder);
    }
    // The folder earlier builds used: beside the web root.
    $web = realpath(wp_unslash($_SERVER['DOCUMENT_ROOT'] ?? '') ?: ABSPATH) ?: realpath(ABSPATH); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Server-set path, only resolved with realpath() and compared; never output.
    if (is_string($web)) {
        $folder = dirname($web) . '/.aiwaf-' . substr(hash('sha256', ABSPATH), 0, 16);
        if (preg_match('~/\.aiwaf-[0-9a-f]{16}$~D', $folder) && is_dir($folder) && !is_link($folder)) {
            aiwaf_uninstall_remove($folder);
        }
    }
}

aiwaf_uninstall();
