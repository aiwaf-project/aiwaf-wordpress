<?php
// Run only inside the disposable WordPress container.
if (PHP_SAPI !== 'cli' || !getenv('WORDPRESS_DB_HOST')) exit(1);
[$script, $aiwafUrl, $aiwafTask] = $argv;
$_SERVER['HTTP_HOST'] = parse_url($aiwafUrl, PHP_URL_HOST) . ':' . parse_url($aiwafUrl, PHP_URL_PORT);
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
if (str_starts_with($aiwafTask, 'network-')) {
    define('MULTISITE', true);
    define('SUBDOMAIN_INSTALL', false);
    define('DOMAIN_CURRENT_SITE', 'network.test');
    define('PATH_CURRENT_SITE', '/');
    define('SITE_ID_CURRENT_SITE', 1);
    define('BLOG_ID_CURRENT_SITE', 1);
    $_SERVER['HTTP_HOST'] = 'network.test';
    $_SERVER['REQUEST_URI'] = ($argv[3] ?? '1') === '1' ? '/' : '/second/';
}
if (str_starts_with($aiwafTask, 'subpath-')) {
    // A second WordPress whose files and URLs sit under /blog/.
    $_SERVER['REQUEST_URI'] = '/blog/';
}
if ($aiwafTask === 'install' || $aiwafTask === 'subpath-install') define('WP_INSTALLING', true);
require str_starts_with($aiwafTask, 'subpath-') ? '/var/www/html/blog/wp-load.php' : '/var/www/html/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
$plugin = 'aiwaf/aiwaf.php';
function check_result($value) {
    if (is_wp_error($value)) throw new RuntimeException($value->get_error_message());
    return $value;
}
switch ($aiwafTask) {
    case 'install':
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        wp_install('AIWAF Test', 'editor_test', 'admin@example.test', false, '', getenv('TEST_PASSWORD'));
        update_option('siteurl', $aiwafUrl);
        update_option('home', $aiwafUrl);
        update_option('permalink_structure', '/%postname%/');
        WP_Filesystem();
        check_result(unzip_file('/tmp/plugin.zip', WP_PLUGIN_DIR));
        wp_mkdir_p(WPMU_PLUGIN_DIR);
        file_put_contents(WPMU_PLUGIN_DIR . '/test-network.php', <<<'FIXTURE'
<?php
// Every PHP notice or warning raised by the plugin's files, including those hidden with @.
set_error_handler(static function ($level, $text, $file, $line) {
    if (str_contains($file, 'plugins/aiwaf/')) {
        file_put_contents('/tmp/aiwaf-warnings.log', "$text in $file:$line\n", FILE_APPEND);
    }
    return false;
});
// Docker bridge clients are private, so exercise the firewall on private addresses too.
add_filter('aiwaf_wp_config', static function ($settings) {
    $settings['exemptions'] = ['private_ips_exempted'=>false, 'localhost_exempted'=>false];
    return $settings;
});
// The tests serve the country database from this container instead of GitHub.
add_filter('aiwaf_geo_database_source', static function ($source) {
    return is_file('/tmp/geo-source.json') ? json_decode(file_get_contents('/tmp/geo-source.json'), true) : $source;
});
add_filter('http_request_host_is_external', static fn($external, $host) => $external || $host === 'localhost', 10, 2);
add_filter('pre_wp_mail', static function ($result, $message) {
    if (str_starts_with($message['subject'], '[AIWAF]')) {
        file_put_contents('/tmp/mail-test', $message['subject']."\n", FILE_APPEND);
    }
    return true;
}, 10, 2);
FIXTURE);
        // Nothing may be printed on activation.
        ob_start();
        check_result(activate_plugin($plugin));
        if (($printed = ob_get_clean()) !== '') throw new Exception('Activation printed: ' . $printed);
        break;
    case 'data-folder':
        $folders = glob(wp_upload_dir(null, false)['basedir'] . '/aiwaf-*');
        if (count($folders) !== 1 || basename($folders[0]) !== get_site_option('aiwaf_wp_data_folder')) throw new Exception('Expected one data folder: ' . implode(' ', $folders));
        echo basename($folders[0]);
        break;
    case 'imported':
        if ((get_option('aiwaf_wp_import')['result'] ?? '') !== 'copied') throw new Exception('Import not recorded');
        if (is_file(\AayushGauba\WordPress\privateDirectory() . '/legacy.txt')) throw new Exception('Imported twice');
        if (!is_file('/tmp/aiwaf-data/legacy.txt')) throw new Exception('Old folder changed');
        break;
    case 'setup':
        if (!is_plugin_active($plugin) || false === has_action('init', [\AiwafWpVendor\AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::class,'onInit'])) {
            throw new Exception('Inactive plugin');
        }
        global $wp_rewrite;
        $wp_rewrite->set_permalink_structure('/%postname%/');
        flush_rewrite_rules(true);
        $user = get_user_by('login', 'editor_test');
        $user->set_role('editor');
        $id = check_result(wp_insert_post(['post_title'=>'Fixture', 'post_status'=>'publish','post_author'=>$user->ID], true));
        echo $id;
        break;
    case 'administrator':
    case 'editor':
        get_user_by('login', 'editor_test')->set_role($aiwafTask);
        break;
    case 'convert':
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        require_once ABSPATH . 'wp-admin/includes/network.php';
        global $wpdb;
        foreach ($wpdb->tables("ms_global") as $table => $name) $wpdb->$table = $name;
        install_network();
        check_result(populate_network(1, 'network.test', 'admin@example.test', 'Test Network', '/', false));
        break;
    case 'network-activate':
        $id = check_result(wpmu_create_blog('network.test', '/second/', 'Second', 1, [], 1));
        check_result(activate_plugin($plugin, '', true));
        echo $id;
        break;
    case 'network-test':
        $id = get_current_blog_id();
        $dir = \AayushGauba\WordPress\privateDirectory();
        if ($id !== (int)$argv[3] || $dir !== \AayushGauba\WordPress\uploadsDataDirectory() . '/site-' . $id) throw new Exception('Wrong storage root');
        $store = \AiwafWpVendor\AIWAF\Core\StorageBackend::resolve(\AiwafWpVendor\AIWAF\Config::toRuntimeConfig());
        if ($id === 1) {
            $store->blockIp('203.0.113.102');
        } elseif ($store->isBlocked('203.0.113.102')) {
            throw new Exception('Cross-site block');
        }
        update_option('aiwaf_wp_settings', ['profile'=>'monitor','training'=>true]);
        if (!wp_next_scheduled('aiwaf_wp_training')) throw new Exception('No site event');
        break;
    case 'network-deactivate':
        deactivate_plugins($plugin, false, true);
        foreach (get_sites(['fields'=>'ids']) as $id) {
            switch_to_blog($id);
            if (wp_next_scheduled('aiwaf_wp_training')) throw new Exception('Site event left behind');
            restore_current_blog();
        }
        break;
    case 'retention':
        $dir = \AayushGauba\WordPress\privateDirectory();
        file_put_contents($dir . '/events.jsonl.2', 'expired');
        touch($dir . '/events.jsonl.2', time() - 20 * DAY_IN_SECONDS);
        file_put_contents($dir . '/events.jsonl', str_repeat(' ', 1048576));
        \AayushGauba\WordPress\rotateLogs($dir, 14);
        if (!file_exists($dir . '/events.jsonl.1') || file_exists($dir . '/events.jsonl.3')) throw new Exception('Rotation failed');
        break;
    case 'woo':
        WP_Filesystem();
        check_result(unzip_file('/tmp/woocommerce.zip', WP_PLUGIN_DIR));
        check_result(activate_plugin('woocommerce/woocommerce.php'));
        break;
    case 'product':
        if (!wp_next_scheduled('aiwaf_refresh_routes')) throw new Exception('No automatic refresh');
        do_action('aiwaf_refresh_routes');
        if (get_option('aiwaf_wp_route_error')) throw new Exception(get_option('aiwaf_wp_route_error'));
        $id = check_result(wp_create_user('customer_test', getenv('TEST_PASSWORD'), 'customer@example.test'));
        (new WP_User($id))->set_role('customer');
        update_option('woocommerce_bacs_settings', ['enabled'=>'yes','title'=>'Test transfer']);
        $product = new WC_Product_Simple();
        $product->set_name('AIWAF test item');
        $product->set_regular_price('12.50');
        $product->set_status('publish');
        $product->set_virtual(true);
        echo $product->save();
        break;
    case 'order':
        $order = wc_get_order((int)$argv[3]);
        if (!$order || !$order->get_customer_id() || $order->get_payment_method() !== 'bacs' || !$order->has_status('on-hold')) {
            throw new Exception('Order payment state wrong');
        }
        $hook = new WC_Webhook();
        $hook->set_name('Local test');
        $hook->set_topic('order.updated');
        $hook->set_delivery_url('https://example.com/aiwaf-test');
        $hook->set_secret('fixture');
        $manager = check_result(wp_create_user('manager_test', getenv('TEST_PASSWORD'), 'manager@example.test'));
        (new WP_User($manager))->set_role('shop_manager');
        $hook->set_user_id($manager);
        $hook->set_api_version('wp_api_v3');
        $hook->save();
        $received = false;
        add_filter('pre_http_request', static function ($pre, $args, $url) use (&$received, $order) {
            if ($url !== 'https://example.com/aiwaf-test') return $pre;
            $received = json_decode($args['body'], true)['id'] === $order->get_id()
                && !empty($args['headers']['X-WC-Webhook-Signature']);
            return ['headers'=>[], 'body'=>'ok', 'response'=>['code'=>200,'message'=>'OK'], 'cookies'=>[]];
        }, 10, 3);
        $order->payment_complete('local-test');
        $hook->deliver($order->get_id());
        if (!$received || !$order->is_paid()) throw new Exception('Payment or webhook missing');
        break;
    case 'security':
        $settings = get_option('aiwaf_wp_settings');
        $settings['alerts'] = true;
        update_option('aiwaf_wp_settings', $settings);
        $file = wp_tempnam('photo');
        file_put_contents($file, "\x7fELF".str_repeat('a', 128));
        foreach (['wp_handle_upload_prefilter','wp_handle_sideload_prefilter'] as $hook) {
            $result = apply_filters($hook, ['name'=>'photo.jpg','tmp_name'=>$file, 'error'=>0]);
            if (empty($result['error'])) throw new Exception('Executable accepted');
        }
        unlink($file);
        $account = get_user_by('login','editor_test');
        for ($i=0;$i<5;$i++) wp_authenticate('editor_test', 'wrong');
        $blocked = wp_authenticate($account->user_email, getenv('TEST_PASSWORD'));
        if (!is_wp_error($blocked) || $blocked->get_error_code() !== 'aiwaf_throttle') throw new Exception('Missing login cooldown');
        delete_transient(\AayushGauba\WordPress\loginKey('editor_test', \AiwafWpVendor\AIWAF\Utils::getClientIp()));
        if (is_wp_error(wp_authenticate('editor_test', getenv('TEST_PASSWORD')))) throw new Exception('Account still throttled');
        break;
    case 'routes':
        $policy = \AiwafWpVendor\AIWAF\Core\PathManifest::loadManifest(\AiwafWpVendor\AIWAF\Config::toRuntimeConfig()->get('manifest_path'));
        $entry = $policy['routes']['/wp-json/wp/v2/posts/{id}'] ?? [];
        if (!isset($entry['inputs']['title']) || empty($entry['inputs_types_by_method']['POST']['title'])) throw new Exception('Missing post schema');
        echo count($policy['routes']);
        break;
    case 'rates':
        $config = \AiwafWpVendor\AIWAF\Config::toRuntimeConfig();
        if ($config->get('rate_limiting.max_requests') !== 75 || $config->get('rate_limiting.window_seconds') !== 33
            || $config->get('rate_limiting.flood_threshold') !== 150) throw new Exception('Rate settings lost');
        break;
    case 'training':
        update_option('aiwaf_wp_settings', ['profile'=>'balanced','training'=>true]);
        if (wp_get_schedule('aiwaf_wp_training') !== 'daily') throw new Exception('Schedule missing');
        do_action('aiwaf_wp_training');
        echo get_option('aiwaf_wp_last_training');
        break;
    case 'strict':
        update_option('aiwaf_wp_settings', ['profile'=>'strict']);
        if (wp_next_scheduled('aiwaf_wp_training')) throw new Exception('Schedule still active');
        break;
    case 'post':
    case 'subpath-post':
        echo get_post_field('post_content', (int)$argv[3], 'raw');
        break;
    case 'subpath-install':
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        wp_install('AIWAF Blog', 'editor_test', 'admin@example.test', false, '', getenv('TEST_PASSWORD'));
        update_option('siteurl', $aiwafUrl . '/blog');
        update_option('home', $aiwafUrl . '/blog');
        update_option('permalink_structure', '');
        check_result(activate_plugin($plugin));
        update_option('aiwaf_wp_settings', ['profile'=>'balanced']);
        $user = get_user_by('login', 'editor_test');
        echo check_result(wp_insert_post(['post_title'=>'Blog fixture', 'post_status'=>'publish','post_author'=>$user->ID], true));
        break;
    case 'mail':
        $ns = 'AayushGauba\\WordPress\\';
        // The test mu-plugin captures [AIWAF] mail through pre_wp_mail, like a mail service plugin.
        if (($ns . 'mailTransport')()['kind'] !== 'api') throw new Exception('pre_wp_mail sender not detected');
        // Without it this container has no mail program and no SMTP plugin.
        remove_all_filters('pre_wp_mail');
        $none = ($ns . 'detectMailTransport')();
        if ($none['kind'] !== 'none' || $none['ok']) throw new Exception('Expected no transport: ' . json_encode($none));
        update_option('aiwaf_wp_settings', ['profile'=>'balanced', 'alerts'=>true, 'alert_cooldown_minutes'=>60]);
        $key = 'aiwaf_alert_' . substr(hash('sha256', 'Delivery test'), 0, 24);
        delete_transient($key);
        if (($ns . 'dispatchNotifications')('Delivery test', 'Undeliverable')['email']) throw new Exception('Mail claimed sent');
        $failed = get_option('aiwaf_wp_mail_failed');
        if (($failed['category'] ?? '') !== 'Delivery test') throw new Exception('Failure not recorded');
        $retry = (int) get_option('_transient_timeout_' . $key) - time();
        if ($retry < 1 || $retry > 300) throw new Exception('Retry window is ' . $retry . 's, not at most 300s');
        $admin = get_user_by('login', 'mail_admin') ?: get_user_by('id', check_result(wp_insert_user([
            'user_login'=>'mail_admin', 'user_pass'=>getenv('TEST_PASSWORD'), 'user_email'=>'mail@example.test', 'role'=>'administrator'])));
        wp_set_current_user($admin->ID);
        ob_start();
        ($ns . 'deliveryNotice')();
        if (!str_contains(ob_get_clean(), 'could not deliver the alert')) throw new Exception('No delivery notice');
        // An SMTP plugin configures PHPMailer through phpmailer_init; nothing listens on this port.
        add_action('phpmailer_init', static function ($mailer) { $mailer->isSMTP(); $mailer->Host = '127.0.0.1'; $mailer->Port = 2525; });
        $smtp = ($ns . 'detectMailTransport')();
        if ($smtp['kind'] !== 'smtp' || $smtp['detail'] !== 'SMTP via 127.0.0.1:2525') throw new Exception(json_encode($smtp));
        $check = ($ns . 'checkSmtpConnection')();
        if ($check['ok'] || !str_contains($check['message'], 'Could not connect')) throw new Exception(json_encode($check));
        // Delivered: the failure clears and the full cooldown starts.
        add_filter('pre_wp_mail', '__return_true');
        delete_transient($key);
        if (!($ns . 'dispatchNotifications')('Delivery test', 'Delivered')['email']) throw new Exception('Mail not sent');
        if (get_option('aiwaf_wp_mail_failed') !== []) throw new Exception('Failure not cleared');
        if ((int) get_option('_transient_timeout_' . $key) - time() < 3500) throw new Exception('Cooldown not started');
        echo 'ok';
        break;
    case 'default-folder':
        $name = get_option('aiwaf_wp_data_folder');
        if (!is_string($name) || !preg_match('/^aiwaf-[a-f0-9]{24}$/D', $name)) throw new Exception('No folder name saved');
        $folder = wp_upload_dir(null, false)['basedir'] . '/' . $name;
        if (\AayushGauba\WordPress\privateDirectory() !== realpath($folder)) throw new Exception('Data folder not under uploads');
        if ((fileperms($folder) & 0777) !== 0700) throw new Exception('Data folder not private');
        foreach (['.htaccess', 'web.config', 'index.php'] as $file) {
            if (!is_file("$folder/$file")) throw new Exception("Missing $file");
        }
        // Probe through Apache inside the container.
        add_filter('upload_dir', static fn($d) => ['baseurl' => 'http://localhost/wp-content/uploads'] + $d);
        delete_site_transient('aiwaf_data_folder_probe');
        if (\AayushGauba\WordPress\dataFolderWebReachable() !== false) throw new Exception('Deny rules not seen as working');
        rename("$folder/.htaccess", "$folder/.htaccess.off");
        delete_site_transient('aiwaf_data_folder_probe');
        $open = \AayushGauba\WordPress\dataFolderWebReachable();
        rename("$folder/.htaccess.off", "$folder/.htaccess");
        delete_site_transient('aiwaf_data_folder_probe');
        if ($open !== true) throw new Exception('Served folder not detected');
        echo $name;
        break;
    case 'network-uninstall':
        require_once ABSPATH . 'wp-admin/includes/file.php';
        set_transient('aiwaf_attack_hits', 1, 600);
        {
            // Named while this was a single site, so the name is in the main site's options.
            $name = get_blog_option(get_main_site_id(), 'aiwaf_wp_data_folder');
            $uploadsFolder = wp_upload_dir(null, false)['basedir'] . '/' . $name;
            if (!is_string($name) || !is_dir($uploadsFolder)) throw new Exception('Default folder missing before uninstall');
        }
        check_result(delete_plugins([$plugin]));
        if ($uploadsFolder !== null && (is_dir($uploadsFolder) || get_site_option('aiwaf_wp_data_folder'))) {
            throw new Exception('Default folder or its name left behind');
        }
        foreach (get_sites(['fields' => 'ids']) as $site) {
            switch_to_blog($site);
            global $wpdb;
            $left = $wpdb->get_col("SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '%aiwaf%'");
            restore_current_blog();
            if ($left) throw new Exception("Site $site kept " . implode(', ', $left));
        }
        // A folder once named with AIWAF_WP_DATA_DIR belongs to the administrator and stays.
        if (is_dir(WP_PLUGIN_DIR . '/aiwaf') || !is_dir('/tmp/aiwaf-data')) throw new Exception('Wrong files removed');
        break;
    case 'geo-enforce':
        $settings = (array) get_option('aiwaf_wp_settings', []);
        if (empty($settings['geo_enabled']) || $settings['geo_block'] !== ['US']) throw new Exception('Wizard did not save country rules');
        update_option('aiwaf_wp_settings', ['profile' => $argv[3]] + $settings);
        break;
    case 'login-user':
        if (!get_user_by('login', 'throttle_test')) {
            check_result(wp_insert_user(['user_login'=>'throttle_test', 'user_pass'=>getenv('TEST_PASSWORD'),
                'user_email'=>'throttle@example.test', 'role'=>'subscriber']));
        }
        break;
    case 'network-http':
        // Balanced on the second site, and Apache's subdirectory-network rewrite rules.
        update_option('aiwaf_wp_settings', ['profile'=>'balanced']);
        file_put_contents(ABSPATH . '.htaccess', <<<'RULES'
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteRule ^wp-admin$ wp-admin/ [R=301,L]
RewriteCond %{REQUEST_FILENAME} -f [OR]
RewriteCond %{REQUEST_FILENAME} -d
RewriteRule ^ - [L]
RewriteRule ^([_0-9a-zA-Z-]+/)?(wp-(content|admin|includes).*) $2 [L]
RewriteRule ^([_0-9a-zA-Z-]+/)?(.*\.php)$ $2 [L]
RewriteRule . index.php [L]
RULES);
        echo site_url('/');
        break;
    case 'deactivate':
        update_option('aiwaf_wp_settings', ['profile'=>'balanced','training'=>true]);
        deactivate_plugins($plugin);
        if (wp_next_scheduled('aiwaf_wp_training') || is_plugin_active($plugin)) throw new Exception('Deactivation failed');
        break;
}
