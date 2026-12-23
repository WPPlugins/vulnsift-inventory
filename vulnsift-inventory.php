<?php
/**
 * Plugin Name:       VulnSift Inventory
 * Plugin URI:        https://vulnsift.com/cpanel-wordpress-cve-alerts.html
 * Description:       Read-only inventory reporter for VulnSift CVE monitoring. Reports WordPress core, plugins, mu-plugins, drop-ins, themes, and PHP version.
 * Version:           1.0.3
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            VulnSift
 * Author URI:        https://vulnsift.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       vulnsift-inventory
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('VULNSIFT_WP_PLUGIN_VERSION')) {
    define('VULNSIFT_WP_PLUGIN_VERSION', 2);
}

if (!defined('VULNSIFT_WP_DEFAULT_API')) {
    define('VULNSIFT_WP_DEFAULT_API', 'https://app.vulnsift.com');
}

if (!class_exists('VulnSift_WP_Inventory')) {
    final class VulnSift_WP_Inventory
    {
        const VERSION          = '1.0.3';
        const CRON_HOOK        = 'vulnsift_inventory_hourly_report';
        const OPTION_TOKEN     = 'vulnsift_inventory_token';
        const OPTION_API       = 'vulnsift_inventory_api';
        const OPTION_LAST      = 'vulnsift_inventory_last_report';
        const SELF_SLUG        = 'vulnsift-inventory';
        const DEBOUNCE_SECONDS = 60;

        public static function boot(): void
        {
            add_action(self::CRON_HOOK, [__CLASS__, 'send_report']);
            add_action('init', [__CLASS__, 'ensure_scheduled']);

            // Schedule a prompt report shortly after updates or plugin/theme state changes.
            add_action('upgrader_process_complete', [__CLASS__, 'schedule_soon'], 20, 0);
            add_action('activated_plugin', [__CLASS__, 'schedule_soon'], 20, 0);
            add_action('deactivated_plugin', [__CLASS__, 'schedule_soon'], 20, 0);
            add_action('switch_theme', [__CLASS__, 'schedule_soon'], 20, 0);

            if (function_exists('register_activation_hook')) {
                register_activation_hook(__FILE__, [__CLASS__, 'on_activate']);
            }
            if (function_exists('register_deactivation_hook')) {
                register_deactivation_hook(__FILE__, [__CLASS__, 'on_deactivate']);
            }

            if (is_admin()) {
                add_action('admin_menu', [__CLASS__, 'register_settings_page']);
                add_action('admin_enqueue_scripts', [__CLASS__, 'enqueue_admin_styles']);
                add_action('admin_post_vulnsift_save_settings', [__CLASS__, 'handle_save_settings']);
                add_action('admin_post_vulnsift_send_now', [__CLASS__, 'handle_send_now']);
            }

            if (defined('WP_CLI') && WP_CLI && class_exists('WP_CLI')) {
                WP_CLI::add_command('vulnsift', [__CLASS__, 'cli_dispatch']);
            }
        }

        public static function token(): string
        {
            if (defined('VULNSIFT_TOKEN') && is_string(VULNSIFT_TOKEN) && trim(VULNSIFT_TOKEN) !== '') {
                return trim(VULNSIFT_TOKEN);
            }
            $opt = get_option(self::OPTION_TOKEN, '');
            return is_string($opt) ? trim($opt) : '';
        }

        public static function token_from_constant(): bool
        {
            return defined('VULNSIFT_TOKEN') && is_string(VULNSIFT_TOKEN) && trim(VULNSIFT_TOKEN) !== '';
        }

        public static function api_url(): string
        {
            $raw = VULNSIFT_WP_DEFAULT_API;
            if (defined('VULNSIFT_API') && is_string(VULNSIFT_API) && trim(VULNSIFT_API) !== '') {
                $raw = trim(VULNSIFT_API);
            } else {
                $opt = get_option(self::OPTION_API, '');
                if (is_string($opt) && trim($opt) !== '') {
                    $raw = trim($opt);
                }
            }
            return rtrim($raw, '/');
        }

        public static function is_allowed_api_url(string $url): bool
        {
            if (strpos($url, 'https://') === 0) {
                return true;
            }
            return (bool) preg_match('#^http://(localhost|127\.0\.0\.1)(:\d+)?(/|$)#', $url);
        }

        public static function on_activate(): void
        {
            self::ensure_scheduled(true);
            if (self::token() !== '') {
                self::send_report();
            }
        }

        public static function on_deactivate(): void
        {
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
        }

        public static function ensure_scheduled(bool $force = false): void
        {
            if (!$force && !is_admin() && !(defined('DOING_CRON') && DOING_CRON)) {
                return;
            }
            if (self::token() === '') {
                return;
            }
            if (!wp_next_scheduled(self::CRON_HOOK)) {
                $delay = get_option(self::OPTION_LAST, null) === null ? 10 : 120;
                wp_schedule_event(time() + $delay, 'hourly', self::CRON_HOOK);
            }
        }

        public static function schedule_soon(): void
        {
            if (self::token() === '') {
                return;
            }
            $next = wp_next_scheduled(self::CRON_HOOK);
            $soon = time() + self::DEBOUNCE_SECONDS;
            if (!$next || $next > $soon + 30) {
                wp_schedule_single_event($soon, self::CRON_HOOK);
            }
        }

        private static function slug_from_file(string $file): string
        {
            $file = str_replace('\\', '/', $file);
            if (strpos($file, '/') !== false) {
                $slug = explode('/', $file, 2)[0];
            } else {
                $slug = preg_replace('/\.php$/i', '', $file);
            }
            $slug = trim((string) $slug);
            if ($slug === '' || preg_match('/[^A-Za-z0-9._-]/', $slug)) {
                return '';
            }
            return $slug;
        }

        public static function collect_payload(): array
        {
            if (!function_exists('get_plugins') && defined('ABSPATH')) {
                $plugin_inc = ABSPATH . 'wp-admin/includes/plugin.php';
                if (is_readable($plugin_inc)) {
                    require_once $plugin_inc;
                }
            }

            global $wp_version;
            $core_version = isset($wp_version) && is_string($wp_version) ? trim($wp_version) : '';

            $active_plugins = get_option('active_plugins', []);
            if (!is_array($active_plugins)) {
                $active_plugins = [];
            }
            $active_map = array_fill_keys($active_plugins, true);

            $network_map = [];
            if (is_multisite()) {
                $net = get_site_option('active_sitewide_plugins', []);
                if (is_array($net)) {
                    $network_map = $net;
                }
            }

            $plugins = [];
            $seen_slugs = [];

            if (function_exists('get_plugins')) {
                foreach (get_plugins() as $file => $meta) {
                    $slug = self::slug_from_file((string) $file);
                    if ($slug === '' || $slug === self::SELF_SLUG || isset($seen_slugs['plugin:' . $slug])) {
                        continue;
                    }
                    $seen_slugs['plugin:' . $slug] = true;
                    $net_active = isset($network_map[$file]);
                    $plugins[] = [
                        'slug'           => $slug,
                        'version'        => isset($meta['Version']) ? trim((string) $meta['Version']) : '',
                        'active'         => isset($active_map[$file]) || $net_active,
                        'network_active' => $net_active,
                        'type'           => 'plugin',
                    ];
                }
            }

            if (function_exists('get_mu_plugins')) {
                foreach (get_mu_plugins() as $file => $meta) {
                    $slug = self::slug_from_file((string) $file);
                    if ($slug === '' || $slug === self::SELF_SLUG || $slug === 'vulnsift-wp' || isset($seen_slugs['mu:' . $slug])) {
                        continue;
                    }
                    $seen_slugs['mu:' . $slug] = true;
                    $plugins[] = [
                        'slug'           => $slug,
                        'version'        => isset($meta['Version']) ? trim((string) $meta['Version']) : '',
                        'active'         => true,
                        'network_active' => is_multisite(),
                        'type'           => 'mu-plugin',
                    ];
                }
            }

            if (function_exists('get_dropins')) {
                foreach (get_dropins() as $file => $meta) {
                    $slug = self::slug_from_file((string) $file);
                    if ($slug === '' || isset($seen_slugs['dropin:' . $slug])) {
                        continue;
                    }
                    $seen_slugs['dropin:' . $slug] = true;
                    $plugins[] = [
                        'slug'           => $slug,
                        'version'        => isset($meta['Version']) ? trim((string) $meta['Version']) : '',
                        'active'         => true,
                        'network_active' => is_multisite(),
                        'type'           => 'dropin',
                    ];
                }
            }

            $themes = [];
            if (function_exists('wp_get_themes')) {
                $stylesheet = function_exists('get_stylesheet') ? (string) get_stylesheet() : '';
                $template   = function_exists('get_template') ? (string) get_template() : '';
                foreach (wp_get_themes() as $slug => $theme) {
                    $slug = trim((string) $slug);
                    if ($slug === '' || preg_match('/[^A-Za-z0-9._-]/', $slug)) {
                        continue;
                    }
                    $ver = is_object($theme) && method_exists($theme, 'get') ? trim((string) $theme->get('Version')) : '';
                    $themes[] = [
                        'slug'    => $slug,
                        'version' => $ver,
                        'active'  => ($slug === $stylesheet || $slug === $template),
                    ];
                }
            }

            $host = function_exists('gethostname') ? gethostname() : '';
            $php_ver = defined('PHP_MAJOR_VERSION')
                ? (PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION)
                : PHP_VERSION;

            return [
                'schema'            => 'wordpress-v1',
                'plugin_version'    => VULNSIFT_WP_PLUGIN_VERSION,
                'site_url'          => function_exists('home_url') ? (string) home_url() : '',
                'host'              => is_string($host) ? trim($host) : '',
                'abspath'           => rtrim(str_replace('\\', '/', ABSPATH), '/'),
                'multisite'         => function_exists('is_multisite') ? (bool) is_multisite() : false,
                'php_version'       => $php_ver,
                'wordpress_version' => $core_version,
                'plugins'           => $plugins,
                'themes'            => $themes,
            ];
        }

        public static function send_report(): array
        {
            $token = self::token();
            if ($token === '') {
                return ['ok' => false, 'message' => 'No VulnSift token configured.'];
            }
            $api = self::api_url();
            if (!self::is_allowed_api_url($api)) {
                return ['ok' => false, 'message' => 'Refusing non-HTTPS VulnSift API URL.'];
            }

            $payload = self::collect_payload();
            $encoded = wp_json_encode($payload);
            if (!is_string($encoded) || $encoded === '') {
                $result = [
                    'ok'      => false,
                    'at'      => gmdate('c'),
                    'message' => 'Could not encode inventory payload as JSON.',
                ];
                update_option(self::OPTION_LAST, $result, false);
                return $result;
            }
            $endpoint = $api . '/api/v1/sources/wordpress';
            $response = wp_remote_post($endpoint, [
                'timeout'     => 20,
                'redirection' => 0,
                'headers'     => [
                    'Authorization' => 'Bearer ' . $token,
                    'Content-Type'  => 'application/json',
                    'User-Agent'    => 'VulnSift-WP/' . VULNSIFT_WP_PLUGIN_VERSION,
                ],
                'body' => $encoded,
            ]);

            if (is_wp_error($response)) {
                $result = [
                    'ok'      => false,
                    'at'      => gmdate('c'),
                    'message' => $response->get_error_message(),
                ];
            } else {
                $code = (int) wp_remote_retrieve_response_code($response);
                $body = json_decode((string) wp_remote_retrieve_body($response), true);
                $summary = is_array($body) && isset($body['summary']) ? (string) $body['summary'] : '';
                $detail  = is_array($body) && isset($body['detail']) ? (string) $body['detail'] : '';
                $result = [
                    'ok'      => $code >= 200 && $code < 300,
                    'status'  => $code,
                    'at'      => gmdate('c'),
                    'message' => $summary !== '' ? $summary : ($detail !== '' ? $detail : 'HTTP ' . $code),
                ];
            }

            update_option(self::OPTION_LAST, $result, false);
            return $result;
        }

        public static function register_settings_page(): void
        {
            add_options_page(
                'VulnSift',
                'VulnSift',
                'manage_options',
                'vulnsift-inventory',
                [__CLASS__, 'render_settings_page']
            );
        }

        public static function enqueue_admin_styles(string $hook_suffix): void
        {
            if ($hook_suffix !== 'settings_page_vulnsift-inventory') {
                return;
            }
            wp_register_style('vulnsift-inventory-admin', false, [], self::VERSION);
            wp_enqueue_style('vulnsift-inventory-admin');
            wp_add_inline_style(
                'vulnsift-inventory-admin',
                '.vulnsift-inventory-preview{background:#f6f7f7;padding:12px;overflow:auto;max-height:420px;}'
            );
        }

        public static function handle_save_settings(): void
        {
            if (!current_user_can('manage_options')) {
                wp_die(esc_html__('Forbidden', 'vulnsift-inventory'), '', ['response' => 403]);
            }
            check_admin_referer('vulnsift_save_settings');

            $error = '';
            if (!self::token_from_constant()) {
                if (!empty($_POST['vulnsift_clear_token'])) {
                    delete_option(self::OPTION_TOKEN);
                    if (function_exists('wp_clear_scheduled_hook')) {
                        wp_clear_scheduled_hook(self::CRON_HOOK);
                    }
                } elseif (isset($_POST['vulnsift_token']) && is_string($_POST['vulnsift_token'])) {
                    $raw_token = trim(sanitize_text_field(wp_unslash($_POST['vulnsift_token'])));
                    // If a user pastes the full wp-config.php define() snippet, extract the bare key.
                    if ($raw_token !== '' && preg_match("/define\\s*\\(\\s*['\"]VULNSIFT_TOKEN['\"]\\s*,\\s*['\"]([A-Za-z0-9_-]+)['\"]\\s*\\)/", $raw_token, $m)) {
                        $raw_token = $m[1];
                    }
                    if ($raw_token !== '') {
                        if (preg_match('/^[A-Za-z0-9_-]+$/', $raw_token)) {
                            update_option(self::OPTION_TOKEN, $raw_token, false);
                        } else {
                            $error = 'invalid_token';
                        }
                    }
                }
            }
            if (!defined('VULNSIFT_API') && isset($_POST['vulnsift_api']) && is_string($_POST['vulnsift_api'])) {
                $api = rtrim(esc_url_raw(wp_unslash($_POST['vulnsift_api'])), '/');
                if ($api === '' || self::is_allowed_api_url($api)) {
                    update_option(self::OPTION_API, $api, false);
                } elseif ($error === '') {
                    $error = 'invalid_api';
                }
            }
            self::ensure_scheduled(true);
            if ($error === '' && self::token() !== '') {
                self::send_report();
            }
            $user_id    = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
            $notice_key = 'vulnsift_inventory_error_' . $user_id;
            if ($error !== '') {
                set_transient($notice_key, $error, 60);
            } else {
                delete_transient($notice_key);
            }
            wp_safe_redirect(add_query_arg(['page' => 'vulnsift-inventory', 'saved' => '1'], admin_url('options-general.php')));
            exit;
        }

        public static function handle_send_now(): void
        {
            if (!current_user_can('manage_options')) {
                wp_die(esc_html__('Forbidden', 'vulnsift-inventory'), '', ['response' => 403]);
            }
            check_admin_referer('vulnsift_send_now');
            self::send_report();
            wp_safe_redirect(add_query_arg(['page' => 'vulnsift-inventory', 'sent' => '1'], admin_url('options-general.php')));
            exit;
        }

        public static function render_settings_page(): void
        {
            if (!current_user_can('manage_options')) {
                return;
            }
            $has_token  = self::token() !== '';
            $locked     = self::token_from_constant();
            $last       = get_option(self::OPTION_LAST, null);
            $user_id    = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
            $notice_key = 'vulnsift_inventory_error_' . $user_id;
            $raw_error  = get_transient($notice_key);
            $error_key  = '';
            if (is_string($raw_error) && $raw_error !== '') {
                $error_key = sanitize_key($raw_error);
                delete_transient($notice_key);
            }
            $payload    = wp_json_encode(self::collect_payload(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            ?>
            <div class="wrap">
                <h1>VulnSift Inventory</h1>
                <p>Read-only reporter. Sends only WordPress core, plugin, mu-plugin, drop-in, theme, and PHP versions — never posts, users, passwords, or database contents.</p>
                <?php if ($error_key === 'invalid_token') : ?>
                    <div class="notice notice-error">
                        <p><strong>Could not save VulnSift key:</strong> paste the key from VulnSift (starting with <code>vs_</code>) without extra spaces or symbols.</p>
                    </div>
                <?php elseif ($error_key === 'invalid_api') : ?>
                    <div class="notice notice-error">
                        <p><strong>Could not save API URL:</strong> the VulnSift API URL must start with <code>https://</code>.</p>
                    </div>
                <?php endif; ?>
                <?php if (is_array($last)) : ?>
                    <div class="notice <?php echo esc_attr(!empty($last['ok']) ? 'notice-success' : 'notice-error'); ?>">
                        <p><strong>Last report (<?php echo esc_html((string) ($last['at'] ?? '')); ?>):</strong> <?php echo esc_html((string) ($last['message'] ?? '')); ?></p>
                    </div>
                <?php endif; ?>

                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <?php wp_nonce_field('vulnsift_save_settings'); ?>
                    <input type="hidden" name="action" value="vulnsift_save_settings" />
                    <table class="form-table" role="presentation">
                        <tr>
                            <th scope="row"><label for="vulnsift_token">VulnSift key</label></th>
                            <td>
                                <?php if ($locked) : ?>
                                    <code>Configured via VULNSIFT_TOKEN in wp-config.php</code>
                                <?php else : ?>
                                    <input name="vulnsift_token" id="vulnsift_token" type="password" class="regular-text" autocomplete="off" placeholder="<?php echo esc_attr($has_token ? 'Saved (enter a new key to replace)' : 'vs_...'); ?>" />
                                    <?php if ($has_token) : ?>
                                        <p class="description"><label><input type="checkbox" name="vulnsift_clear_token" value="1" /> Clear stored key and stop scheduled reports</label></p>
                                    <?php endif; ?>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="vulnsift_api">API URL</label></th>
                            <td>
                                <input name="vulnsift_api" id="vulnsift_api" type="url" class="regular-text" value="<?php echo esc_attr(self::api_url()); ?>" <?php disabled(defined('VULNSIFT_API')); ?> />
                            </td>
                        </tr>
                    </table>
                    <?php submit_button('Save settings'); ?>
                </form>

                <?php if ($has_token) : ?>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <?php wp_nonce_field('vulnsift_send_now'); ?>
                        <input type="hidden" name="action" value="vulnsift_send_now" />
                        <?php submit_button('Send report now', 'secondary'); ?>
                    </form>
                <?php endif; ?>

                <details>
                    <summary><strong>Preview what is sent</strong></summary>
                    <pre class="code vulnsift-inventory-preview"><?php echo esc_html((string) $payload); ?></pre>
                </details>
            </div>
            <?php
        }

        public static function cli_dispatch(array $args): void
        {
            $sub = $args[0] ?? 'report';
            if ($sub === 'print') {
                WP_CLI::line((string) wp_json_encode(self::collect_payload(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
                return;
            }
            $result = self::send_report();
            if (!empty($result['ok'])) {
                WP_CLI::success((string) ($result['message'] ?? 'Sent.'));
            } else {
                WP_CLI::error((string) ($result['message'] ?? 'Failed to send report.'));
            }
        }
    }

    VulnSift_WP_Inventory::boot();
}
