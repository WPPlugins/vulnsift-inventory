<?php
/**
 * Uninstall handler for VulnSift Inventory.
 *
 * Removes stored plugin options and clears scheduled cron events when the plugin is deleted.
 *
 * @package VulnSift_Inventory
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

$vulnsift_inventory_options = [
    'vulnsift_inventory_token',
    'vulnsift_inventory_api',
    'vulnsift_inventory_last_report',
];

$vulnsift_inventory_cron_hook = 'vulnsift_inventory_hourly_report';

$vulnsift_inventory_cleanup_site = static function () use ($vulnsift_inventory_options, $vulnsift_inventory_cron_hook): void {
    foreach ($vulnsift_inventory_options as $vulnsift_inventory_option) {
        delete_option($vulnsift_inventory_option);
    }
    if (function_exists('wp_clear_scheduled_hook')) {
        wp_clear_scheduled_hook($vulnsift_inventory_cron_hook);
    }
};

if (is_multisite() && function_exists('get_sites')) {
    $vulnsift_inventory_site_ids = get_sites(['fields' => 'ids', 'number' => 0]);
    foreach ($vulnsift_inventory_site_ids as $vulnsift_inventory_site_id) {
        switch_to_blog((int) $vulnsift_inventory_site_id);
        $vulnsift_inventory_cleanup_site();
        restore_current_blog();
    }
} else {
    $vulnsift_inventory_cleanup_site();
}
