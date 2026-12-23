=== VulnSift Inventory ===
Contributors: opshelp
Tags: security, vulnerability, cve, monitoring, inventory
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Read-only inventory reporter for VulnSift CVE monitoring. Reports WordPress core, plugins, mu-plugins, drop-ins, themes and PHP versions.

== Description ==

VulnSift Inventory is a lightweight, read-only WordPress inventory reporter for [VulnSift](https://vulnsift.com/) CVE monitoring and triage.

It is built for managed and shared WordPress hosting without SSH access, and also reconciles automatically into one server record if the same host already runs the VulnSift Linux inventory script.

= What it reports =

* WordPress core version and multisite status
* Installed regular plugins, must-use plugins (`mu-plugins`), and drop-ins (slug, version, active and network-active status)
* Installed themes (slug, version, active status)
* PHP version
* Site URL (`home_url()`), server host name (`gethostname()`), and WordPress installation path (`ABSPATH`)

= What it never reads or sends =

* Never reads or sends posts, pages, comments, users, roles, passwords, cookies, visitor data, orders, `wp-config.php` secrets, or database contents.
* Makes no changes to your WordPress files, themes, or plugins.
* You can inspect the exact JSON document before sending from **Settings -> VulnSift** or with `wp vulnsift print`.

= Features =

* Hourly reporting via WP-Cron, plus a debounced report shortly after WordPress updates or plugin/theme activation changes
* Works as a standard WordPress plugin or a single-file must-use plugin (`wp-content/mu-plugins/vulnsift-inventory.php`)
* Supports defining `VULNSIFT_TOKEN` (and optionally `VULNSIFT_API`) in `wp-config.php` for immutable or agency-managed deployments
* WP-CLI support: `wp vulnsift report` and `wp vulnsift print`
* Clean cron removal on deactivation and full option cleanup on uninstall

= External services =

This plugin connects to the external [VulnSift](https://vulnsift.com/) service to match your site's software versions against published vulnerability advisories and notify your VulnSift organisation.

* **Service endpoint:** `https://app.vulnsift.com/api/v1/sources/wordpress` (or a custom HTTPS endpoint if explicitly configured via `VULNSIFT_API` or **Settings -> VulnSift**).
* **When data is sent:** When activated with a configured key, hourly via WP-Cron, shortly after core/plugin/theme updates or activation changes, or when manually triggered via **Settings -> VulnSift** ("Send report now") or `wp vulnsift report`. No requests are sent until a VulnSift key is configured.
* **What data is sent:** A JSON inventory payload containing the schema and plugin version, site URL, server host name, WordPress installation path (`ABSPATH`), multisite flag, PHP version, WordPress core version, and installed plugin, mu-plugin, drop-in, and theme slugs, versions, and active status, authenticated with your organisation's VulnSift Bearer key. No visitor data, personal data, posts, users, credentials, or database contents are transmitted.
* **Terms of Service:** https://vulnsift.com/terms.html
* **Privacy Policy:** https://vulnsift.com/privacy.html

== Installation ==

1. Install and activate **VulnSift Inventory** through the WordPress **Plugins** screen (or upload the plugin ZIP via **Plugins -> Add New -> Upload Plugin**). Alternatively, drop the single PHP file into `wp-content/mu-plugins/vulnsift-inventory.php`.
2. Copy your organisation's server key from your VulnSift dashboard.
3. Paste the key under **Settings -> VulnSift** and click **Save settings** (or add `define('VULNSIFT_TOKEN', 'vs_...');` to `wp-config.php`).
4. Optionally click **Preview what is sent** to verify the JSON payload, or **Send report now** to run an immediate report.

== Frequently Asked Questions ==

= Does this plugin require a VulnSift account? =

Yes. You need a VulnSift organisation key to send inventory reports. VulnSift includes a 14-day free trial and a forever Free plan (up to 3 sites/servers) with no card required at https://vulnsift.com/.

= Can I inspect what is sent before connecting? =

Yes. Open **Settings -> VulnSift** and expand **Preview what is sent**, or run `wp vulnsift print` via WP-CLI. Nothing is sent until you configure a VulnSift key.

= Can I configure the key in wp-config.php? =

Yes. Define `VULNSIFT_TOKEN` (and optionally `VULNSIFT_API`) in `wp-config.php`. When `VULNSIFT_TOKEN` is defined as a constant, the key input in **Settings -> VulnSift** is locked and the token is not stored in the WordPress database.

= What happens when I deactivate or delete the plugin? =

Deactivating the plugin immediately clears the scheduled `vulnsift_inventory_hourly_report` WP-Cron event. Deleting the plugin removes all `vulnsift_inventory_*` options from the WordPress database.

== Screenshots ==

1. Simple read-only settings under Settings -> VulnSift with instant last-report confirmation and wp-config.php constant support.
2. Preview the exact wordpress-v1 JSON payload before anything leaves your site (also available via WP-CLI: wp vulnsift print).
3. Action-grouped CVE triage in VulnSift combining Wordfence Intelligence, PHP/OS distro backports, CISA KEV signals and AI second-look review.

== Changelog ==

= 1.0.3 =
* Disabled HTTP redirects on outbound inventory POST requests so Bearer tokens are never forwarded across redirects.
* Restricted automatic WP-Cron schedule checks on `init` to admin and cron requests instead of front-end page loads.
* Added a checkbox under **Settings -> VulnSift** to clear a stored key and unschedule hourly reports.
* Automatically extracts the bare key when a full `define('VULNSIFT_TOKEN', '...')` snippet is pasted into the settings form, and surfaces validation errors via short-lived admin notices.
* Guarded `wp_json_encode()` failure before sending reports.

= 1.0.2 =
* Hardened for WordPress.org Plugin Check compliance: switched license to GPLv2 or later and added `Text Domain: vulnsift-inventory`.
* Added `register_deactivation_hook` to clear the scheduled `vulnsift_inventory_hourly_report` cron event on deactivation.
* Sanitized settings POST inputs with `sanitize_text_field(wp_unslash(...))` and `esc_url_raw(wp_unslash(...))`.
* Replaced inline `<pre>` styles on the settings page with an enqueued admin style via `wp_add_inline_style()`.
* Added `uninstall.php` to clean up all `vulnsift_inventory_*` options and scheduled events when deleted.

= 1.0.1 =
* Added must-use plugins (`mu-plugins`) and drop-ins to the reported inventory payload.

= 1.0.0 =
* Initial release of VulnSift Inventory.

== Upgrade Notice ==

= 1.0.3 =
Security and UX hardening: disables HTTP redirects on outbound report requests, avoids front-end cron checks, and adds a clear-key option plus improved settings validation notices.

= 1.0.2 =
WordPress.org Plugin Check hardening: adds deactivation cron cleanup, stricter settings input sanitization, enqueued admin CSS, and clean uninstall support.
