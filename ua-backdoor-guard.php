<?php
/**
 * Plugin Name: UA Backdoor Guard
 * Plugin URI: https://uaserver.pp.ua/ua-backdoor-guard/
 * Description: Hardened security scanner, WAF firewall, visual self-test, GitHub updater, and Super Admin alerting for WordPress.
 * Version: 3.5.0
 * Author: UAServer
 * Author URI: https://uaserver.pp.ua
 * License: GPL-2.0-or-later
 * Text Domain: ua-backdoor-guard
 * Requires at least: 5.8
 * Requires PHP: 7.4
 */

defined('ABSPATH') || exit;

define('UABG_VERSION', '3.5.0');
define('UABG_FILE', __FILE__);
define('UABG_DIR', plugin_dir_path(__FILE__));
define('UABG_PAYBOX_API', 'https://uaserver.pp.ua/wp-json/upb/v1');
define('UABG_PAYBOX_SERVICE', 'ua-backdoor-guard');
define('UABG_GITHUB_REPO', 'portallcomua/ua-backdoor-guard');

require_once UABG_DIR . 'includes/class-uabg-i18n.php';
require_once UABG_DIR . 'includes/class-uabg-alerts.php';
require_once UABG_DIR . 'includes/class-uabg-paybox.php';
require_once UABG_DIR . 'includes/class-uabg-updater.php';
require_once UABG_DIR . 'includes/class-uabg-selftest.php';

final class UABG_Hardened_Plugin
{
    private const MAX_BYTES = 131072;
    private const BAN_THRESHOLD = 15;
    private const BAN_SECONDS = 900;

    private const CLOUDFLARE_V4 = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    ];

    public static function boot(): void
    {
        add_action('init', [__CLASS__, 'waf'], 1);
        add_action('admin_menu', [__CLASS__, 'menu']);
        add_action('admin_notices', [__CLASS__, 'admin_notices']);
        add_action('wp_ajax_uabg_run_selftest', [__CLASS__, 'ajax_selftest']);
        add_action('wp_ajax_uabg_cleanup_selftest', [__CLASS__, 'ajax_cleanup']);
        add_action('wp_ajax_uabg_check_update', [__CLASS__, 'ajax_check_update']);
        add_action('wp_ajax_uabg_check_license', [__CLASS__, 'ajax_check_license']);
        add_action('wp_ajax_uabg_privat_request', [__CLASS__, 'ajax_privat']);
        add_action('wp_ajax_uabg_run_scan', [__CLASS__, 'ajax_scan']);
        add_action('wp_ajax_uabg_clear_log', [__CLASS__, 'ajax_clear_log']);
        add_action('user_register', [__CLASS__, 'monitor_new_admin']);
        add_action('set_user_role', [__CLASS__, 'monitor_role_change'], 10, 3);
        UABG_Updater::boot();
    }

    public static function client_ip(): string
    {
        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        if ($remote === '' || !filter_var($remote, FILTER_VALIDATE_IP)) {
            return '0.0.0.0';
        }
        $cf = (string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');
        if ($cf !== '' && filter_var($cf, FILTER_VALIDATE_IP) && self::ip_in_cidrs($remote, self::CLOUDFLARE_V4)) {
            return $cf;
        }
        return $remote;
    }

    private static function ip_in_cidrs(string $ip, array $cidrs): bool
    {
        $long = ip2long($ip);
        if ($long === false) {
            return false;
        }
        foreach ($cidrs as $cidr) {
            [$subnet, $bits] = explode('/', $cidr);
            $mask = -1 << (32 - (int) $bits);
            if (($long & $mask) === (ip2long($subnet) & $mask)) {
                return true;
            }
        }
        return false;
    }

    public static function waf(): void
    {
        // Authenticated one-time self-test probe (HTTP 403 + log, never bans IP)
        $probe = (string) ($_SERVER['HTTP_X_UABG_SELFTEST_PROBE'] ?? '');
        if ($probe !== '') {
            $stored = get_option('uabg_waf_probe', []);
            if (
                is_array($stored) &&
                !empty($stored['nonce_hash']) &&
                time() <= (int) ($stored['expires_at'] ?? 0) &&
                hash_equals((string) $stored['nonce_hash'], hash('sha256', $probe))
            ) {
                delete_option('uabg_waf_probe');
                self::log_event('[SELFTEST-WAF] Blocked harmless probe', (string) ($_SERVER['REQUEST_URI'] ?? ''));
                status_header(403);
                exit('Blocked by UA Backdoor Guard (Self-Test Probe)');
            }
        }

        if (is_admin() && current_user_can('manage_options')) {
            return;
        }
        if (defined('WP_CLI') && WP_CLI) {
            return;
        }

        $ip = self::client_ip();
        if (self::is_banned($ip)) {
            status_header(429);
            exit('Temporarily blocked by UA Backdoor Guard');
        }

        $uri = rawurldecode((string) ($_SERVER['REQUEST_URI'] ?? ''));
        $chunks = [$uri];
        $bytes = strlen($uri);
        self::collect_values($_GET, $chunks, $bytes);
        self::collect_values($_POST, $chunks, $bytes);

        $ct = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
        if (strpos($ct, 'multipart/form-data') === false) {
            $raw = (string) file_get_contents('php://input', false, null, 0, 65536);
            if ($raw !== '') {
                $chunks[] = rawurldecode($raw);
            }
        }

        $rules = [
            'eval-decoder' => '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)/i',
            'shell-input' => '/\b(?:shell_exec|passthru|proc_open|system|popen)\s*\(\s*\$_/i',
            'sqli-union' => '/\bunion\s+(?:all\s+)?select\b/i',
            'path-traversal' => '/(?:\.\.\/){3,}|wp-config\.php/i',
        ];

        foreach ($chunks as $value) {
            foreach ($rules as $name => $regex) {
                if (preg_match($regex, $value) === 1) {
                    self::log_event('WAF: ' . $name, (string) ($_SERVER['REQUEST_URI'] ?? ''));
                    self::record_strike($ip);
                    UABG_Alerts::send([
                        'severity' => 'high',
                        'category' => 'waf',
                        'title' => 'WAF blocked attack (' . $name . ')',
                        'location' => (string) ($_SERVER['REQUEST_URI'] ?? '/'),
                        'ip' => $ip,
                        'rule' => $name,
                        'snippet' => substr($value, 0, 260),
                    ]);
                    status_header(403);
                    exit('Forbidden by UA Backdoor Guard');
                }
            }
        }
    }

    private static function collect_values($data, array &$out, int &$bytes): void
    {
        if ($bytes >= self::MAX_BYTES) {
            return;
        }
        if (is_array($data)) {
            foreach ($data as $v) {
                self::collect_values($v, $out, $bytes);
            }
            return;
        }
        if (is_string($data) && $data !== '') {
            $slice = substr($data, 0, self::MAX_BYTES - $bytes);
            $out[] = rawurldecode($slice);
            $bytes += strlen($slice);
        }
    }

    public static function log_event(string $type, string $uri): void
    {
        $log = get_option('uabg_firewall_log', []);
        if (!is_array($log)) {
            $log = [];
        }
        array_unshift($log, [
            'date' => gmdate('Y-m-d H:i:s'),
            'type' => sanitize_text_field($type),
            'uri' => sanitize_text_field(substr($uri, 0, 260)),
            'ip' => self::client_ip(),
        ]);
        update_option('uabg_firewall_log', array_slice($log, 0, 200), false);
    }

    private static function is_banned(string $ip): bool
    {
        $key = 'uabg_ban_' . md5($ip);
        return (bool) get_transient($key);
    }

    private static function record_strike(string $ip): void
    {
        $key = 'uabg_strike_' . md5($ip);
        $count = (int) get_transient($key) + 1;
        set_transient($key, $count, self::BAN_SECONDS);
        if ($count >= self::BAN_THRESHOLD) {
            set_transient('uabg_ban_' . md5($ip), 1, self::BAN_SECONDS);
        }
    }

    public static function monitor_new_admin(int $userId): void
    {
        $user = get_userdata($userId);
        if ($user && in_array('administrator', (array) $user->roles, true)) {
            UABG_Alerts::send([
                'severity' => 'critical',
                'category' => 'admin_created',
                'title' => 'New Administrator account created',
                'location' => $user->user_login . ' <' . $user->user_email . '>',
                'ip' => self::client_ip(),
                'rule' => 'new_admin_monitor',
            ]);
        }
    }

    public static function monitor_role_change(int $userId, string $role, array $oldRoles): void
    {
        if ($role === 'administrator' && !in_array('administrator', $oldRoles, true)) {
            $user = get_userdata($userId);
            UABG_Alerts::send([
                'severity' => 'critical',
                'category' => 'role_escalation',
                'title' => 'User promoted to Administrator',
                'location' => ($user ? $user->user_login : '#' . $userId),
                'ip' => self::client_ip(),
                'rule' => 'admin_promotion',
            ]);
        }
    }

    public static function menu(): void
    {
        add_menu_page(
            'UA Backdoor Guard',
            'UA Backdoor Guard',
            'manage_options',
            'ua-backdoor-guard',
            [__CLASS__, 'render_page'],
            'dashicons-shield-alt',
            81
        );
    }

    public static function admin_notices(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $upd = UABG_Updater::check(false);
        if (!empty($upd['has_update'])) {
            echo '<div class="notice notice-warning"><p><strong>UA Backdoor Guard:</strong> '
                . esc_html(UABG_I18n::t('update_available')) . ' <strong>v' . esc_html($upd['latest']) . '</strong>. '
                . '<a href="' . esc_url($upd['download_url']) . '" target="_blank" rel="noopener noreferrer">'
                . esc_html(UABG_I18n::t('btn_download')) . '</a></p></div>';
        }
    }

    public static function inspect_file(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }
        $body = (string) @file_get_contents($path, false, null, 0, 1048576);
        $hits = [];
        if (strpos($body, UABG_SelfTest::FILE_SIGNATURE) !== false) {
            $hits[] = 'self-test marker';
        }
        $rules = [
            'eval-decoder' => '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)/i',
            'shell-input' => '/\b(?:shell_exec|passthru|proc_open|system|popen)\s*\(\s*\$_/i',
            'auto-prepend' => '/\bauto_prepend_file\s*=/i',
        ];
        foreach ($rules as $label => $rx) {
            if (preg_match($rx, $body) === 1) {
                $hits[] = $label;
            }
        }
        return $hits;
    }

    public static function scan_quick(): array
    {
        $hits = [];
        $upload = wp_upload_dir();
        $dirs = array_filter([
            WP_CONTENT_DIR . '/ua-bg-safe',
            (string) ($upload['basedir'] ?? ''),
        ]);
        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
            $count = 0;
            foreach ($it as $file) {
                if (!$file->isFile() || $count > 1000) {
                    continue;
                }
                $ext = strtolower($file->getExtension());
                if (!in_array($ext, ['php', 'phtml', 'phar', 'svg', 'htaccess'], true)) {
                    continue;
                }
                $count++;
                $found = self::inspect_file($file->getPathname());
                if ($found) {
                    $hits[] = [
                        'path' => str_replace(ABSPATH, '', $file->getPathname()),
                        'reason' => implode(', ', $found),
                    ];
                }
            }
        }
        global $wpdb;
        $rows = $wpdb->get_results("SELECT ID, post_title, post_content FROM {$wpdb->posts} WHERE post_content LIKE '%" . esc_sql(UABG_SelfTest::DB_SIGNATURE) . "%' OR post_content LIKE '%<script%eval(%' ORDER BY ID DESC LIMIT 50", ARRAY_A);
        $dbHits = [];
        foreach ((array) $rows as $row) {
            $dbHits[] = '#' . (int) $row['ID'] . ' ' . (string) $row['post_title'];
        }
        return ['files' => $hits, 'db' => $dbHits];
    }

    private static function auth_ajax(): void
    {
        check_ajax_referer('uabg_admin_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Forbidden'], 403);
        }
    }

    public static function ajax_selftest(): void
    {
        self::auth_ajax();
        $scope = sanitize_key($_POST['scope'] ?? 'both');
        $runMode = sanitize_key($_POST['run_mode'] ?? 'auto');
        $sendEmail = !empty($_POST['send_email']);
        $testWaf = !empty($_POST['test_waf']);
        wp_send_json_success(UABG_SelfTest::run($scope, $sendEmail, $runMode, $testWaf));
    }

    public static function ajax_cleanup(): void
    {
        self::auth_ajax();
        wp_send_json_success(UABG_SelfTest::purge_stale());
    }

    public static function ajax_check_update(): void
    {
        self::auth_ajax();
        wp_send_json_success(UABG_Updater::check(true));
    }

    public static function ajax_check_license(): void
    {
        self::auth_ajax();
        wp_send_json_success([
            'license' => UABG_PayBox::status(true),
            'checkout_url' => UABG_PayBox::checkout_url(),
            'price' => UABG_PayBox::price(),
        ]);
    }

    public static function ajax_privat(): void
    {
        self::auth_ajax();
        $res = UABG_PayBox::privat_request(
            sanitize_text_field(wp_unslash($_POST['identity'] ?? '')),
            sanitize_email(wp_unslash($_POST['email'] ?? '')),
            sanitize_text_field(wp_unslash($_POST['crimea'] ?? ''))
        );
        if (!empty($res['ok'])) {
            wp_send_json_success($res);
        }
        wp_send_json_error($res);
    }

    public static function ajax_scan(): void
    {
        self::auth_ajax();
        wp_send_json_success(self::scan_quick());
    }

    public static function ajax_clear_log(): void
    {
        self::auth_ajax();
        update_option('uabg_firewall_log', [], false);
        wp_send_json_success(['ok' => true]);
    }

    public static function render_page(): void
    {
        $uk = UABG_I18n::is_uk();
        $nonce = wp_create_nonce('uabg_admin_nonce');
        $isPro = UABG_PayBox::is_pro();
        $checkout = UABG_PayBox::checkout_url();
        $price = UABG_PayBox::price();
        $upd = UABG_Updater::check(false);
        $log = (array) get_option('uabg_firewall_log', []);
        $demo = UABG_SelfTest::active_demo();
        ?>
        <div class="wrap">
          <h1>UA Backdoor Guard <small>v<?php echo esc_html(UABG_VERSION); ?></small>
            <span style="font-size:12px;padding:3px 8px;border-radius:4px;background:<?php echo $isPro ? '#16a34a' : '#64748b'; ?>;color:#fff;vertical-align:middle;"><?php echo $isPro ? 'PRO' : 'Free'; ?></span>
          </h1>
          <p class="description"><?php echo esc_html(UABG_I18n::t('lang_badge')); ?></p>

          <?php if (!$isPro && $checkout !== ''): ?>
            <div class="notice notice-info inline" style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;">
              <span><strong><?php echo $uk ? 'Доступна PRO-версія UA Backdoor Guard' : 'UA Backdoor Guard PRO is available'; ?></strong><?php if ($price): ?> — <?php echo esc_html($price); ?><?php endif; ?></span>
              <a class="button button-primary" href="<?php echo esc_url($checkout); ?>" target="_blank" rel="noopener noreferrer"><?php echo $uk ? 'Придбати PRO' : 'Buy PRO'; ?></a>
            </div>
          <?php endif; ?>

          <?php if ($demo): ?>
            <div class="notice notice-warning inline"><p><strong><?php echo esc_html(UABG_I18n::t('paused_banner')); ?></strong>
              <button type="button" class="button button-small" id="uabg-wp-cleanup"><?php echo esc_html(UABG_I18n::t('btn_cleanup')); ?></button></p></div>
          <?php endif; ?>

          <div style="display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-top:16px;">
            <div class="card" style="max-width:none;padding:16px;">
              <h2 style="margin-top:0;"><?php echo esc_html(UABG_I18n::t('selftest_title')); ?></h2>
              <p><?php echo esc_html(UABG_I18n::t('selftest_desc')); ?></p>
              <p style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
                <select id="uabg-wp-runmode">
                  <option value="auto"><?php echo esc_html(UABG_I18n::t('mode_auto')); ?></option>
                  <option value="paused"><?php echo esc_html(UABG_I18n::t('mode_paused')); ?></option>
                </select>
                <label><input type="checkbox" id="uabg-wp-waf" checked> WAF 403</label>
                <label><input type="checkbox" id="uabg-wp-email" checked> Email</label>
                <button type="button" class="button button-primary" id="uabg-wp-run-st"><?php echo esc_html(UABG_I18n::t('btn_run_st')); ?></button>
                <button type="button" class="button" id="uabg-wp-scan"><?php echo esc_html(UABG_I18n::t('btn_scan')); ?></button>
              </p>
              <div id="uabg-wp-st-out" style="margin-top:12px;"></div>
              <div id="uabg-wp-scan-out" style="margin-top:12px;"></div>
            </div>

            <div class="card" style="max-width:none;padding:16px;">
              <h2 style="margin-top:0;">PRO · UA Project Manager</h2>
              <p id="uabg-wp-pro-st"><strong><?php echo esc_html($isPro ? UABG_I18n::t('pro_active') : UABG_I18n::t('pro_free')); ?></strong></p>
              <p>Email: <code><?php echo esc_html((string) get_option('admin_email')); ?></code><?php if ($price): ?> · <?php echo esc_html($price); ?><?php endif; ?></p>
              <p style="display:flex;flex-wrap:wrap;gap:8px;">
                <?php if ($checkout): ?>
                  <a class="button button-primary" href="<?php echo esc_url($checkout); ?>" target="_blank" rel="noopener noreferrer">Freemius Checkout</a>
                <?php endif; ?>
                <button type="button" class="button" id="uabg-wp-check-lic"><?php echo esc_html(UABG_I18n::t('btn_verify_pay')); ?></button>
              </p>
              <hr>
              <h3><?php echo $uk ? 'Оновлення з GitHub' : 'GitHub Updates'; ?></h3>
              <p>v<?php echo esc_html(UABG_VERSION); ?> → <strong id="uabg-wp-upd-ver">v<?php echo esc_html((string) ($upd['latest'] ?? UABG_VERSION)); ?></strong></p>
              <button type="button" class="button" id="uabg-wp-check-upd"><?php echo esc_html(UABG_I18n::t('btn_check_upd')); ?></button>
            </div>
          </div>

          <div class="card" style="max-width:none;padding:16px;margin-top:16px;">
            <h2 style="margin-top:0;"><?php echo $uk ? 'Журнал файрволу' : 'Firewall Log'; ?> (<?php echo count($log); ?>)</h2>
            <table class="widefat striped">
              <thead><tr><th>UTC</th><th>Event</th><th>URI</th><th>IP</th></tr></thead>
              <tbody>
                <?php foreach (array_slice($log, 0, 20) as $row): ?>
                  <tr><td><?php echo esc_html($row['date'] ?? ''); ?></td><td><?php echo esc_html($row['type'] ?? ''); ?></td><td><code><?php echo esc_html($row['uri'] ?? ''); ?></code></td><td><?php echo esc_html($row['ip'] ?? ''); ?></td></tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        </div>
        <script>
        (function(){
          const nonce = <?php echo wp_json_encode($nonce); ?>;
          async function call(action, extra={}) {
            const fd = new URLSearchParams(Object.assign({action, nonce}, extra));
            const r = await fetch(ajaxurl, {method:'POST', body:fd});
            return r.json();
          }
          document.getElementById('uabg-wp-run-st')?.addEventListener('click', async () => {
            const out = document.getElementById('uabg-wp-st-out');
            const res = await call('uabg_run_selftest', {
              scope: 'both',
              run_mode: document.getElementById('uabg-wp-runmode').value,
              test_waf: document.getElementById('uabg-wp-waf').checked ? 1 : 0,
              send_email: document.getElementById('uabg-wp-email').checked ? 1 : 0,
            });
            if (!res.success) { out.textContent = (res.data && res.data.message) || 'Error'; return; }
            out.textContent = '';
            const hdr = document.createElement('p');
            const s = document.createElement('strong');
            s.textContent = 'Passed: ' + res.data.passed_count + ' / ' + res.data.total_count + ' (' + res.data.duration_ms + ' ms)';
            hdr.appendChild(s);
            out.appendChild(hdr);
            (res.data.steps || []).forEach(st => {
              const d = document.createElement('div');
              d.style.cssText = 'padding:8px 10px;margin:4px 0;border-left:4px solid ' + (st.ok ? '#16a34a' : '#dc2626') + ';background:' + (st.ok ? '#f0fdf4' : '#fef2f2');
              d.textContent = (st.ok ? '✓ ' : '✕ ') + st.label + ' — ' + st.detail;
              out.appendChild(d);
            });
          });
          document.getElementById('uabg-wp-cleanup')?.addEventListener('click', async () => {
            await call('uabg_cleanup_selftest'); location.reload();
          });
          document.getElementById('uabg-wp-check-upd')?.addEventListener('click', async () => {
            const r = await call('uabg_check_update');
            if (r.success) document.getElementById('uabg-wp-upd-ver').textContent = 'v' + r.data.latest;
          });
          document.getElementById('uabg-wp-check-lic')?.addEventListener('click', async () => {
            const r = await call('uabg_check_license');
            if (r.success) document.getElementById('uabg-wp-pro-st').textContent = r.data.license.valid ? 'PRO Active' : 'Free Edition';
          });
          document.getElementById('uabg-wp-scan')?.addEventListener('click', async () => {
            const r = await call('uabg_run_scan');
            const out = document.getElementById('uabg-wp-scan-out');
            if (!r.success) return;
            out.textContent = 'Files: ' + r.data.files.length + ' · DB: ' + r.data.db.length;
          });
        })();
        </script>
        <?php
    }
}

/* UA Tools shared admin footer and UA Project Manager advertising integration. */
if (!class_exists('UA_Tools_Admin_Promo', false)) {
    final class UA_Tools_Admin_Promo {
        private static $items = array();

        public static function boot($slug, $title, $parent_slug = 'ua-backup') {
            $slug = preg_replace('/[^a-z0-9_-]/', '', strtolower((string)$slug));
            if (!$slug || isset(self::$items[$slug])) return;
            self::$items[$slug] = array('title' => trim(strip_tags((string)$title)), 'parent' => $parent_slug);
            add_action('admin_menu', function() use ($slug, $title, $parent_slug) {
                add_submenu_page(
                    $parent_slug,
                    $title . ' — ' . (strpos((string)get_locale(), 'uk') === 0 ? 'Реклама' : 'Promotion'),
                    (strpos((string)get_locale(), 'uk') === 0 ? 'Реклама' : 'Promotion'),
                    'manage_options',
                    'ua-tools-promo-' . $slug,
                    function() use ($slug) { UA_Tools_Admin_Promo::settings_page($slug); }
                );
            }, 99);
            add_action('admin_enqueue_scripts', function($hook) use ($slug) {
                if (strpos((string)$hook, 'ua-tools-promo-' . $slug) === false) return;
                wp_enqueue_media();
                wp_add_inline_script('jquery', "jQuery(function($){var frame;$('#uatp-select-{$slug}').on('click',function(e){e.preventDefault();frame=wp.media({title:'Select banner',button:{text:'Use banner'},multiple:false,library:{type:'image'}});frame.on('select',function(){var a=frame.state().get('selection').first().toJSON();$('#uatp-image-id-{$slug}').val(a.id);$('#uatp-preview-{$slug}').attr('src',a.url).show();});frame.open();});$('#uatp-clear-{$slug}').on('click',function(e){e.preventDefault();$('#uatp-image-id-{$slug}').val('');$('#uatp-preview-{$slug}').hide();});});");
            });
            add_action('admin_footer', function() use ($slug) { UA_Tools_Admin_Promo::render_footer($slug); }, 99);
        }

        private static function option_key($slug) { return 'ua_tools_admin_promo_' . preg_replace('/[^a-z0-9_-]/', '', strtolower((string)$slug)); }

        public static function settings_page($slug) {
            if (!current_user_can('manage_options')) wp_die('Access denied');
            $o = get_option(self::option_key($slug), array());
            $o = wp_parse_args(is_array($o) ? $o : array(), array(
                'enabled' => 0, 'html' => '', 'url' => '', 'image_id' => 0, 'project_id' => 0
            ));
            $uk = strpos((string)get_locale(), 'uk') === 0;
            $save_url = admin_url('options.php');
            echo '<div class="wrap"><h1>' . esc_html(self::$items[$slug]['title']) . ' — ' . esc_html($uk ? 'Налаштування реклами' : 'Advertising settings') . '</h1>';
            echo '<form method="post" action="' . esc_url($save_url) . '">';
            settings_fields('ua_tools_admin_promo_group_' . $slug);
            echo '<input type="hidden" name="' . esc_attr(self::option_key($slug)) . '[enabled]" value="0">';
            echo '<p><label><input type="checkbox" name="' . esc_attr(self::option_key($slug)) . '[enabled]" value="1" ' . checked(!empty($o['enabled']), true, false) . '> ' . esc_html($uk ? 'Показувати блок унизу адмінки' : 'Show the block at the bottom of the admin area') . '</label></p>';
            echo '<h2>' . esc_html($uk ? 'Рекламний блок' : 'Advertising block') . '</h2>';
            echo '<p>' . esc_html($uk ? 'Вкажіть HTML або виберіть банер із медіатеки. Посилання застосовується до банера.' : 'Enter HTML or select a banner from the media library. The URL is used for the banner.') . '</p>';
            echo '<p><label>' . esc_html($uk ? 'HTML-код реклами' : 'Advertisement HTML') . '</label><textarea class="large-text code" rows="6" name="' . esc_attr(self::option_key($slug)) . '[html]">' . esc_textarea($o['html']) . '</textarea></p>';
            echo '<p><label>' . esc_html($uk ? 'URL переходу' : 'Target URL') . '</label><input class="regular-text" type="url" name="' . esc_attr(self::option_key($slug)) . '[url]" value="' . esc_attr($o['url']) . '" placeholder="https://"></p>';
            $image = $o['image_id'] ? wp_get_attachment_image_url((int)$o['image_id'], 'large') : '';
            echo '<input type="hidden" id="uatp-image-id-' . esc_attr($slug) . '" name="' . esc_attr(self::option_key($slug)) . '[image_id]" value="' . absint($o['image_id']) . '">';
            echo '<p><button class="button" id="uatp-select-' . esc_attr($slug) . '">' . esc_html($uk ? 'Вибрати банер із медіатеки' : 'Choose banner from media library') . '</button> <button class="button" id="uatp-clear-' . esc_attr($slug) . '">' . esc_html($uk ? 'Очистити' : 'Clear') . '</button></p>';
            echo '<img id="uatp-preview-' . esc_attr($slug) . '" src="' . esc_url($image ?: '') . '" style="max-width:360px;height:auto;' . ($image ? '' : 'display:none;') . '">';
            echo '<h2>' . esc_html($uk ? 'Зв’язок з UA Project Manager' : 'UA Project Manager connection') . '</h2>';
            echo '<p>' . esc_html($uk ? 'ID проєкту з рекламним блоком у UA Project Manager. Якщо активний блок знайдено, він має пріоритет над локальним банером.' : 'Project ID with an advertising block in UA Project Manager. An active linked block takes priority over the local banner.') . '</p>';
            $projects = class_exists('UAPM_Projects') ? UAPM_Projects::get_all(array('limit' => 200, 'orderby' => 'name', 'order' => 'ASC')) : array();
            if (is_array($projects) && !empty($projects)) {
                echo '<select name="' . esc_attr(self::option_key($slug)) . '[project_id]"><option value="0">' . esc_html($uk ? '— Не вибрано —' : '— Not selected —') . '</option>';
                foreach ($projects as $project) {
                    $pid = absint($project->id ?? 0);
                    if (!$pid) continue;
                    echo '<option value="' . $pid . '" ' . selected(absint($o['project_id']), $pid, false) . '>' . esc_html($project->name ?? ('Project #' . $pid)) . '</option>';
                }
                echo '</select>';
            } else {
                echo '<input type="number" min="0" name="' . esc_attr(self::option_key($slug)) . '[project_id]" value="' . absint($o['project_id']) . '">';
            }
            submit_button($uk ? 'Зберегти' : 'Save');
            echo '</form></div>';
        }

        public static function register_settings() {
            foreach (self::$items as $slug => $item) {
                register_setting('ua_tools_admin_promo_group_' . $slug, self::option_key($slug), array(
                    'type' => 'array',
                    'sanitize_callback' => function($value) {
                        $value = is_array($value) ? $value : array();
                        return array(
                            'enabled' => !empty($value['enabled']) ? 1 : 0,
                            'html' => current_user_can('unfiltered_html') ? (string)($value['html'] ?? '') : wp_kses_post((string)($value['html'] ?? '')),
                            'url' => esc_url_raw($value['url'] ?? ''),
                            'image_id' => absint($value['image_id'] ?? 0),
                            'project_id' => absint($value['project_id'] ?? 0),
                        );
                    },
                    'default' => array()
                ));
            }
        }

        private static function project_ad($project_id) {
            global $wpdb;
            if (!$project_id) return null;
            $table = $wpdb->prefix . 'uapm_ad_blocks';
            $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table));
            if ($exists !== $table) return null;
            $today = current_time('Y-m-d');
            $rows = $wpdb->get_results($wpdb->prepare(
                "SELECT banner_html,banner_image,target_url,project_ids FROM {$table} WHERE status='active' AND start_date<=%s AND end_date>=%s ORDER BY id DESC LIMIT 50",
                $today, $today
            ), ARRAY_A);
            foreach ((array)$rows as $row) {
                $ids = json_decode((string)$row['project_ids'], true);
                if (is_array($ids) && in_array((int)$project_id, array_map('intval', $ids), true)) return $row;
            }
            return null;
        }

        public static function render_footer($slug) {
            if (!current_user_can('manage_options')) return;
            if (!function_exists('get_current_screen')) return;
            $screen = get_current_screen();
            $parent = self::$items[$slug]['parent'] ?? $slug;
            if (!$screen || false === strpos((string)$screen->id, $parent)) return;
            $o = get_option(self::option_key($slug), array());
            if (empty($o['enabled'])) return;
            $ad = self::project_ad(absint($o['project_id'] ?? 0));
            $html = '';
            if ($ad) {
                if (!empty($ad['banner_html'])) {
                    $html = wp_kses_post($ad['banner_html']);
                    if (!empty($ad['target_url']) && stripos($html, '<a ') === false) $html = '<a href="' . esc_url($ad['target_url']) . '" target="_blank" rel="noopener noreferrer">' . $html . '</a>';
                } elseif (!empty($ad['banner_image'])) $html = '<a href="' . esc_url($ad['target_url']) . '" target="_blank" rel="noopener noreferrer"><img src="' . esc_url($ad['banner_image']) . '" alt="" style="max-width:100%;height:auto"></a>';
            }
            if (!$html && !empty($o['html'])) {
                $html = current_user_can('unfiltered_html') ? $o['html'] : wp_kses_post($o['html']);
                if (!empty($o['url']) && stripos($html, '<a ') === false) $html = '<a href="' . esc_url($o['url']) . '" target="_blank" rel="noopener noreferrer">' . $html . '</a>';
            }
            if (!$html && !empty($o['image_id'])) {
                $src = wp_get_attachment_image_url((int)$o['image_id'], 'large');
                if ($src) { $img = '<img src="' . esc_url($src) . '" alt="" style="max-width:100%;height:auto">'; $html = !empty($o['url']) ? '<a href="' . esc_url($o['url']) . '" target="_blank" rel="noopener noreferrer">' . $img . '</a>' : $img; }
            }
            $uk = strpos((string)get_locale(), 'uk') === 0;
            echo '<div class="ua-tools-admin-promo" style="box-sizing:border-box;margin:24px 20px 12px 0;padding:14px 18px;background:#fff;border:1px solid #dcdcde;border-radius:8px;display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap">';
            echo '<a href="https://uaserver.pp.ua" target="_blank" rel="noopener noreferrer" style="font-weight:700;text-decoration:none">' . esc_html($uk ? 'Всі плагіни' : 'All plugins') . '</a>';
            if ($html) echo '<div style="flex:1;min-width:240px;text-align:center">' . $html . '</div>';
            echo '</div>';
        }
    }
    add_action('admin_init', array('UA_Tools_Admin_Promo', 'register_settings'), 20);
}

if (class_exists('UA_Tools_Admin_Promo')) { UA_Tools_Admin_Promo::boot('ua-backdoor-guard', 'UA Backdoor Guard', 'ua-backdoor-guard'); }

UABG_Hardened_Plugin::boot();
