<?php
/**
 * Plugin Name: UA Backdoor Guard
 * Plugin URI: https://uaserver.pp.ua/ua-backdoor-guard/
 * Description: Сканер та активний захист сайту від бекдорів, шелів та зламів.
 * Version: 3.5.6
 * Author: UAServer
 * Author URI: https://uaserver.pp.ua
 * License: GPL-2.0-or-later
 * Text Domain: ua-backdoor-guard
 */

if (!defined('ABSPATH')) exit;

/* =========================================================
 * 1. UA PAYBOX + FREEMIUS PRO LICENSING
 * ======================================================= */

/**
 * UA PayBox service slug. It must match the "Slug плагіна" field
 * in UA PayBox → Послуги → UA Backdoor Guard.
 */
if (!defined('UABG_PAYBOX_SERVICE')) {
    define('UABG_PAYBOX_SERVICE', 'ua-backdoor-guard');
}

/** Fetch safe product details and localized pricing from UA PayBox. */
if (!function_exists('ua_backdoor_guard_paybox_service')) {
    function ua_backdoor_guard_paybox_service($force = false) {
        $locale=get_locale();$cache_key='uabg_paybox_service_'.md5($locale);$cached=get_transient($cache_key);
        if(!$force){
            if(is_array($cached))return $cached;
            $snapshot=get_option('uabg_paybox_service_snapshot_'.md5($locale),array());
            if(!wp_next_scheduled('uabg_refresh_paybox_service',array($locale)))wp_schedule_single_event(time()+5,'uabg_refresh_paybox_service',array($locale));
            return is_array($snapshot)?$snapshot:array();
        }
        $endpoint=add_query_arg(array('service'=>UABG_PAYBOX_SERVICE,'locale'=>$locale),'https://uaserver.pp.ua/wp-json/upb/v1/service');
        $response=wp_remote_get($endpoint,array('timeout'=>8,'redirection'=>2,'headers'=>array('Accept'=>'application/json')));
        if(!is_wp_error($response)&&200===(int)wp_remote_retrieve_response_code($response)){
            $data=json_decode(wp_remote_retrieve_body($response),true);
            if(is_array($data)&&!empty($data['url'])){$ttl=!empty($data['price'])?12*HOUR_IN_SECONDS:10*MINUTE_IN_SECONDS;set_transient($cache_key,$data,$ttl);update_option('uabg_paybox_service_snapshot_'.md5($locale),$data,false);return $data;}
        }
        return is_array($cached)?$cached:(array)get_option('uabg_paybox_service_snapshot_'.md5($locale),array());
    }
}

if (!function_exists('ua_backdoor_guard_checkout_url')) {
    function ua_backdoor_guard_checkout_url() {
        $service = ua_backdoor_guard_paybox_service();
        $url = !empty($service['checkout_url']) ? $service['checkout_url'] : (!empty($service['url']) ? $service['url'] : '');
        if (!$url) {
            return '';
        }

        // Keep the Freemius purchase tied to the WordPress administrator email.
        // Freemius supports user_email and readonly_user on Hosted Checkout URLs.
        return esc_url(add_query_arg(array(
            'user_email' => sanitize_email(get_option('admin_email')),
            'readonly_user' => 'true',
            'cancel_url' => admin_url('admin.php?page=ua-backdoor-guard')
        ), $url));
    }
}


if (!function_exists('ua_backdoor_guard_privat_url')) {
    function ua_backdoor_guard_privat_url() {
        $service = ua_backdoor_guard_paybox_service();
        if (empty($service['privat_enabled']) || empty($service['privat_url'])) return '';
        return esc_url_raw($service['privat_url']);
    }
}


if (!function_exists('ua_backdoor_guard_pro_price')) {
    function ua_backdoor_guard_pro_price() {
        $service = ua_backdoor_guard_paybox_service();
        return !empty($service['price']) ? sanitize_text_field($service['price']) : '';
    }
}

/** Central UA PayBox email-based PRO status endpoint. */
if (!function_exists('ua_backdoor_guard_paybox_license_url')) {
    function ua_backdoor_guard_paybox_license_url() {
        return 'https://uaserver.pp.ua/wp-json/upb/v1/license/status';
    }
}

/**
 * Check the Freemius purchase by the WordPress administrator email.
 * The buyer email is prefilled and locked in Hosted Checkout, so no license
 * key is requested or stored on the customer's website.
 */
if (!function_exists('ua_backdoor_guard_is_pro')) {
    function ua_backdoor_guard_is_pro($force = false) {
        $email=sanitize_email(get_option('admin_email'));if($email&&!is_email($email))$email='';
        $rawDomain=strtolower((string)wp_parse_url(home_url('/'),PHP_URL_HOST));
        $domain=preg_replace('/^www\\./i','',$rawDomain);
        if(!$email&&$domain==='')return false;
        $cache=get_option('uabg_paybox_email_status',array());if(!is_array($cache))$cache=array();
        $cacheDomain=preg_replace('/^www\\./i','',strtolower((string)($cache['domain']??'')));
        $checked=(int)($cache['checked']??0);$valid=!empty($cache['valid'])&&$cacheDomain!==''&&hash_equals($domain,$cacheDomain);
        if(!$force){
            if($checked&&(time()-$checked)<5*MINUTE_IN_SECONDS)return $valid;
            if(!wp_next_scheduled('uabg_refresh_pro_status'))wp_schedule_single_event(time()+5,'uabg_refresh_pro_status');
            return $valid&&$checked&&(time()-$checked)<=7*DAY_IN_SECONDS;
        }
        $response=wp_remote_post(ua_backdoor_guard_paybox_license_url(),array('timeout'=>8,'redirection'=>2,'headers'=>array('Accept'=>'application/json'),'body'=>array('service'=>UABG_PAYBOX_SERVICE,'email'=>$email,'domain'=>$domain,'site_url'=>home_url('/'))));
        if(is_wp_error($response))return $valid&&$checked&&(time()-$checked)<=7*DAY_IN_SECONDS;
        $code=(int)wp_remote_retrieve_response_code($response);$data=json_decode(wp_remote_retrieve_body($response),true);
        if(200!==$code||!is_array($data)||!array_key_exists('valid',$data))return $valid&&$checked&&(time()-$checked)<=7*DAY_IN_SECONDS;
        $environment=strtolower(trim((string)($data['environment']??'production')));
        $new=array('valid'=>!empty($data['valid'])&&true===$data['valid'],'status'=>isset($data['status'])?sanitize_key($data['status']):'unknown','environment'=>$environment,'domain'=>$domain,'expires'=>isset($data['expires'])?absint($data['expires']):0,'checked'=>time());
        $fingerprints=array_unique(array(hash('sha256',$domain),hash('sha256',$rawDomain)));
        $bound=(string)get_option('uabg_paybox_domain_lock','');
        if($new['valid']){
            // A server-confirmed whitelist must override an old local domain lock.
            if($environment==='whitelist'||$new['status']==='whitelist'){
                update_option('uabg_paybox_domain_lock',hash('sha256',$domain),false);
            }elseif(!$bound){
                update_option('uabg_paybox_domain_lock',hash('sha256',$domain),false);
            }elseif(!in_array($bound,$fingerprints,true)){
                $new['valid']=false;$new['status']='domain_mismatch';
            }
        }
        update_option('uabg_paybox_email_status',$new,false);return $new['valid'];
    }
}

/** Manually refresh payment status after returning from Freemius Checkout. */
if (!function_exists('ua_backdoor_guard_check_payment')) {
    function ua_backdoor_guard_check_payment() {
        if (!current_user_can('manage_options')) {
            wp_die('Access Denied');
        }

        check_admin_referer('uabg_check_payment');
        delete_option('uabg_paybox_email_status');
        $is_valid = ua_backdoor_guard_is_pro(true);

        set_transient(
            'uabg_notice_' . get_current_user_id(),
            $is_valid
                ? 'Оплату підтверджено! Довічний безлімітний PRO активовано.'
                : 'Поки що не знайдено підтвердженої оплати. Якщо ви щойно оплатили, зачекайте 1–2 хвилини та перевірте ще раз.',
            90
        );

        wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard'));
        exit;
    }
}


add_action('uabg_refresh_paybox_service',function($locale){$previous=get_locale();ua_backdoor_guard_paybox_service(true);},10,1);
add_action('uabg_refresh_pro_status',function(){ua_backdoor_guard_is_pro(true);});

/* =========================================================
 * 2. GITHUB AUTO UPDATE
 * ======================================================= */

add_filter(
    'pre_set_site_transient_update_plugins',
    'uabg_check_github_update'
);

function uabg_check_github_update($transient) {

    if (empty($transient->checked) || !is_object($transient)) {
        return $transient;
    }

    $repo = 'portallcomua/ua-backdoor-guard';
    $plugin_file = plugin_basename(__FILE__);
    $current_version = isset($transient->checked[$plugin_file])
        ? $transient->checked[$plugin_file]
        : '';

    if (!$current_version) {
        return $transient;
    }

    $release = get_transient('uabg_github_release_' . str_replace('.', '_', UA_Backdoor_Guard::VERSION));

    if (false === $release) {

        $response = wp_remote_get(
            'https://api.github.com/repos/' . $repo . '/releases/latest',
            array(
                'timeout' => 15,
                'headers' => array(
                    'User-Agent' => 'UA-Backdoor-Guard/' . $current_version,
                    'Accept' => 'application/vnd.github+json'
                )
            )
        );

        if (
            is_wp_error($response) ||
            200 !== (int) wp_remote_retrieve_response_code($response)
        ) {
            return $transient;
        }

        $release = json_decode(
            wp_remote_retrieve_body($response)
        );

        if (empty($release->tag_name)) {
            return $transient;
        }

    }

    $remote_version = ltrim($release->tag_name, 'vV');

    if (version_compare($current_version, $remote_version, '>=')) {
        return $transient;
    }

    $package = '';

    if (!empty($release->assets)) {

        foreach ($release->assets as $asset) {

            if (
                !empty($asset->name) &&
                'ua-backdoor-guard.zip' === $asset->name &&
                !empty($asset->browser_download_url)
            ) {
                $package = $asset->browser_download_url;
                break;
            }
        }
    }

    if (!$package) {
        return $transient;
    }

    // Cache only after the correctly named installable ZIP is available.
    set_transient('uabg_github_release_' . str_replace('.', '_', UA_Backdoor_Guard::VERSION), $release, 6 * HOUR_IN_SECONDS);

    $obj = new stdClass();

    $obj->slug = 'ua-backdoor-guard';
    $obj->plugin = $plugin_file;
    $obj->new_version = $remote_version;
    $obj->url = 'https://github.com/' . $repo;
    $obj->package = $package;
    $obj->tested = get_bloginfo('version');

    $transient->response[$plugin_file] = $obj;

    return $transient;
}


/* Plugin details modal for the GitHub updater. */
add_filter('plugins_api', function($result,$action,$args) {
    if($action!=='plugin_information'||empty($args->slug)||$args->slug!=='ua-backdoor-guard')return $result;
    $key='uabg_github_release_'.str_replace('.','_',UA_Backdoor_Guard::VERSION);
    $release=get_transient($key);
    if(!$release){
        $response=wp_remote_get('https://api.github.com/repos/portallcomua/ua-backdoor-guard/releases/latest',array('timeout'=>8,'headers'=>array('User-Agent'=>'UA-Backdoor-Guard','Accept'=>'application/vnd.github+json')));
        if(is_wp_error($response)||200!==(int)wp_remote_retrieve_response_code($response))return $result;
        $release=json_decode(wp_remote_retrieve_body($response));
        if(empty($release->tag_name))return $result;
        set_transient($key,$release,6*HOUR_IN_SECONDS);
    }
    $info=new stdClass();$info->name='UA Backdoor Guard';$info->slug='ua-backdoor-guard';
    $info->version=ltrim((string)$release->tag_name,'vV');$info->author='<a href="https://uaserver.pp.ua">UAServer</a>';
    $info->homepage='https://uaserver.pp.ua/ua-backdoor-guard/';
    $info->requires='5.0';$info->requires_php='7.4';$info->tested=get_bloginfo('version');
    $info->sections=array('description'=>'Security scanner, quarantine and active defense.','changelog'=>!empty($release->body)?wp_kses_post($release->body):'See GitHub release notes.');
    foreach((array)($release->assets??array()) as $asset)if(!empty($asset->name)&&$asset->name==='ua-backdoor-guard.zip')$info->download_link=$asset->browser_download_url??'';
    return $info;
},20,3);

/* =========================================================
 * 3. MAIN PLUGIN
 * ======================================================= */

final class UA_Backdoor_Guard {

    const VERSION = '3.5.6';

    const OPTION_REPORT = 'uabg_last_report';
    const OPTION_SETTINGS = 'uabg_settings';
    const OPTION_SCAN_STATE = 'uabg_scan_state';
    const OPTION_FREE_SCANS = 'uabg_free_scans';
    const FREE_SCAN_LIMIT = 5;

    const QUARANTINE_DIR_NAME = 'ua-bg-quarantine';

    private static $i18n = array();

    public static function init() {

        add_action('plugins_loaded', array(__CLASS__, 'load_textdomain'));
        add_action('admin_menu', array(__CLASS__, 'admin_menu'));
        add_action('admin_post_uabg_check_payment', 'ua_backdoor_guard_check_payment');

        add_action(
            'admin_post_uabg_scan_start',
            array(__CLASS__, 'handle_scan_start')
        );

        add_action(
            'wp_ajax_uabg_ajax_scan',
            array(__CLASS__, 'handle_ajax_scan')
        );

        add_action(
            'admin_post_uabg_quarantine',
            array(__CLASS__, 'handle_quarantine')
        );

        add_action(
            'admin_post_uabg_restore',
            array(__CLASS__, 'handle_restore')
        );

        add_action(
            'admin_post_uabg_save_settings',
            array(__CLASS__, 'handle_settings')
        );

        add_action(
            'admin_post_uabg_export',
            array(__CLASS__, 'handle_export')
        );

        add_action(
            'admin_post_uabg_clear',
            array(__CLASS__, 'handle_clear')
        );

        add_action('init', array(__CLASS__, 'active_defense'), 0);
        add_action('admin_init', array(__CLASS__, 'block_uploads_php'), 0);
    }

    public static function load_textdomain() {

        load_plugin_textdomain('ua-backdoor-guard', false, dirname(plugin_basename(__FILE__)) . '/languages');
        $uk = strpos(get_locale(), 'uk') === 0;

        self::$i18n = $uk
            ? array(
                'title' => 'UA Backdoor Guard',
                'scan_btn' => 'Запустити сканування',
                'scans_left' => 'Безкоштовних сканувань залишилося:',
                'pro_btn' => 'Придбати довічний PRO',
                'pro_active' => 'PRO активовано',
                'quarantine' => 'Карантин',
                'settings' => 'Налаштування',
                'scanned' => 'Перевірено файлів',
                'findings' => 'Знайдено загроз',
                'defense_active' => 'Активний захист',
                'defense_on' => 'Увімкнено',
                'defense_off' => 'Вимкнено'
            )
            : array(
                'title' => 'UA Backdoor Guard',
                'scan_btn' => 'Start Scan',
                'scans_left' => 'Free scans left:',
                'pro_btn' => 'Buy Lifetime PRO',
                'pro_active' => 'PRO is Active',
                'quarantine' => 'Quarantine',
                'settings' => 'Settings',
                'scanned' => 'Files scanned',
                'findings' => 'Threats found',
                'defense_active' => 'Active Defense',
                'defense_on' => 'Enabled',
                'defense_off' => 'Disabled'
            );
    }

    private static function t($key) {
        return isset(self::$i18n[$key]) ? self::$i18n[$key] : $key;
    }

    public static function activate() {

        if (!get_option(self::OPTION_SETTINGS)) {
            add_option(
                self::OPTION_SETTINGS,
                array(
                    'scan_limit' => 30000,
                    'batch_size' => 300
                )
            );
        }

        if (get_option(self::OPTION_FREE_SCANS) === false) {
            update_option(self::OPTION_FREE_SCANS, self::FREE_SCAN_LIMIT);
        }

        self::quarantine_dir();
    }

    public static function admin_menu() {

        add_menu_page(
            self::t('title'),
            self::t('title'),
            'manage_options',
            'ua-backdoor-guard',
            array(__CLASS__, 'render_page'),
            'dashicons-shield',
            80
        );
    }

    /* =====================================================
     * QUARANTINE DIRECTORY
     * =================================================== */

    private static function quarantine_dir() {
        $dir=WP_CONTENT_DIR.'/'.self::QUARANTINE_DIR_NAME;
        if(!is_dir($dir))wp_mkdir_p($dir);
        if(is_dir($dir)){
            if(!file_exists($dir.'/index.php'))file_put_contents($dir.'/index.php',"<?php http_response_code(404); exit;\n");
            $rules="Options -Indexes\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n";
            if(!is_file($dir.'/.htaccess')||file_get_contents($dir.'/.htaccess')!==$rules)file_put_contents($dir.'/.htaccess',$rules,LOCK_EX);
        }
        return $dir;
    }

    /* =====================================================
     * ACTIVE DEFENSE
     * =================================================== */

    public static function active_defense() {
        // The dedicated UABG_Enhancements WAF performs normalized request inspection.
        return;
    }

    public static function block_uploads_php() {

        if (!get_option('uabg_active_defense', 1)) {
            return;
        }

        $uri = isset($_SERVER['REQUEST_URI'])
            ? wp_unslash($_SERVER['REQUEST_URI'])
            : '';

        if (
            strpos($uri, '/wp-content/uploads/') !== false &&
            preg_match('/\.(php\d?|phtml)(?:$|\?)/i', $uri)
        ) {
            self::log_attack('PHP in uploads: ' . $uri);

            wp_die(
                'Access Denied. PHP execution in uploads is prohibited.',
                '403 Forbidden',
                array('response' => 403)
            );
        }
    }

    private static function log_attack($msg) {

        $log = get_option('uabg_active_defense_log', array());

        if (!is_array($log)) {
            $log = array();
        }

        array_unshift(
            $log,
            current_time('mysql') . ' | ' . $msg .
            ' | IP: ' . (
                isset($_SERVER['REMOTE_ADDR'])
                    ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))
                    : 'unknown'
            )
        );

        update_option(
            'uabg_active_defense_log',
            array_slice($log, 0, 50)
        );
    }

    /* =====================================================
     * ADMIN PAGE
     * =================================================== */

    public static function render_page() {

        if (!current_user_can('manage_options')) {
            wp_die('Access Denied');
        }

        $is_pro = ua_backdoor_guard_is_pro();
        $pro_price = ua_backdoor_guard_pro_price();

        $free_scans = (int) get_option(self::OPTION_FREE_SCANS, 5);

        $report = get_option(self::OPTION_REPORT, array());
        $state = get_option(self::OPTION_SCAN_STATE, array());

        $settings = wp_parse_args(
            get_option(self::OPTION_SETTINGS, array()),
            array(
                'scan_limit' => 30000,
                'batch_size' => 300
            )
        );

        $is_running = !empty($state['running']);

        $defense_on = get_option('uabg_active_defense', 1);

        $notice = get_transient(
            'uabg_notice_' . get_current_user_id()
        );

        if ($notice) {
            delete_transient(
                'uabg_notice_' . get_current_user_id()
            );
        }

        ?>

        <div class="wrap uabg-wrap">

            <style>
                .uabg-wrap * {
                    box-sizing: border-box;
                }

                .uabg-panel {
                    background: #fff;
                    border: 1px solid #ccd0d4;
                    border-radius: 7px;
                    padding: 16px;
                    margin: 15px 0;
                }

                .uabg-pro {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    flex-wrap: wrap;
                    gap: 12px;
                }

                .uabg-actions {
                    display: flex;
                    flex-wrap: wrap;
                    gap: 8px;
                    margin: 12px 0;
                }

                .uabg-wrap .widefat {
                    table-layout: fixed;
                    width: 100%;
                }

                .uabg-wrap .widefat td,
                .uabg-wrap .widefat th {
                    overflow-wrap: anywhere;
                    word-break: normal;
                    vertical-align: top;
                }

                .uabg-file {
                    white-space: normal !important;
                    overflow-wrap: anywhere;
                    word-break: break-word;
                    display: inline-block;
                    max-width: 100%;
                }

                .uabg-progress {
                    background: #f0f0f1;
                    border: 1px solid #c3c4c7;
                    height: 22px;
                    border-radius: 4px;
                    overflow: hidden;
                }

                .uabg-progress-bar {
                    background: #2271b1;
                    height: 100%;
                    width: 0;
                    transition: width .3s;
                }

                @media screen and (max-width: 782px) {

                    .uabg-wrap {
                        margin-right: 10px;
                    }

                    .uabg-pro {
                        display: block;
                    }

                    .uabg-pro > * {
                        display: block;
                        margin-bottom: 12px;
                    }

                    .uabg-actions {
                        display: flex;
                        flex-direction: column;
                    }

                    .uabg-actions .button,
                    .uabg-wrap form .button {
                        min-height: 40px;
                        line-height: 38px;
                        text-align: center;
                    }

                    .uabg-wrap table.widefat,
                    .uabg-wrap table.widefat thead,
                    .uabg-wrap table.widefat tbody,
                    .uabg-wrap table.widefat tr,
                    .uabg-wrap table.widefat td {
                        display: block;
                        width: 100%;
                    }

                    .uabg-wrap table.widefat thead {
                        display: none;
                    }

                    .uabg-wrap table.widefat tr {
                        background: #fff;
                        border: 1px solid #ccd0d4;
                        border-radius: 6px;
                        margin-bottom: 12px;
                        padding: 8px;
                    }

                    .uabg-wrap table.widefat td {
                        display: flex;
                        flex-wrap: wrap;
                        gap: 8px;
                        border: 0;
                        border-bottom: 1px solid #eee;
                        padding: 9px 5px;
                        min-width: 0;
                    }

                    .uabg-wrap table.widefat td:last-child {
                        border-bottom: 0;
                    }

                    .uabg-wrap table.widefat td:before {
                        content: attr(data-label);
                        font-weight: 700;
                        flex: 0 0 90px;
                        max-width: 90px;
                    }

                    .uabg-wrap table.widefat td > * {
                        max-width: 100%;
                    }

                    .uabg-file {
                        min-width: 0;
                        flex: 1 1 150px;
                    }
                }
            </style>

            <h1>
                <span class="dashicons dashicons-shield"></span>
                <?php echo esc_html(self::t('title')); ?>
                <small>v<?php echo esc_html(self::VERSION); ?></small>
            </h1>

            <?php if ($notice): ?>
                <div class="notice notice-info is-dismissible">
                    <p><?php echo esc_html($notice); ?></p>
                </div>
            <?php endif; ?>

            <div class="uabg-panel uabg-pro">

                <?php if ($is_pro): ?>

                    <div style="width:100%;">
                        <strong style="color:#067647;font-size:17px;">
                            ✓ <?php echo esc_html(self::t('pro_active')); ?> — <?php echo strpos(get_locale(), 'uk') === 0 ? 'довічний безлімітний доступ' : 'Lifetime unlimited access'; ?>
                        </strong>
                        <p><?php echo strpos(get_locale(), 'uk') === 0 ? 'Оплату підтверджено через Freemius. Обмеження на кількість сканувань знято.' : 'Payment confirmed through Freemius. Scan limits are removed.'; ?></p>
                    </div>

                <?php else: ?>

                    <div style="width:100%;">
                        <div class="notice notice-info inline" style="margin:0 0 12px;padding:1px 12px;">
                            <p>
                                <?php if (strpos(get_locale(), 'uk') === 0): ?>
                                    <strong>Безкоштовно:</strong> 5 повних сканувань на цьому сайті. Після їх використання для наступних сканувань потрібен PRO.
                                <?php else: ?>
                                    <strong>Free:</strong> 5 full scans on this website. PRO is required for further scans after the free allowance is used.
                                <?php endif; ?>
                            </p>
                        </div>

                        <p style="font-size:16px;margin:8px 0 14px;">
                            <strong>
                                <?php echo esc_html(self::t('scans_left')); ?>
                                <?php echo esc_html(max(0, $free_scans)); ?> / <?php echo (int) self::FREE_SCAN_LIMIT; ?>
                            </strong>
                        </p>

                        <?php if ($free_scans <= 0): ?>
                            <p style="color:#b32d2e;font-weight:600;">
                                <?php echo strpos(get_locale(), 'uk') === 0
                                    ? 'Безкоштовні сканування закінчилися. Придбайте довічний PRO, щоб продовжити роботу.'
                                    : 'Your free scans have been used. Purchase Lifetime PRO to continue.'; ?>
                            </p>
                        <?php endif; ?>

                        <div style="border:1px solid #dcdcde;border-radius:6px;padding:14px;margin:12px 0;background:#f6f7f7;">
                            <p style="font-size:17px;margin:0 0 8px;">
                                <strong><?php echo strpos(get_locale(), 'uk') === 0 ? 'UA Backdoor Guard — довічний PRO' : 'UA Backdoor Guard — Lifetime PRO'; ?></strong>
                            </p>
                            <p style="font-size:22px;font-weight:700;margin:0 0 10px;color:#135e96;">
                                <?php echo $pro_price ? esc_html($pro_price) : (strpos(get_locale(), 'uk') === 0 ? 'Ціна завантажується з UA Pay Box…' : 'Loading price from UA Pay Box…'); ?>
                            </p>
                            <ul style="list-style:disc;padding-left:22px;margin:8px 0;">
                                <li><?php echo strpos(get_locale(), 'uk') === 0 ? 'Разова оплата — без щомісячних або щорічних списань.' : 'One-time payment — no monthly or yearly charges.'; ?></li>
                                <li><?php echo strpos(get_locale(), 'uk') === 0 ? 'Довічний безлімітний доступ до сканувань на цьому сайті.' : 'Lifetime unlimited scans on this website.'; ?></li>
                                <li><?php echo strpos(get_locale(), 'uk') === 0 ? 'Автоматична активація після підтвердження платежу Freemius через UA Pay Box.' : 'Automatic activation after Freemius payment confirmation through UA Pay Box.'; ?></li>
                                <li><?php echo strpos(get_locale(), 'uk') === 0 ? 'Ліцензійний ключ вводити не потрібно.' : 'No license key entry is required.'; ?></li>
                            </ul>
                            <p style="font-size:12px;color:#646970;margin:8px 0 12px;">
                                <?php
                                echo strpos(get_locale(), 'uk') === 0
                                    ? 'Оплата обробляється Freemius. Ціна в гривнях надходить з UA Pay Box та перераховується за актуальним курсом НБУ. Для автоматичного підтвердження використовується email адміністратора WordPress: '
                                    : 'Payments are processed by Freemius. The UAH price is supplied by UA Pay Box and converted using the current NBU rate. WordPress administrator email used for purchase verification: ';
                                ?>
                                <strong><?php echo esc_html(get_option('admin_email')); ?></strong>
                            </p>

                            <?php $checkout_url = ua_backdoor_guard_checkout_url(); $privat_url = ua_backdoor_guard_privat_url(); ?>
                            <?php if (($checkout_url || $privat_url) && $pro_price): ?>
                                <?php if ($checkout_url): ?>
                                    <a href="<?php echo esc_url($checkout_url); ?>" class="button button-primary" target="_blank" rel="noopener noreferrer" style="background:#135e96;border-color:#135e96;min-height:38px;line-height:36px;padding:0 18px;">
                                        <?php echo strpos(get_locale(), 'uk') === 0 ? 'Придбати через Freemius' : 'Buy with Freemius'; ?> — <?php echo esc_html($pro_price); ?>
                                    </a>
                                <?php endif; ?>
                                <?php if ($privat_url): ?>
                                    <a href="<?php echo esc_url($privat_url); ?>" class="button" target="_blank" rel="noopener noreferrer" style="min-height:38px;line-height:36px;padding:0 18px;">
                                        <?php echo strpos(get_locale(), 'uk') === 0 ? 'Оплатити через Приват Конверт' : 'Pay with Privat Konvert'; ?>
                                    </a>
                                <?php endif; ?>
                            <?php else: ?>
                                <p style="color:#b32d2e;font-weight:600;">
                                    <?php echo strpos(get_locale(), 'uk') === 0
                                        ? 'Оплата тимчасово недоступна: перевірте налаштування Freemius або Приват Конверта для UA Backdoor Guard у UA Pay Box.'
                                        : 'Checkout is temporarily unavailable. Check the Freemius or Privat Konvert settings for UA Backdoor Guard in UA Pay Box.'; ?>
                                </p>
                            <?php endif; ?>

                            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:12px;">
                                <input type="hidden" name="action" value="uabg_check_payment">
                                <?php wp_nonce_field('uabg_check_payment'); ?>
                                <button type="submit" class="button button-secondary">
                                    <?php echo strpos(get_locale(), 'uk') === 0 ? 'Я вже оплатив — перевірити та активувати PRO' : 'I have paid — check and activate PRO'; ?>
                                </button>
                            </form>
                        </div>
                    </div>

                <?php endif; ?>
            </div>

            <div class="uabg-panel">

                <h3>
                    <?php echo esc_html(self::t('defense_active')); ?>:

                    <span style="color:<?php echo $defense_on ? 'green' : 'red'; ?>">
                        <?php echo esc_html(
                            $defense_on
                                ? self::t('defense_on')
                                : self::t('defense_off')
                        ); ?>
                    </span>
                </h3>

                <form method="post"
                      action="<?php echo esc_url(admin_url('admin-post.php')); ?>">

                    <input type="hidden"
                           name="action"
                           value="uabg_toggle_defense">

                    <?php wp_nonce_field('uabg_toggle_defense'); ?>

                    <button class="button">
                        <?php echo esc_html(
                            $defense_on
                                ? 'Вимкнути захист'
                                : 'Увімкнути захист'
                        ); ?>
                    </button>

                </form>

            </div>

            <?php if (!$is_pro && $free_scans <= 0 && !$is_running): ?>

                <div class="notice notice-error">
                    <p>Ліміт безкоштовних сканувань вичерпано. Придбайте PRO.</p>
                </div>

            <?php elseif ($is_running): ?>

                <div id="uabg-progress-wrap" class="uabg-panel">

                    <div class="uabg-progress">
                        <div id="uabg-progress-bar"
                             class="uabg-progress-bar"></div>
                    </div>

                    <p id="uabg-progress-text">Обробка...</p>

                </div>

            <?php else: ?>

                <div class="uabg-actions">

                    <form method="post"
                          action="<?php echo esc_url(admin_url('admin-post.php')); ?>">

                        <input type="hidden"
                               name="action"
                               value="uabg_scan_start">

                        <?php wp_nonce_field('uabg_scan_start'); ?>

                        <button class="button button-primary">
                            <?php echo esc_html(self::t('scan_btn')); ?>
                        </button>

                    </form>

                </div>

            <?php endif; ?>

            <?php if (!empty($report['created'])): ?>

                <hr>

                <h2>Результати сканування</h2>

                <div class="uabg-panel">

                    <p>
                        <strong><?php echo esc_html(self::t('scanned')); ?>:</strong>
                        <?php echo (int) ($report['files_scanned'] ?? 0); ?>

                        |

                        <strong><?php echo esc_html(self::t('findings')); ?>:</strong>
                        <?php echo count($report['findings'] ?? array()); ?>
                    </p>

                    <?php if (!empty($report['truncated'])): ?>
                        <p class="notice notice-warning">
                            Досягнуто встановленого ліміту файлів сканування.
                        </p>
                    <?php endif; ?>

                </div>

                <?php self::render_findings($report['findings'] ?? array()); ?>

                <?php
                self::render_summary_section(
                    'Адміністратори',
                    $report['admins'] ?? array()
                );

                self::render_summary_section(
                    'Підозрілі записи БД',
                    $report['database'] ?? array()
                );

                self::render_summary_section(
                    'WP-Cron',
                    $report['cron'] ?? array()
                );

                self::render_summary_section(
                    'Журнал сервера',
                    $report['logs'] ?? array()
                );

                self::render_summary_section(
                    'Додаткові відомості',
                    $report['notes'] ?? array()
                );

                self::render_summary_section(
                    'Перевірка контрольних сум ядра WordPress',
                    $report['core_integrity'] ?? array()
                );
                ?>

                <div class="uabg-panel">

                    <h3>Керування звітом</h3>

                    <div class="uabg-actions">

                        <form method="post"
                              action="<?php echo esc_url(admin_url('admin-post.php')); ?>">

                            <input type="hidden"
                                   name="action"
                                   value="uabg_export">

                            <?php wp_nonce_field('uabg_export'); ?>

                            <button class="button button-primary">
                                <span class="dashicons dashicons-download"></span>
                                Завантажити звіт JSON
                            </button>

                        </form>

                        <form method="post"
                              action="<?php echo esc_url(admin_url('admin-post.php')); ?>"
                              onsubmit="return confirm('Ви впевнені, що хочете очистити результати сканування?');">

                            <input type="hidden"
                                   name="action"
                                   value="uabg_clear">

                            <?php wp_nonce_field('uabg_clear'); ?>

                            <button class="button button-secondary">
                                Очистити результати сканування
                            </button>

                        </form>

                    </div>

                </div>

            <?php endif; ?>

            <?php if ($is_running): ?>

                <script>
                document.addEventListener('DOMContentLoaded', function() {

                    var offset = <?php echo (int) ($state['offset'] ?? 0); ?>;
                    var total = <?php echo (int) ($state['total'] ?? 0); ?>;

                    var progressBar = document.getElementById('uabg-progress-bar');
                    var progressText = document.getElementById('uabg-progress-text');

                    function doBatch() {

                        var data = {
                            action: 'uabg_ajax_scan',
                            nonce: '<?php echo esc_js(wp_create_nonce('uabg_ajax_scan')); ?>',
                            batch_size: <?php echo (int) $settings['batch_size']; ?>
                        };

                        fetch(ajaxurl, {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/x-www-form-urlencoded'
                            },
                            body: new URLSearchParams(data)
                        })
                        .then(function(r) {
                            return r.json();
                        })
                        .then(function(res) {

                            if (res.success) {

                                offset = res.data.offset;
                                total = res.data.total;

                                var pct = total > 0
                                    ? Math.min(100, Math.round(offset / total * 100))
                                    : 100;

                                progressBar.style.width = pct + '%';

                                progressText.innerText = res.data.phase === 'indexing'
                                    ? 'Індексація файлів: ' + (res.data.indexed || 0) + ' знайдено'
                                    : 'Оброблено ' + offset + ' з ' + total + ' (' + pct + '%)';

                                if (res.data.running) {
                                    setTimeout(doBatch, 150);
                                } else {
                                    progressText.innerText =
                                        'Сканування завершено! Оновлюємо сторінку...';

                                    setTimeout(function() {
                                        location.reload();
                                    }, 1200);
                                }

                            } else {

                                progressText.innerText =
                                    'Помилка: ' + (res.data || 'Невідома помилка');
                            }

                        })
                         .catch(function(error) {
                            progressText.innerText = 'Помилка AJAX: ' + (error && error.message ? error.message : 'запит не виконано') + '. Сканування зупинено. Оновіть сторінку та запустіть знову.';
                        });
                    }

                    doBatch();
                });
                </script>

            <?php endif; ?>

        </div>

        <?php
    }

    /* =====================================================
     * FINDINGS — RESPONSIVE TABLE
     * =================================================== */

    private static function render_findings($findings) {

        if (empty($findings)) {
            echo '<p>Підозрілих файлів не знайдено.</p>';
            return;
        }

        echo '<table class="widefat striped">';

        echo '<thead><tr>';
        echo '<th>Рівень</th>';
        echo '<th>Файл</th>';
        echo '<th>Опис</th>';
        echo '<th>Дія</th>';
        echo '</tr></thead><tbody>';

        foreach ($findings as $f) {

            echo '<tr>';

            echo '<td data-label="Рівень">';
            echo self::severity_badge($f['severity'] ?? '');
            echo '</td>';

            echo '<td data-label="Файл">';
            echo '<code class="uabg-file">';
            echo esc_html($f['path'] ?? '');
            echo '</code>';
            echo '</td>';

            echo '<td data-label="Опис">';
            echo esc_html($f['message'] ?? '');
            echo '</td>';

            echo '<td data-label="Дія">';

            if (
                !empty($f['quarantinable']) &&
                !empty($f['absolute']) &&
                file_exists($f['absolute'])
            ) {

                echo '<form method="post" action="' .
                    esc_url(admin_url('admin-post.php')) . '">';

                echo '<input type="hidden" name="action" value="uabg_quarantine">';

                echo '<input type="hidden" name="path" value="' .
                    esc_attr($f['absolute']) . '">';

                wp_nonce_field(
                    'uabg_quarantine_' . hash('sha256', $f['absolute'])
                );

                echo '<button class="button button-secondary">Карантин</button>';

                echo '</form>';

            } else {

                echo '—';
            }

            echo '</td>';

            echo '</tr>';
        }

        echo '</tbody></table>';
    }

    private static function severity_badge($sev) {

        $map = array(
            'critical' => array('#b32d2e', 'Критично'),
            'warning' => array('#996800', 'Підозріло'),
            'info' => array('#2271b1', 'Інфо')
        );

        $m = isset($map[$sev])
            ? $map[$sev]
            : array('#555', 'Невідомо');

        return '<span style="padding:3px 7px;background:' .
            esc_attr($m[0]) .
            ';color:#fff;border-radius:3px">' .
            esc_html($m[1]) .
            '</span>';
    }

    private static function render_summary_section($title, $items) {

        echo '<h3>' . esc_html($title) . '</h3>';

        if (empty($items)) {
            echo '<p>Нічого не виявлено.</p>';
            return;
        }

        echo '<ul style="list-style:disc;padding-left:22px;overflow-wrap:anywhere;">';

        foreach ($items as $item) {

            echo '<li>';

            echo esc_html(
                is_array($item)
                    ? wp_json_encode($item, JSON_UNESCAPED_UNICODE)
                    : $item
            );

            echo '</li>';
        }

        echo '</ul>';
    }

    /* =====================================================
     * SCAN START
     * =================================================== */

    public static function handle_scan_start() {
        if(!current_user_can('manage_options'))wp_die('Access Denied');
        check_admin_referer('uabg_scan_start');
        $old=get_option(self::OPTION_SCAN_STATE,array());
        if(!empty($old['running'])&&!empty($old['updated'])&&time()-(int)$old['updated']<600){wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard'));exit;}
        $is_pro=ua_backdoor_guard_is_pro();$free=(int)get_option(self::OPTION_FREE_SCANS,self::FREE_SCAN_LIMIT);
        if(!$is_pro&&$free<=0)wp_die('Free scan allowance exhausted.');
        $settings=wp_parse_args(get_option(self::OPTION_SETTINGS,array()),array('scan_limit'=>30000,'batch_size'=>150,'extensions'=>'php,php3,php4,php5,php7,php8,phtml,phar,pht,phps,inc,suspected,htaccess,user.ini,jpg,jpeg,png,gif,ico','exclude_dirs'=>'cache,upgrade,ua-bg-quarantine'));
        $limit=$is_pro?PHP_INT_MAX:max(500,min(50000,(int)$settings['scan_limit']));
        $qdir=self::quarantine_dir();$queue=$qdir.'/scan-'.wp_generate_password(12,false,false).'.jsonl';
        if(false===file_put_contents($queue,'',LOCK_EX))wp_die('Unable to create protected scan queue.');
        $root=realpath(ABSPATH);if(!$root)wp_die('WordPress root is unavailable.');
        update_option(self::OPTION_REPORT,array('created'=>current_time('mysql'),'files_scanned'=>0,'truncated'=>false,'findings'=>array(),'admins'=>array(),'cron'=>array(),'database'=>array(),'logs'=>array(),'notes'=>self::environment_notes()),false);
        update_option(self::OPTION_SCAN_STATE,array('running'=>true,'phase'=>'indexing','queue_file'=>$queue,'dir_queue'=>array($root),'indexed'=>0,'offset'=>0,'byte_offset'=>0,'total'=>0,'updated'=>time(),'batch_size'=>max(25,min(250,(int)$settings['batch_size'])),'file_limit'=>$limit,'extensions'=>array_filter(array_map('trim',explode(',',strtolower($settings['extensions'])))),'exclude_dirs'=>array_filter(array_map('trim',explode(',',strtolower($settings['exclude_dirs'])))),'free_scan_pending'=>!$is_pro),false);
        wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard&scan=started'));exit;
    }

    public static function handle_ajax_scan() {

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Access Denied');
        }

        check_ajax_referer('uabg_ajax_scan', 'nonce');

        @set_time_limit(120);

        self::process_batch(
            isset($_POST['batch_size'])
                ? max(1, min(1000, (int) $_POST['batch_size']))
                : 300
        );

        $state = get_option(self::OPTION_SCAN_STATE, array());

        wp_send_json_success(
            array(
                'running' => !empty($state['running']),
                'offset' => (int) ($state['offset'] ?? 0),
                'total' => (int) ($state['total'] ?? 0),
                'phase' => isset($state['phase']) ? $state['phase'] : 'scanning',
                'indexed' => (int) ($state['indexed'] ?? 0)
            )
        );
    }

    private static function process_batch($batch) {
        $state=get_option(self::OPTION_SCAN_STATE,array());
        if(empty($state['running'])||empty($state['queue_file']))return;
        if(!empty($state['updated'])&&time()-(int)$state['updated']>600){$state['running']=false;$state['error']='Scan timed out';update_option(self::OPTION_SCAN_STATE,$state,false);return;}
        $batch=max(25,min(250,(int)$batch));$queue=$state['queue_file'];
        if(($state['phase']??'')==='indexing'){
            $indexedNow=0;$dirQueue=(array)($state['dir_queue']??array());$fh=@fopen($queue,'ab');
            if(!$fh){$state['running']=false;$state['error']='Queue unavailable';update_option(self::OPTION_SCAN_STATE,$state,false);return;}
            while($dirQueue&&$indexedNow<$batch*8&&(int)$state['indexed']<(int)$state['file_limit']){
                $dir=array_pop($dirQueue);if(!is_dir($dir)||!is_readable($dir))continue;
                $names=@scandir($dir);if(!is_array($names))continue;
                foreach($names as $name){
                    if($name==='.'||$name==='..')continue;$path=$dir.DIRECTORY_SEPARATOR.$name;
                    if(is_link($path))continue;
                    if(is_dir($path)){
                        $base=strtolower(basename($path));if(in_array($base,(array)$state['exclude_dirs'],true)||strpos($path,self::quarantine_dir())===0)continue;
                        $dirQueue[]=$path;continue;
                    }
                    if(!is_file($path))continue;$base=strtolower(basename($path));$ext=strtolower(pathinfo($base,PATHINFO_EXTENSION));$special=in_array($base,array('.htaccess','.user.ini'),true);
                    // Also inspect extensionless files that begin with a PHP opening tag (e.g. disguised root backdoors).
                    $extensionless_php = ($ext === '' && @filesize($path) > 0 && @filesize($path) <= 4194304 && is_readable($path) && strpos((string)@file_get_contents($path,false,null,0,4096),'<?php') !== false);
                    if(!$special&&!$extensionless_php&&!in_array($ext,(array)$state['extensions'],true))continue;
                    $real=realpath($path);if(!$real||strpos($real,self::quarantine_dir().DIRECTORY_SEPARATOR)===0)continue;
                    fwrite($fh,$real."\n");$state['indexed']++;$state['total']++;
                    if($state['indexed']>=(int)$state['file_limit']){$state['truncated']=true;$dirQueue=array();break;}
                    if($indexedNow++ >= $batch*8)break 2;
                }
            }
            fclose($fh);$state['dir_queue']=$dirQueue;$state['updated']=time();
            if(!$dirQueue)$state['phase']='scanning';
            if($state['phase']==='indexing'){update_option(self::OPTION_SCAN_STATE,$state,false);return;}
        }
        $report=get_option(self::OPTION_REPORT,array());$fh=@fopen($queue,'rb');
        if(!$fh){$state['running']=false;$state['error']='Scan queue unavailable';update_option(self::OPTION_SCAN_STATE,$state,false);return;}
        fseek($fh,(int)($state['byte_offset']??0));$done=0;
        while($done<$batch&&!feof($fh)){
            $before=ftell($fh);$path=trim((string)fgets($fh));if($path==='')break;$done++;
            if(is_file($path)&&is_readable($path)){$report['files_scanned']++;$found=self::inspect_file($path);if($found)foreach($found as $item)$report['findings'][]=$item;}
            $state['byte_offset']=ftell($fh);if($state['byte_offset']<=$before)break;
        }
        $finished=feof($fh)||(int)$state['offset']+$done>=(int)$state['total'];fclose($fh);
        $state['offset']=(int)$state['offset']+$done;$state['updated']=time();
        if($finished){
            $state['running']=false;$report['admins']=self::scan_admins();$report['cron']=self::scan_cron();$report['database']=self::scan_database();$report['core_integrity']=self::scan_core_integrity();$report['logs']=self::inspect_logs();
            if(!empty($state['free_scan_pending']))update_option(self::OPTION_FREE_SCANS,max(0,(int)get_option(self::OPTION_FREE_SCANS,self::FREE_SCAN_LIMIT)-1),false);
            @unlink($queue);unset($state['queue_file'],$state['dir_queue']);
            usort($report['findings'],function($a,$b){$rank=array('critical'=>0,'warning'=>1,'info'=>2);return ($rank[$a['severity']]??2)<=>($rank[$b['severity']]??2);});
        }
        update_option(self::OPTION_REPORT,$report,false);update_option(self::OPTION_SCAN_STATE,$state,false);
    }

    /* =====================================================
     * FILE SCANNER
     * =================================================== */

    private static function inspect_file($path) {
        $relative=self::relative_path($path);$name=strtolower(basename($path));$ext=strtolower(pathinfo($name,PATHINFO_EXTENSION));$size=@filesize($path);$findings=array();
        $critical=array('wp-config.php','index.php','wp-load.php','wp-settings.php','functions.php');$plugin=realpath(dirname(__FILE__));$real=realpath($path);
        if($plugin&&$real&&strpos($real,$plugin.DIRECTORY_SEPARATOR)===0)return null;
        $extensionless_php = ($ext === '' && $size > 0 && $size <= 4194304 && is_readable($path) && strpos((string)@file_get_contents($path,false,null,0,4096),'<?php') !== false);
        $php=in_array($ext,array('php','php3','php4','php5','php7','php8','phtml','phar','pht','phps','inc','suspected'),true) || $extensionless_php;$config=in_array($name,array('.htaccess','.user.ini'),true);$image=in_array($ext,array('jpg','jpeg','png','gif','ico'),true);
        if($php&&self::is_in_wp_root($path)){
            $known=array('index.php','wp-config.php','wp-load.php','wp-settings.php','wp-blog-header.php','wp-cron.php','wp-signup.php','wp-activate.php','wp-comments-post.php','wp-links-opml.php','wp-login.php','wp-mail.php','wp-trackback.php','xmlrpc.php','wp-config-sample.php');
            if(!in_array($name,$known,true))$findings[]=self::finding('critical',$relative,'Unexpected executable file in WordPress root.',$path,!in_array($name,$critical,true));
        }
        if($php&&self::is_under_uploads($path))$findings[]=self::finding('critical',$relative,'Executable PHP-like file in uploads.',$path,!in_array($name,$critical,true));
        if((($php&&$size>0&&$size<=4194304)||($config&&$size>0&&$size<=524288)||($image&&$size>0&&$size<=4194304))&&is_readable($path)){
            $content=@file_get_contents($path);
            if(is_string($content)){
                if($image&&preg_match('/<\?(?:php|=)/i',$content))$findings[]=self::finding('critical',$relative,'PHP code embedded in an image file.',$path,true);
                $rules=self::php_signature_rules();
                if($config)$rules['dangerous PHP handler directive']=array('severity'=>'critical','pattern'=>'/(?:AddHandler|AddType)\s+[^\n]*php|auto_prepend_file|auto_append_file|php_value\s+auto_(?:prepend|append)_file/i');
                foreach($rules as $label=>$rule)if(@preg_match($rule['pattern'],$content))$findings[]=self::finding($rule['severity'],$relative,'Detected: '.$label,$path,!in_array($name,$critical,true));
                if($php&&function_exists('token_get_all')&&strpos($content,'<?')!==false){
                    $tokens=token_get_all($content);$joined='';foreach($tokens as $token)$joined.=is_array($token)?$token[1]:$token;
                    if(preg_match('/\b(?:gzinflate|str_rot13|base64_decode)\s*\(/i',$joined)&&preg_match('/\b(?:eval|assert|create_function)\s*\(/i',$joined))$findings[]=self::finding('critical',$relative,'Obfuscated dynamic code execution pattern.',$path,!in_array($name,$critical,true));
                }
            }
        }
        return $findings? $findings:null;
    }

    private static function php_signature_rules() {

        return array(

            'eval від змінної' => array(
                'severity' => 'critical',
                'pattern' => '/eval\s*\(\s*\$[a-zA-Z_]\w*\s*\)/i'
            ),

            'hex2bin + eval' => array(
                'severity' => 'critical',
                'pattern' => '/hex2bin\s*\(.*?\).*?eval\s*\(/is'
            ),

            'curl_exec + eval' => array(
                'severity' => 'critical',
                'pattern' => '/curl_exec\s*\(.*?eval\s*\(/is'
            ),

            'create_function' => array(
                'severity' => 'critical',
                'pattern' => '/create_function\s*\(.*?gzuncompress/is'
            ),

            'request → execution' => array(
                'severity' => 'critical',
                'pattern' => '/(eval|assert|system|shell_exec|passthru)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i'
            ),

            'віддалений PHP-проксі з вимкненою TLS-перевіркою' => array(
                'severity' => 'critical',
                'pattern' => '/(?=.*CURLOPT_SSL_(?:VERIFYHOST|VERIFYPEER)\s*,\s*(?:0|false))(?=.*curl_exec\s*\()(?=.*HTTP_(?:REFERER|USER_AGENT))(?=.*(?:base64url_encode|base64_encode)\s*\()(?=.*echo\s+\$response\s*\[)(?=.*exit\s*\()/is'
            ),
        );
    }


    private static function scan_core_integrity() {
        global $wp_version;
        $items=array();
        if(!function_exists('get_core_checksums')) {
            $file=ABSPATH.'wp-admin/includes/update.php';
            if(is_file($file)) require_once $file;
        }
        if(!function_exists('get_core_checksums')) return array('WordPress core checksums unavailable on this installation.');
        $checksums=get_core_checksums($wp_version,get_locale());
        if(!is_array($checksums)||empty($checksums)) return array('Official WordPress checksum service unavailable; core integrity not verified.');
        foreach($checksums as $relative=>$expected) {
            $file=ABSPATH.ltrim($relative,'/');
            if(!is_file($file)) { $items[]='Missing WordPress core file: '.$relative; continue; }
            $actual=md5_file($file);
            if($actual && !hash_equals(strtolower((string)$expected),strtolower($actual))) $items[]='Modified WordPress core file: '.$relative;
        }
        return $items;
    }

    private static function finding($sev, $path, $msg, $abs, $quar) {

        return array(
            'severity' => $sev,
            'path' => $path,
            'message' => $msg,
            'absolute' => $abs,
            'quarantinable' => $quar
        );
    }

    private static function relative_path($path) {

        $root = rtrim(ABSPATH, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

        return strpos($path, $root) === 0
            ? str_replace(
                DIRECTORY_SEPARATOR,
                '/',
                substr($path, strlen($root))
            )
            : $path;
    }

    private static function is_under_uploads($path) {

        $u = wp_upload_dir();

        $base = realpath($u['basedir']);
        $real = realpath($path);

        return
            $base &&
            $real &&
            strpos($real, $base . DIRECTORY_SEPARATOR) === 0;
    }

    private static function is_in_wp_root($path) {

        $root = realpath(ABSPATH);

        $real = realpath($path);

        if (!$root || !$real) {
            return false;
        }

        $root = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

        return
            strpos($real, $root) === 0 &&
            strpos(
                substr($real, strlen($root)),
                DIRECTORY_SEPARATOR
            ) === false;
    }

    /* =====================================================
     * DATABASE / ADMINS / CRON
     * =================================================== */

    private static function scan_database() {

        global $wpdb;

        $items = array();

        $patterns = array(
            'iframe' => '/<iframe[^>]+src=[\'"]https?:\/\//i',
            'JS' => '/<script[^>]+src=[\'"]https?:\/\//i',
            'PHP eval' => '/<\?php\s*(?:eval|assert|base64_decode|system)/i'
        );

        $jobs = array(
            array($wpdb->options, 'option_name', 'option_value', 1000),
            array($wpdb->postmeta, 'meta_key', 'meta_value', 1000),
            array($wpdb->posts, 'ID', 'post_content', 1000)
        );

        foreach ($jobs as $job) {

            list($table, $c1, $c2, $limit) = $job;

            $rows = $wpdb->get_results(
                "SELECT `$c1` AS k, `$c2` AS v
                 FROM `$table`
                 ORDER BY `$c1` DESC
                 LIMIT " . (int) $limit,
                ARRAY_A
            );

            if (!$rows) {
                continue;
            }

            foreach ($rows as $row) {

                foreach ($patterns as $label => $pat) {

                    if (preg_match($pat, (string) $row['v'])) {

                        $items[] =
                            $table . ' / ' . $row['k'] . ': ' . $label;

                        break;
                    }
                }

                if (count($items) >= 50) {
                    return $items;
                }
            }
        }

        return $items;
    }

    private static function scan_admins() {

        $items = array();

        $users = get_users(
            array(
                'role' => 'administrator',
                'fields' => array(
                    'ID',
                    'user_login',
                    'user_email',
                    'user_registered'
                )
            )
        );

        $threshold = time() - 14 * DAY_IN_SECONDS;

        foreach ($users as $u) {

            $reg = strtotime($u->user_registered);

            $flag = ($reg && $reg > $threshold)
                ? ' [НОВИЙ]'
                : '';

            $items[] = sprintf(
                'ID %d | %s | %s | %s%s',
                $u->ID,
                $u->user_login,
                $u->user_email,
                $u->user_registered,
                $flag
            );
        }

        return $items;
    }

    private static function scan_cron() {
        $items=array(); $cron=_get_cron_array(); if(!is_array($cron)) return $items;
        global $wp_filter;
        foreach($cron as $timestamp=>$hooks) foreach($hooks as $hook=>$events){
            $callbacks=isset($wp_filter[$hook]) && is_object($wp_filter[$hook]) ? $wp_filter[$hook]->callbacks : array();
            if(!$callbacks){$items[]='Scheduled hook: '.$hook.' (callback unavailable for reflection)';continue;}
            foreach($callbacks as $priority=>$list) foreach($list as $entry){
                $cb=$entry['function']??null; $ref=null;
                try{
                    if(is_array($cb)&&count($cb)===2)$ref=new ReflectionMethod($cb[0],$cb[1]);
                    elseif($cb instanceof Closure)$ref=new ReflectionFunction($cb);
                    elseif(is_string($cb)&&function_exists($cb))$ref=new ReflectionFunction($cb);
                    if(!$ref)continue;
                    $file=$ref->getFileName()?:'internal';$normalized=wp_normalize_path($file);$root=wp_normalize_path(ABSPATH);
                    if(strpos($normalized,$root)!==0||preg_match('/(uploads|cache|tmp|quarantine)/i',$normalized))$items[]='Hook '.$hook.' → '.$file.':'.($ref->getStartLine()?:0);
                }catch(Throwable $e){continue;}
            }
        }
        return array_slice(array_unique($items),0,200);
    }

    private static function inspect_logs() {
        $candidates=array();
        $configured=ini_get('error_log');if($configured&&is_file($configured))$candidates[]=$configured;
        foreach(array(ABSPATH.'error_log',WP_CONTENT_DIR.'/debug.log',ABSPATH.'access.log',ABSPATH.'logs/access.log') as $candidate)if(is_file($candidate))$candidates[]=$candidate;
        $out=array();$candidates=array_unique($candidates);
        foreach($candidates as $file){if(!is_readable($file)||filesize($file)>20*1024*1024)continue;$lines=@file($file,FILE_IGNORE_NEW_LINES);if(!is_array($lines))continue;$matches=0;foreach(array_slice($lines,-1000) as $line)if(preg_match('/(?:base64_decode|eval\\s*\\(|wp-config\\.php|\\.php\\s+HTTP|union\\s+select|shell_exec)/i',$line))$matches++;$out[]=basename($file).': '.$matches.' suspicious entries in last 1000 lines';}
        return $out? $out:array('No readable standard access/error log found; configure the web server log path to enable log inspection.');
    }

    private static function environment_notes() {

        global $wp_version;

        return array(
            'WordPress: ' . $wp_version,
            'PHP: ' . PHP_VERSION
        );
    }

    /* =====================================================
     * QUARANTINE
     * =================================================== */

    public static function handle_quarantine() {
        if(!current_user_can('manage_options'))wp_die('Access Denied');
        $path=isset($_POST['path'])?wp_unslash($_POST['path']):'';
        check_admin_referer('uabg_quarantine_'.hash('sha256',$path));
        $real=realpath($path);$root=realpath(ABSPATH);$plugin=realpath(dirname(__FILE__));
        $critical=array('wp-config.php','index.php','wp-load.php','wp-settings.php','functions.php');
        if(!$real||!$root||!is_file($real)||is_link($path)||strpos($real,rtrim($root,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR)!==0||in_array(strtolower(basename($real)),$critical,true)||( $plugin && strpos($real,$plugin.DIRECTORY_SEPARATOR)===0))wp_die('Protected or invalid path; quarantine refused.');
        $theme=wp_get_theme();$theme_functions=realpath(get_theme_file_path('functions.php'));
        if($theme_functions&&$real===$theme_functions)wp_die('Active theme functions.php is protected.');
        $dir=self::quarantine_dir();$id=gmdate('Ymd-His').'-'.substr(hash('sha256',$real.microtime(true)),0,10);$dest=$dir.'/'.$id.'.quarantined';
        if(!@rename($real,$dest))wp_die('Unable to move file to quarantine.');
        $meta=wp_json_encode(array('orig'=>$real,'time'=>time()));
        if(false===file_put_contents($dir.'/'.$id.'.json',$meta,LOCK_EX)){@rename($dest,$real);wp_die('Unable to write quarantine metadata; original file restored.');}
        wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard-quarantine&quarantined=1'));exit;
    }

    public static function handle_restore() {
        if(!current_user_can('manage_options'))wp_die('Access Denied');
        $file=isset($_POST['file'])?sanitize_file_name(wp_unslash($_POST['file'])):'';
        check_admin_referer('uabg_restore_'.$file);
        $dir=self::quarantine_dir();$meta_file=$dir.'/'.$file.'.json';$meta=json_decode((string)@file_get_contents($meta_file),true);$root=realpath(ABSPATH);
        $orig=!empty($meta['orig'])?wp_normalize_path($meta['orig']):'';
        if(!$meta||!$root||!$orig||strpos($orig,trailingslashit(wp_normalize_path($root)))!==0||file_exists($orig)||!is_file($dir.'/'.$file.'.quarantined'))wp_die('Restore validation failed.');
        wp_mkdir_p(dirname($orig));if(!@rename($dir.'/'.$file.'.quarantined',$orig))wp_die('Unable to restore file.');
        @unlink($meta_file);wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard-quarantine&restored=1'));exit;
    }

    private static function list_quarantine_files() {
        $res=array();$dir=self::quarantine_dir();
        foreach(glob($dir.'/*.json')?:array() as $f){$meta=json_decode((string)@file_get_contents($f),true);if(!$meta)continue;$id=basename($f,'.json');$q=$dir.'/'.$id.'.quarantined';$res[]=array('name'=>$id,'orig'=>$meta['orig']??'','time'=>(int)($meta['time']??0),'size'=>is_file($q)?filesize($q):0,'snippet'=>is_readable($q)?substr((string)file_get_contents($q),0,500):'');}
        return $res;
    }

    /* =====================================================
     * EXPORT / CLEAR / SETTINGS
     * =================================================== */

    public static function handle_export() {

        if (!current_user_can('manage_options')) {
            wp_die('Access Denied');
        }

        check_admin_referer('uabg_export');

        $report = get_option(self::OPTION_REPORT, array());

        nocache_headers();

        header('Content-Type: application/json; charset=utf-8');

        header(
            'Content-Disposition: attachment; filename="uabg-report.json"'
        );

        echo wp_json_encode(
            $report,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE
        );

        exit;
    }

    public static function handle_clear() {

        if (!current_user_can('manage_options')) {
            wp_die('Access Denied');
        }

        check_admin_referer('uabg_clear');

        delete_option(self::OPTION_REPORT);

        delete_option(self::OPTION_SCAN_STATE);

        wp_safe_redirect(
            admin_url('admin.php?page=ua-backdoor-guard&cleared=1')
        );

        exit;
    }

    public static function handle_settings() {

        if (!current_user_can('manage_options')) {
            wp_die('Access Denied');
        }

        check_admin_referer('uabg_save_settings');

        update_option(
            self::OPTION_SETTINGS,
            array(
                'scan_limit' => isset($_POST['scan_limit'])
                    ? max(500, min(50000, (int) $_POST['scan_limit']))
                    : 30000,

                'batch_size' => isset($_POST['batch_size'])
                    ? max(1, min(1000, (int) $_POST['batch_size']))
                    : 300
            )
        );

        wp_safe_redirect(
            admin_url('admin.php?page=ua-backdoor-guard&settings=saved')
        );

        exit;
    }
}

/* =========================================================
 * DEFENSE TOGGLE
 * ======================================================= */

add_action('admin_post_uabg_toggle_defense', function() {

    if (!current_user_can('manage_options')) {
        wp_die('Access Denied');
    }

    check_admin_referer('uabg_toggle_defense');

    $current = get_option('uabg_active_defense', 1);

    update_option('uabg_active_defense', $current ? 0 : 1);

    wp_safe_redirect(
        admin_url('admin.php?page=ua-backdoor-guard&defense=toggled')
    );

    exit;
});

/* =========================================================
 * START
 * ======================================================= */

register_activation_hook(
    __FILE__,
    array('UA_Backdoor_Guard', 'activate')
);

UA_Backdoor_Guard::init();

require_once __DIR__ . '/includes/class-uabg-enhancements.php';
require_once __DIR__ . '/includes/class-uabg-advanced-tools.php';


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
                    'ua-backdoor-guard',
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
                'enabled' => 1, 'html' => '', 'url' => '', 'image_id' => 0, 'project_id' => 0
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

        private static function remote_project_ad($slug) {
            $url = 'https://uaserver.pp.ua/wp-json/uapm/v1/ad/' . rawurlencode((string) $slug);
            $response = wp_remote_get($url, array(
                'timeout' => 5,
                'redirection' => 2,
                'headers' => array('Accept' => 'application/json', 'User-Agent' => 'UA-Backdoor-Guard-Admin-Ads/3.5.2')
            ));
            if (is_wp_error($response) || 200 !== (int) wp_remote_retrieve_response_code($response)) return null;
            $payload = json_decode((string) wp_remote_retrieve_body($response), true);
            if (!is_array($payload) || empty($payload['active']) || empty($payload['html'])) return null;
            return array('banner_html' => wp_kses_post((string) $payload['html']), 'banner_image' => '', 'target_url' => '');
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
            if (!current_user_can('manage_options') || !function_exists('get_current_screen')) return;
            $screen = get_current_screen();
            if (!$screen || false === strpos((string)$screen->id, 'ua-backdoor-guard')) return;
            $o = wp_parse_args((array) get_option(self::option_key($slug), array()), array('enabled' => 1, 'html' => '', 'url' => '', 'image_id' => 0, 'project_id' => 0));
            if (empty($o['enabled'])) return;
            $ad = self::remote_project_ad($slug);
            if (!$ad) $ad = self::project_ad(absint($o['project_id'] ?? 0));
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
            if (!$html) return;
            $uk = strpos((string)get_locale(), 'uk') === 0;
            echo '<div class="ua-tools-admin-promo" style="box-sizing:border-box;margin:24px 20px 12px 0;padding:14px 18px;background:#fff;border:1px solid #dcdcde;border-radius:8px;display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap">';
            
            if ($html) echo '<div style="flex:1;min-width:240px;text-align:center">' . $html . '</div>';
            echo '</div>';
        }
    }
    add_action('admin_init', array('UA_Tools_Admin_Promo', 'register_settings'), 20);
}

if (class_exists('UA_Tools_Admin_Promo')) { UA_Tools_Admin_Promo::boot('ua-backdoor-guard', 'UA Backdoor Guard', 'ua-backdoor-guard'); }

require_once __DIR__ . '/includes/class-uabg-hardened.php';
