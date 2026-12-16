<?php
if (!defined('ABSPATH')) exit;

final class UABG_Enhancements {
    public static function boot() {
        add_action('admin_menu', array(__CLASS__, 'menus'), 99);
        add_action('wp_login_failed', array(__CLASS__, 'login_failed'));
        add_filter('authenticate', array(__CLASS__, 'check_login_ban'), 1, 3);
        add_filter('map_meta_cap', array(__CLASS__, 'restrict_file_editor'), 10, 3);
        add_filter('xmlrpc_enabled', array(__CLASS__, 'xmlrpc_setting'));
        add_action('admin_init', array(__CLASS__, 'protect_uploads'), 1);
        add_action('init', array(__CLASS__, 'waf'), 1);
        add_action('admin_post_uabge_restore', array(__CLASS__, 'restore'));
        add_action('admin_post_uabge_delete', array(__CLASS__, 'delete_quarantined'));
        add_action('admin_post_uabge_save', array(__CLASS__, 'save_settings'));
        add_action('admin_post_uabge_save_hardening', array(__CLASS__, 'save_hardening'));
        add_action('admin_post_uabge_clear_log', array(__CLASS__, 'clear_log'));
    }

    public static function menus() {
        add_submenu_page('ua-backdoor-guard', 'Quarantine', 'Quarantine', 'manage_options', 'uabg-quarantine', array(__CLASS__, 'quarantine_page'));
        add_submenu_page('ua-backdoor-guard', 'Firewall Log', 'Firewall Log', 'manage_options', 'uabg-firewall-log', array(__CLASS__, 'log_page'));
        add_submenu_page('ua-backdoor-guard', 'Settings', 'Settings', 'manage_options', 'uabg-settings', array(__CLASS__, 'settings_page'));
    }


    private static function client_ip() {
        $candidates=array($_SERVER['HTTP_CF_CONNECTING_IP']??'',$_SERVER['REMOTE_ADDR']??'');
        foreach($candidates as $ip)if(filter_var($ip,FILTER_VALIDATE_IP))return $ip;
        return '';
    }
    public static function login_failed($username) {
        $ip=self::client_ip();if(!$ip)return;
        $key='uabge_login_fail_'.md5($ip);$count=(int)get_transient($key)+1;
        set_transient($key,$count,15*MINUTE_IN_SECONDS);
        if($count>=10)set_transient('uabge_login_ban_'.md5($ip),1,30*MINUTE_IN_SECONDS);
    }
    public static function check_login_ban($user,$username,$password) {
        $ip=self::client_ip();
        if($ip&&get_transient('uabge_login_ban_'.md5($ip)))return new WP_Error('uabge_login_blocked','Too many failed login attempts. Try again later.');
        return $user;
    }
    public static function restrict_file_editor($caps,$cap,$user_id) {
        if(get_option('uabg_disable_file_editor',1)&&in_array($cap,array('edit_themes','edit_plugins'),true))return array('do_not_allow');
        return $caps;
    }
    public static function xmlrpc_setting($enabled) {
        return get_option('uabg_block_xmlrpc',0)?false:$enabled;
    }

    private static function qdir() { return WP_CONTENT_DIR . '/ua-bg-quarantine'; }

    public static function protect_uploads() {
        if (!get_option('uabg_active_defense', 1)) return;
        $u = wp_upload_dir();
        if (empty($u['basedir']) || !is_dir($u['basedir']) || !wp_is_writable($u['basedir'])) return;
        $file = trailingslashit($u['basedir']) . '.htaccess';
        $marker = '# UA Backdoor Guard - deny executable uploads';
        $rules = "\n".$marker."\n<FilesMatch \"\\.(?i:php[0-9]*|phtml|phar|pht|phps|inc)$\">\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n</FilesMatch>\n";
        $current = is_file($file) ? (string) @file_get_contents($file) : '';
        if (strpos($current, $marker) === false) @file_put_contents($file, $current.$rules, LOCK_EX);
    }

    public static function waf() {
        if (!get_option('uabg_active_defense', 1) || (defined('WP_CLI') && WP_CLI)) return;
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '';
        $decoded = $uri;
        for ($i=0; $i<2; $i++) { $next = rawurldecode($decoded); if ($next === $decoded) break; $decoded = $next; }
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        $admin_write = is_admin() && in_array($method, array('POST','PUT','PATCH'), true);
        $bad = preg_match('/(?:<\?php|\bunion\s+(?:all\s+)?select\b|\.\.\/\.\.\/|auto_prepend_file)/i', $decoded);
        if (!$admin_write) {
            $payload = '';
            foreach (array($_GET, $_POST, $_COOKIE, array('user_agent'=>$_SERVER['HTTP_USER_AGENT']??'')) as $input) if ($input) $payload .= ' '.substr(wp_json_encode($input),0,8000);
            $payload = rawurldecode($payload);
            $bad = $bad || preg_match('/(?:<\?php|\beval\s*\(\s*(?:base64_decode|gzinflate)|\b(?:shell_exec|passthru|system)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|\bunion\s+select\b)/i', $payload);
        }
        if (preg_match('~(?:^|/)wp-config\.php(?:$|[/?])~i', $decoded)) $bad = true;
        if ($bad) {
            self::log('WAF signature match', substr($decoded,0,400));
            wp_die('Access denied by UA Backdoor Guard.', '403 Forbidden', array('response'=>403));
        }
        $ip = self::client_ip();
        if ($ip && get_transient('uabge_ban_'.md5($ip))) wp_die('Temporarily blocked by UA Backdoor Guard.', '403 Forbidden', array('response'=>403));
    }

    private static function log($type,$uri='') {
        $ip = self::client_ip();
        $key = 'uabge_log_lock';
        if (get_transient($key)) return;
        set_transient($key,1,2);
        $log = get_option('uabg_active_defense_log',array());
        if (!is_array($log)) $log = array();
        array_unshift($log,array('date'=>current_time('mysql'),'type'=>sanitize_text_field($type),'uri'=>sanitize_text_field($uri),'ip'=>$ip));
        update_option('uabg_active_defense_log',array_slice($log,0,50),false);
        if ($ip) {
            $rk = 'uabge_rate_'.md5($ip);
            $n = (int)get_transient($rk)+1;
            set_transient($rk,$n,15*MINUTE_IN_SECONDS);
            if ($n >= 15) set_transient('uabge_ban_'.md5($ip),1,15*MINUTE_IN_SECONDS);
        }
    }

    public static function quarantine_page() {
        if (!current_user_can('manage_options')) wp_die('Access denied');
        $dir = self::qdir();
        echo '<div class="wrap"><h1>UA Backdoor Guard — Quarantine</h1><table class="widefat striped"><thead><tr><th>Original path</th><th>Date</th><th>Size</th><th>Read-only preview</th><th>Actions</th></tr></thead><tbody>';
        $files = glob($dir.'/*.json') ?: array();
        if (!$files) echo '<tr><td colspan="5">Quarantine is empty.</td></tr>';
        foreach ($files as $mf) {
            $meta = json_decode((string)@file_get_contents($mf),true);
            if (!is_array($meta)) continue;
            $id = basename($mf,'.json'); $qf = $dir.'/'.$id.'.quarantined';
            $restore = wp_nonce_url(admin_url('admin-post.php?action=uabge_restore&id='.$id),'uabge_restore_'.$id);
            $delete = wp_nonce_url(admin_url('admin-post.php?action=uabge_delete&id='.$id),'uabge_delete_'.$id);
            $snippet = is_readable($qf) ? substr((string)@file_get_contents($qf),0,400) : '';
            echo '<tr><td><code>'.esc_html($meta['orig']??'unknown').'</code></td><td>'.esc_html(!empty($meta['time'])?wp_date('Y-m-d H:i',(int)$meta['time']):'—').'</td><td>'.(is_file($qf)?size_format(filesize($qf)):'missing').'</td><td><details><summary>Preview</summary><pre style="white-space:pre-wrap">'.esc_html($snippet).'</pre></details></td><td><a class="button" href="'.esc_url($restore).'">Restore</a> <a class="button button-link-delete" onclick="return confirm(\'Permanently delete this file?\')" href="'.esc_url($delete).'">Delete forever</a></td></tr>';
        }
        echo '</tbody></table></div>';
    }

    public static function restore() {
        self::authorize('uabge_restore');
        $id = sanitize_file_name(wp_unslash($_GET['id']??''));
        check_admin_referer('uabge_restore_'.$id);
        $dir=self::qdir(); $meta=json_decode((string)@file_get_contents($dir.'/'.$id.'.json'),true);
        $root=realpath(ABSPATH); $orig=!empty($meta['orig'])?wp_normalize_path($meta['orig']):'';
        if (!$root || !$orig || strpos($orig,trailingslashit(wp_normalize_path($root)))!==0 || file_exists($orig) || !is_file($dir.'/'.$id.'.quarantined')) wp_die('Restore rejected: invalid path or destination exists.');
        wp_mkdir_p(dirname($orig));
        if (!@rename($dir.'/'.$id.'.quarantined',$orig)) wp_die('Restore failed.');
        @unlink($dir.'/'.$id.'.json');
        wp_safe_redirect(admin_url('admin.php?page=uabg-quarantine&restored=1')); exit;
    }

    public static function delete_quarantined() {
        self::authorize('uabge_delete');
        $id=sanitize_file_name(wp_unslash($_GET['id']??''));
        check_admin_referer('uabge_delete_'.$id);
        $dir=self::qdir(); @unlink($dir.'/'.$id.'.quarantined'); @unlink($dir.'/'.$id.'.json');
        wp_safe_redirect(admin_url('admin.php?page=uabg-quarantine&deleted=1')); exit;
    }

    public static function log_page() {
        if (!current_user_can('manage_options')) wp_die('Access denied');
        $log=get_option('uabg_active_defense_log',array());
        echo '<div class="wrap"><h1>UA Backdoor Guard — Firewall Log</h1><p><a class="button" href="'.esc_url(wp_nonce_url(admin_url('admin-post.php?action=uabge_clear_log'),'uabge_clear_log')).'">Clear log</a></p><table class="widefat striped"><thead><tr><th>Date</th><th>Threat</th><th>URI</th><th>IP</th></tr></thead><tbody>';
        foreach ((array)$log as $r) { if (!is_array($r)) $r=array('date'=>'','type'=>(string)$r,'uri'=>'','ip'=>''); echo '<tr><td>'.esc_html($r['date']??'').'</td><td>'.esc_html($r['type']??'').'</td><td><code>'.esc_html($r['uri']??'').'</code></td><td>'.esc_html($r['ip']??'').'</td></tr>'; }
        if (!$log) echo '<tr><td colspan="4">No attacks recorded.</td></tr>';
        echo '</tbody></table></div>';
    }

    public static function clear_log() {
        self::authorize('uabge_clear_log'); check_admin_referer('uabge_clear_log');
        delete_option('uabg_active_defense_log');
        wp_safe_redirect(admin_url('admin.php?page=uabg-firewall-log')); exit;
    }

    public static function settings_page() {
        if (!current_user_can('manage_options')) wp_die('Access denied');
        $s=wp_parse_args(get_option('uabg_settings',array()),array('scan_limit'=>30000,'batch_size'=>150,'extensions'=>'php,php3,php4,php5,php7,php8,phtml,phar,pht,phps,inc,suspected,htaccess,user.ini,jpg,jpeg,png,gif,ico','exclude_dirs'=>'cache,upgrade,ua-bg-quarantine'));
        $active=get_option('uabg_active_defense',1);
        $u=wp_upload_dir(); $apache=is_file(trailingslashit($u['basedir']).'.htaccess');
        echo '<div class="wrap"><h1>UA Backdoor Guard — Settings</h1><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uabge_save">';
        wp_nonce_field('uabge_save');
        echo '<table class="form-table"><tr><th>Free scan limit</th><td><input type="number" min="500" max="250000" name="scan_limit" value="'.absint($s['scan_limit']).'"></td></tr><tr><th>Batch size</th><td><input type="number" min="25" max="250" name="batch_size" value="'.absint($s['batch_size']).'"></td></tr><tr><th>Extensions to inspect</th><td><input class="large-text" name="extensions" value="'.esc_attr($s['extensions']).'"></td></tr><tr><th>Excluded directories</th><td><input class="large-text" name="exclude_dirs" value="'.esc_attr($s['exclude_dirs']).'"></td></tr><tr><th>Firewall</th><td><label><input type="checkbox" name="active" value="1" '.checked($active,1,false).'> Enabled</label></td></tr></table>';
        submit_button('Save settings'); echo '</form><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uabge_save_hardening">'.wp_nonce_field('uabge_save_hardening','_wpnonce',true,false).'<p><label><input type="checkbox" name="disable_editor" value="1" '.checked(get_option('uabg_disable_file_editor',1),1,false).'> Disable built-in plugin/theme file editor</label></p><p><label><input type="checkbox" name="block_xmlrpc" value="1" '.checked(get_option('uabg_block_xmlrpc',0),1,false).'> Disable XML-RPC</label></p>'.submit_button('Save hardening','secondary','submit',false).'</form><h2>Uploads execution protection</h2><p>Apache .htaccess: '.($apache?'detected':'not detected').'</p><p>Nginx requires a server-block rule (Nginx does not read .htaccess):</p><pre>location ~* ^/wp-content/uploads/.*\\.(php[0-9]*|phtml|phar|pht|phps|inc)$ { deny all; }</pre><p>Quarantine directory: <code>wp-content/ua-bg-quarantine</code>.</p></div>';
    }

    public static function save_settings() {
        self::authorize('uabge_save'); check_admin_referer('uabge_save');
        $s=array('scan_limit'=>max(500,min(250000,absint($_POST['scan_limit']??30000))),'batch_size'=>max(25,min(250,absint($_POST['batch_size']??150))),'extensions'=>sanitize_text_field(wp_unslash($_POST['extensions']??'')),'exclude_dirs'=>sanitize_text_field(wp_unslash($_POST['exclude_dirs']??'')));
        update_option('uabg_settings',$s,false); update_option('uabg_active_defense',!empty($_POST['active'])?1:0,false);
        wp_safe_redirect(admin_url('admin.php?page=uabg-settings&saved=1')); exit;
    }

    public static function save_hardening() {
        self::authorize('uabge_save_hardening');
        check_admin_referer('uabge_save_hardening');
        update_option('uabg_disable_file_editor', !empty($_POST['disable_editor']) ? 1 : 0, false);
        update_option('uabg_block_xmlrpc', !empty($_POST['block_xmlrpc']) ? 1 : 0, false);
        wp_safe_redirect(admin_url('admin.php?page=uabg-settings&hardening_saved=1'));
        exit;
    }

    private static function authorize($action) { if (!current_user_can('manage_options')) wp_die('Access denied'); }
}

add_action('admin_post_uabge_stop_scan', function() {
    if (!current_user_can('manage_options')) wp_die('Access denied');
    check_admin_referer('uabge_stop_scan');
    $state=get_option('uabg_scan_state',array());
    if (!empty($state['queue_file']) && is_file($state['queue_file'])) @unlink($state['queue_file']);
    $state['running']=false; $state['stopped']=true; $state['updated']=time();
    update_option('uabg_scan_state',$state,false);
    wp_safe_redirect(admin_url('admin.php?page=ua-backdoor-guard&scan=stopped')); exit;
});
add_action('admin_notices', function() {
    if (empty($_GET['page']) || $_GET['page']!=='ua-backdoor-guard' || !current_user_can('manage_options')) return;
    $state=get_option('uabg_scan_state',array());
    if (empty($state['running'])) return;
    $url=wp_nonce_url(admin_url('admin-post.php?action=uabge_stop_scan'),'uabge_stop_scan');
    echo '<div class="notice notice-warning"><p>Scan is running. <a class="button button-secondary" href="'.esc_url($url).'">Stop / reset scan</a></p></div>';
});

UABG_Enhancements::boot();
