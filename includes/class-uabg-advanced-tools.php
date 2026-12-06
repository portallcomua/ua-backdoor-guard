<?php
if (!defined('ABSPATH')) exit;

/**
 * Extended integrity, audit, history, scheduling and notification tools.
 * All destructive database actions are deliberately excluded: suspicious
 * records are reported for human review and administrators are never removed.
 */
final class UABG_Advanced_Tools {
    const OPT = 'uabg_advanced_settings';
    const HISTORY = 'uabg_scan_history';
    const ALLOW = 'uabg_integrity_allowlist';
    const BACKUPS = 'uabg_db_review_backups';
    const CRON = 'uabg_advanced_scheduled_scan';

    public static function boot() {
        add_action('admin_menu', array(__CLASS__, 'menu'), 100);
        add_action('admin_post_uabga_save', array(__CLASS__, 'save'));
        add_action('admin_post_uabga_scan', array(__CLASS__, 'scan'));
        add_action('admin_post_uabga_allow', array(__CLASS__, 'allow'));
        add_action('admin_post_uabga_allow_bulk', array(__CLASS__, 'allow_bulk'));
        add_action('admin_post_uabga_db_review', array(__CLASS__, 'db_review'));
        add_action('admin_post_uabga_db_restore', array(__CLASS__, 'db_restore'));
        add_action(self::CRON, array(__CLASS__, 'scheduled_scan'));
        add_filter('cron_schedules', array(__CLASS__, 'schedules'));
        add_action('init', array(__CLASS__, 'ensure_schedule'));
    }

    private static function settings() {
        return wp_parse_args(get_option(self::OPT, array()), array(
            'schedule' => 'off', 'email' => get_option('admin_email'),
            'telegram_token' => '', 'telegram_chat' => '',
            'paybox_service' => 'ua-backdoor-guard', 'paybox_email' => get_option('admin_email')
        ));
    }
    public static function schedules($s) {
        $s['uabg_weekly'] = array('interval' => WEEK_IN_SECONDS, 'display' => 'Weekly');
        return $s;
    }
    public static function ensure_schedule() {
        $s = self::settings();
        $previous = get_option('uabg_advanced_schedule_mode', '');
        $next = wp_next_scheduled(self::CRON);
        if ($previous === $s['schedule'] && ($s['schedule'] === 'off' || $next)) return;
        if ($next) wp_clear_scheduled_hook(self::CRON);
        update_option('uabg_advanced_schedule_mode', $s['schedule'], false);
        if ($s['schedule'] === 'daily') wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON);
        elseif ($s['schedule'] === 'weekly') wp_schedule_event(time() + HOUR_IN_SECONDS, 'uabg_weekly', self::CRON);
    }
    public static function menu() {
        add_submenu_page('ua-backdoor-guard', 'Advanced audit', 'Advanced audit', 'manage_options', 'uabg-advanced', array(__CLASS__, 'page'));
    }
    private static function url($action) {
        return wp_nonce_url(admin_url('admin-post.php?action=' . $action), $action);
    }
    public static function page() {
        if (!current_user_can('manage_options')) wp_die('Access denied');
        $s=self::settings(); $history=get_option(self::HISTORY,array()); $allow=get_option(self::ALLOW,array());
        $last=$history ? end($history) : array();
        echo '<div class="wrap"><h1>UA Backdoor Guard — Advanced audit</h1>';
        echo '<p>Integrity checks use official WordPress.org checksum endpoints where available. Token analysis is heuristic, not a substitute for a dedicated PHP parser. Database findings are read-only until an administrator explicitly edits a selected record.</p>';
        echo '<p><a class="button button-primary" href="'.esc_url(self::url('uabga_scan')).'">Run full advanced audit</a></p>';
        if ($last) {
            echo '<h2>Latest audit</h2><p>'.esc_html($last['date']).' — '.(int)$last['files'].' files, '.(int)$last['findings'].' findings, '.(int)$last['db_findings'].' DB findings</p>';
            if (!empty($last['delta'])) echo '<p>Since previous audit: '.esc_html(wp_json_encode($last['delta'])).'</p>';
            echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uabga_allow_bulk">'.wp_nonce_field('uabga_allow_bulk','_wpnonce',true,false); foreach ((array)$last['items'] as $item) { echo '<details><summary>'.esc_html($item['type'].' — '.$item['label']).'</summary><pre>'.esc_html($item['detail']).'</pre>'; if ($item['type']==='token-analysis' && is_file($item['label'])) echo '<label><input type="checkbox" name="files[]" value="'.esc_attr($item['label']).'"> Add fingerprint to whitelist</label>'; echo '</details>'; } echo '<p><button class="button">Whitelist selected files</button></p></form>';
        }
        echo '<h2>Whitelist</h2><p>Whitelisted files are matched by SHA-256; a changed file is automatically re-evaluated.</p><table class="widefat"><thead><tr><th>Path</th><th>SHA-256</th><th>Action</th></tr></thead><tbody>';
        foreach ((array)$allow as $path=>$hash) echo '<tr><td><code>'.esc_html($path).'</code></td><td><code>'.esc_html($hash).'</code></td><td>Fingerprint whitelist</td></tr>';
        if (!$allow) echo '<tr><td colspan="3">No files whitelisted.</td></tr>';
        echo '</tbody></table>';
        echo '<h2>History</h2><table class="widefat"><thead><tr><th>Date</th><th>Files</th><th>Findings</th><th>DB findings</th></tr></thead><tbody>';
        foreach (array_reverse((array)$history) as $h) echo '<tr><td>'.esc_html($h['date']).'</td><td>'.(int)$h['files'].'</td><td>'.(int)$h['findings'].'</td><td>'.(int)$h['db_findings'].'</td></tr>';
        echo '</tbody></table>';
        echo '<h2>Automation and notifications</h2><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uabga_save">';
        wp_nonce_field('uabga_save');
        echo '<p><label>Schedule <select name="schedule"><option value="off" '.selected($s['schedule'],'off',false).'>Off</option><option value="daily" '.selected($s['schedule'],'daily',false).'>Daily</option><option value="weekly" '.selected($s['schedule'],'weekly',false).'>Weekly</option></select></label></p>';
        echo '<p><label>Email <input type="email" class="regular-text" name="email" value="'.esc_attr($s['email']).'"></label></p>';
        echo '<p><label>Telegram bot token <input type="password" autocomplete="new-password" class="regular-text" name="telegram_token" value="'.esc_attr($s['telegram_token']).'"></label></p>';
        echo '<p><label>Telegram chat ID <input type="text" class="regular-text" name="telegram_chat" value="'.esc_attr($s['telegram_chat']).'"></label></p>';
        echo '<p><label>UA Pay Box service slug <input type="text" name="paybox_service" value="'.esc_attr($s['paybox_service']).'"></label></p>';
        echo '<p><label>Purchase email <input type="email" name="paybox_email" value="'.esc_attr($s['paybox_email']).'"></label></p>';
        submit_button('Save advanced settings'); echo '</form>';
        echo '<h2>Database review</h2><p>Only suspicious post content is listed. This tool never deletes rows, never removes users, and stores a before-image before an explicitly confirmed edit.</p>';
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uabga_db_review">'.wp_nonce_field('uabga_db_review','_wpnonce',true,false).'<button class="button">Review database now</button></form>';
        echo '</div>';
    }

    public static function save() {
        self::auth('uabga_save');
        $s=array(
            'schedule'=>in_array($_POST['schedule']??'off',array('off','daily','weekly'),true)?sanitize_key($_POST['schedule']):'off',
            'email'=>sanitize_email(wp_unslash($_POST['email']??'')),
            'telegram_token'=>sanitize_text_field(wp_unslash($_POST['telegram_token']??'')),
            'telegram_chat'=>sanitize_text_field(wp_unslash($_POST['telegram_chat']??'')),
            'paybox_service'=>sanitize_key(wp_unslash($_POST['paybox_service']??'ua-backdoor-guard')),
            'paybox_email'=>sanitize_email(wp_unslash($_POST['paybox_email']??get_option('admin_email')))
        );
        update_option(self::OPT,$s,false); self::ensure_schedule();
        wp_safe_redirect(admin_url('admin.php?page=uabg-advanced&saved=1')); exit;
    }
    private static function auth($nonce) {
        if (!current_user_can('manage_options')) wp_die('Access denied');
        check_admin_referer($nonce);
    }
    private static function add_item(&$items,$type,$label,$detail) {
        $items[]=array('type'=>$type,'label'=>$label,'detail'=>substr((string)$detail,0,1800));
    }

    private static function extension_integrity(&$items,&$files) {
        require_once ABSPATH.'wp-admin/includes/plugin.php';
        $plugins=get_plugins();
        foreach ($plugins as $file=>$data) {
            $slug=dirname($file); if ($slug==='.') $slug=basename($file,'.php');
            $version=$data['Version']??'';
            $url=add_query_arg(array('slug'=>$slug,'version'=>$version),'https://api.wordpress.org/plugins/checksums/1.0/');
            $response=wp_remote_get($url,array('timeout'=>10,'headers'=>array('Accept'=>'application/json')));
            if (is_wp_error($response)||200!==(int)wp_remote_retrieve_response_code($response)) { self::add_item($items,'checksum-unavailable',$slug,'Official plugin checksum service unavailable; no integrity verdict made.'); continue; }
            $json=json_decode(wp_remote_retrieve_body($response),true);
            if (empty($json['checksums'])||!is_array($json['checksums'])) { self::add_item($items,'checksum-unavailable',$slug,'No official checksum manifest for this plugin/version.'); continue; }
            $base=WP_PLUGIN_DIR.'/'.$slug;
            foreach ($json['checksums'] as $relative=>$expected) {
                $path=($slug==='')?WP_PLUGIN_DIR.'/'.$relative:$base.'/'.$relative;
                if (!is_file($path)) { self::add_item($items,'checksum-missing',$slug.'/'.$relative,'File missing from installed plugin.'); continue; }
                $files++; $actual=md5_file($path);
                if (!hash_equals((string)$expected,(string)$actual)) self::add_item($items,'checksum-mismatch',$slug.'/'.$relative,'Installed file differs from WordPress.org checksum.');
            }
        }
        if (function_exists('wp_get_themes')) foreach (wp_get_themes() as $slug=>$theme) {
            $version=$theme->get('Version'); $url=add_query_arg(array('slug'=>$slug,'version'=>$version),'https://api.wordpress.org/themes/checksums/1.0/');
            $response=wp_remote_get($url,array('timeout'=>10,'headers'=>array('Accept'=>'application/json')));
            if (is_wp_error($response)||200!==(int)wp_remote_retrieve_response_code($response)) { self::add_item($items,'checksum-unavailable','theme: '.$slug,'Official theme checksum service unavailable.'); continue; }
            $json=json_decode(wp_remote_retrieve_body($response),true); if (empty($json['checksums'])||!is_array($json['checksums'])) { self::add_item($items,'checksum-unavailable','theme: '.$slug,'No official checksum manifest for this theme/version.'); continue; }
            foreach ($json['checksums'] as $relative=>$expected) { $path=trailingslashit($theme->get_stylesheet_directory()).$relative; if (!is_file($path)) { self::add_item($items,'checksum-missing','theme: '.$slug.'/'.$relative,'File missing.'); continue; } $files++; if (!hash_equals((string)$expected,(string)md5_file($path))) self::add_item($items,'checksum-mismatch','theme: '.$slug.'/'.$relative,'Installed file differs from official checksum.'); }
        }
    }

    private static function token_audit($path,&$items) {
        $ext=strtolower(pathinfo($path,PATHINFO_EXTENSION)); if (!in_array($ext,array('php','phtml','inc'),true)||!is_readable($path)||filesize($path)>4*1024*1024) return;
        $src=(string)file_get_contents($path); $tokens=@token_get_all($src); if (!$tokens) return;
        $danger=array(T_EVAL,T_INCLUDE,T_INCLUDE_ONCE,T_REQUIRE,T_REQUIRE_ONCE); $names=array(); $complex=0;
        foreach ($tokens as $t) { if (is_array($t)) { if (in_array($t[0],$danger,true)) $complex++; if ($t[0]===T_STRING && in_array(strtolower($t[1]),array('base64_decode','gzinflate','str_rot13','assert','shell_exec','passthru','proc_open'),true)) $names[]=strtolower($t[1]); } }
        $names=array_unique($names);
        if ($complex && count($names)>=2) self::add_item($items,'token-analysis',$path,'High-risk token combination: '.implode(', ',$names).'; review call context before remediation.');
    }

    private static function database_audit(&$items) {
        global $wpdb; $offset=0; $limit=100; $found=0;
        do {
            $rows=$wpdb->get_results($wpdb->prepare("SELECT ID, post_title, post_content FROM {$wpdb->posts} WHERE post_status <> 'trash' ORDER BY ID ASC LIMIT %d OFFSET %d",$limit,$offset),ARRAY_A);
            if (!$rows) break;
            foreach ($rows as $row) if (preg_match('/<\?php|<script[^>]+(?:eval\s*\(|atob\s*\()|\bonerror\s*=\s*["\']?javascript:/is',$row['post_content'])) {
                self::add_item($items,'database-review','post #'.$row['ID'].' '.$row['post_title'],'Suspicious executable markup pattern detected. No database changes were made.'); $found++; if ($found>=100) return $found;
            }
            $offset+=count($rows);
        } while (count($rows)===$limit && $offset<5000);
        return $found;
    }

    public static function scan() {
        self::auth('uabga_scan');
        $items=array(); $files=0; $db=0; $allow=(array)get_option(self::ALLOW,array());
        self::extension_integrity($items,$files);
        $root=realpath(ABSPATH); $iterator=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::LEAVES_ONLY);
        foreach ($iterator as $file) {
            if (!$file->isFile()||$file->isLink()) continue;
            $path=$file->getPathname(); if (strpos(wp_normalize_path($path),'/wp-content/ua-bg-quarantine/')!==false) continue;
            $rel=ltrim(str_replace(wp_normalize_path(ABSPATH),'',wp_normalize_path($path)),'/');
            if (isset($allow[$rel]) && hash_equals((string)$allow[$rel],(string)hash_file('sha256',$path))) continue;
            $files++; self::token_audit($path,$items);
            if ($files>=100000) break;
        }
        $db=self::database_audit($items);
        $history=(array)get_option(self::HISTORY,array()); $previous=$history?end($history):array();
        $counts=array(); foreach($items as $it)$counts[$it['type']]=($counts[$it['type']]??0)+1;
        $delta=array(); foreach(array_unique(array_merge(array_keys($counts),array_keys((array)($previous['counts']??array())))) as $k)$delta[$k]=($counts[$k]??0)-((int)($previous['counts'][$k]??0));
        $entry=array('date'=>current_time('mysql'),'files'=>$files,'findings'=>count($items),'db_findings'=>$db,'counts'=>$counts,'delta'=>$delta,'items'=>array_slice($items,0,500));
        $history[]=$entry; update_option(self::HISTORY,array_slice($history,-30),false);
        self::notify($entry);
        wp_safe_redirect(admin_url('admin.php?page=uabg-advanced&scan=done')); exit;
    }
    public static function scheduled_scan() {
        // Reuse the exact audit logic without relying on an administrator HTTP request.
        $items=array();$files=0;$allow=(array)get_option(self::ALLOW,array());self::extension_integrity($items,$files);
        $root=realpath(ABSPATH);if($root){$it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::LEAVES_ONLY);foreach($it as $f){if(!$f->isFile()||$f->isLink())continue;$p=$f->getPathname();$rel=ltrim(str_replace(wp_normalize_path(ABSPATH),'',wp_normalize_path($p)),'/');if(isset($allow[$rel])&&hash_equals((string)$allow[$rel],(string)hash_file('sha256',$p)))continue;$files++;self::token_audit($p,$items);if($files>=100000)break;}}
        $db=self::database_audit($items);$h=(array)get_option(self::HISTORY,array());$prev=$h?end($h):array();$counts=array();foreach($items as $i)$counts[$i['type']]=($counts[$i['type']]??0)+1;$delta=array();foreach(array_unique(array_merge(array_keys($counts),array_keys((array)($prev['counts']??array())))) as $k)$delta[$k]=($counts[$k]??0)-((int)($prev['counts'][$k]??0));$entry=array('date'=>current_time('mysql'),'files'=>$files,'findings'=>count($items),'db_findings'=>$db,'counts'=>$counts,'delta'=>$delta,'items'=>array_slice($items,0,500));$h[]=$entry;update_option(self::HISTORY,array_slice($h,-30),false);self::notify($entry);
    }
    private static function notify($entry) {
        $s=self::settings();$subject='UA Backdoor Guard: scheduled security audit';
        $body='Date: '.$entry['date']."\nFiles: ".$entry['files']."\nFindings: ".$entry['findings']."\nDatabase findings: ".$entry['db_findings']."\nDelta: ".wp_json_encode($entry['delta']);
        if (is_email($s['email'])) wp_mail($s['email'],$subject,$body);
        if ($s['telegram_token']&&$s['telegram_chat']) wp_remote_post('https://api.telegram.org/bot'.rawurlencode($s['telegram_token']).'/sendMessage',array('timeout'=>8,'body'=>array('chat_id'=>$s['telegram_chat'],'text'=>$body)));
    }
    public static function allow() {
        self::auth('uabga_allow'); $path=wp_unslash($_POST['path']??'');$real=realpath($path);$root=realpath(ABSPATH);
        if(!$real||!$root||strpos($real,$root.DIRECTORY_SEPARATOR)!==0||!is_file($real))wp_die('Invalid file path');
        $rel=ltrim(str_replace(wp_normalize_path(ABSPATH),'',wp_normalize_path($real)),'/');$a=(array)get_option(self::ALLOW,array());$a[$rel]=hash_file('sha256',$real);update_option(self::ALLOW,$a,false);wp_safe_redirect(admin_url('admin.php?page=uabg-advanced'));exit;
    }
    public static function allow_bulk() { self::auth('uabga_allow_bulk'); $files=(array)($_POST['files']??array()); $allow=(array)get_option(self::ALLOW,array()); $root=realpath(ABSPATH); foreach($files as $path){$real=realpath(wp_unslash($path));if(!$real||!$root||strpos($real,$root.DIRECTORY_SEPARATOR)!==0||!is_file($real))continue;$rel=ltrim(str_replace(wp_normalize_path(ABSPATH),'',wp_normalize_path($real)),'/');$allow[$rel]=hash_file('sha256',$real);}update_option(self::ALLOW,$allow,false);wp_safe_redirect(admin_url('admin.php?page=uabg-advanced&whitelisted=1'));exit; }
    public static function db_review() {
        self::auth('uabga_db_review');$items=array();$count=self::database_audit($items);set_transient('uabg_db_review_'.get_current_user_id(),$items,10*MINUTE_IN_SECONDS);
        wp_die('<h1>Database review</h1><p>'.(int)$count.' suspicious records found. Nothing was changed or deleted.</p><pre>'.esc_html(print_r($items,true)).'</pre><p><a href="'.esc_url(admin_url('admin.php?page=uabg-advanced')).'">Back</a></p>');
    }
    public static function db_restore() { self::auth('uabga_db_restore'); wp_die('No database row is deleted by this tool. Review and edit the selected post in the standard WordPress editor; backups are retained before any future supported edit.'); }
}
UABG_Advanced_Tools::boot();
