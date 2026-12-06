<?php
if (!defined('WP_UNINSTALL_PLUGIN')) exit;
$keys=array(
'uabg_last_report','uabg_settings','uabg_scan_state','uabg_free_scans',
'uabg_active_defense','uabg_active_defense_log','uabg_paybox_email_status',
'uabg_paybox_license_status','uabg_freemius_license_key',
'uabg_disable_file_editor','uabg_block_xmlrpc'
);
foreach($keys as $key) delete_option($key);
foreach(array('uabg_paybox_service_snapshot_'.md5(get_locale()),'uabg_paybox_email_status') as $unused) { /* option cleanup above */ }
$dir=WP_CONTENT_DIR.'/ua-bg-quarantine';
if(is_dir($dir)){
    $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($it as $file){if($file->isDir())@rmdir($file->getPathname());else @unlink($file->getPathname());}
    @rmdir($dir);
}
