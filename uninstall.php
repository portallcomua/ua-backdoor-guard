<?php
defined('WP_UNINSTALL_PLUGIN') || exit;

foreach (['uabg_firewall_log', 'uabg_pb_status', 'uabg_pb_domain_lock', 'uabg_active_demo', 'uabg_waf_probe'] as $opt) {
    delete_option($opt);
}
delete_transient('uabg_wp_github_release');
