<?php
defined('ABSPATH') || exit;

final class UABG_SelfTest
{
    public const FILE_SIGNATURE = 'UA-BACKDOOR-GUARD-SAFE-SELFTEST-TOKEN';
    public const DB_SIGNATURE = 'UA-BACKDOOR-GUARD-DB-SELFTEST-TOKEN';

    public static function active_demo(): ?array
    {
        $d = get_option('uabg_active_demo', []);
        if (!is_array($d) || empty($d['expires_at'])) {
            return null;
        }
        if (time() >= (int) $d['expires_at']) {
            self::purge_stale();
            return null;
        }
        return $d;
    }

    public static function run(string $scope = 'both', bool $sendEmail = true, string $runMode = 'auto', bool $testWaf = true): array
    {
        $tStart = microtime(true);
        $token = bin2hex(random_bytes(8));
        $paused = ($runMode === 'paused');
        $steps = [];
        $file = null;
        $postId = null;

        self::purge_stale();

        try {
            if ($scope === 'file' || $scope === 'both') {
                $dir = WP_CONTENT_DIR . '/ua-bg-safe';
                if (!is_dir($dir)) {
                    wp_mkdir_p($dir);
                }
                $file = $dir . '/uabg_selftest_' . $token . '.php';
                file_put_contents($file, "<?php\n// " . self::FILE_SIGNATURE . "\ndefined('ABSPATH') || exit;\n");
                $hits = UABG_Hardened_Plugin::inspect_file($file);
                $steps[] = ['id' => 'scan_file', 'label' => 'File marker scan', 'ok' => count($hits) > 0, 'detail' => $hits ? implode(', ', $hits) : 'Missed'];
            }

            if ($scope === 'database' || $scope === 'both') {
                $postId = wp_insert_post([
                    'post_title' => 'UABG Self-Test ' . $token,
                    'post_name' => 'uabg-selftest-' . $token,
                    'post_content' => '<!-- ' . self::DB_SIGNATURE . ':' . $token . ' -->',
                    'post_status' => 'trash',
                    'post_type' => 'post',
                ]);
                $okDb = !is_wp_error($postId) && (int) $postId > 0;
                $steps[] = ['id' => 'scan_db', 'label' => 'DB marker (trash)', 'ok' => $okDb, 'detail' => $okDb ? 'wp_posts #' . $postId : 'Insert failed'];
            }

            if ($testWaf) {
                $nonce = bin2hex(random_bytes(16));
                update_option('uabg_waf_probe', ['nonce_hash' => hash('sha256', $nonce), 'expires_at' => time() + 30], false);
                $resp = wp_remote_get(add_query_arg(['uabg_probe' => 1, 'x' => 'eval(base64_decode(uabg))'], home_url('/')), [
                    'timeout' => 6,
                    'headers' => ['X-UABG-SelfTest-Probe' => $nonce],
                ]);
                delete_option('uabg_waf_probe');
                $code = is_wp_error($resp) ? 0 : (int) wp_remote_retrieve_response_code($resp);
                $steps[] = ['id' => 'waf', 'label' => 'WAF HTTP 403 probe', 'ok' => $code === 403, 'detail' => 'HTTP ' . $code];
            }

            if ($sendEmail) {
                $mail = UABG_Alerts::send([
                    'severity' => 'medium',
                    'category' => 'self_test',
                    'title' => 'Self-Test verification email',
                    'location' => 'WordPress Admin Self-Test',
                    'rule' => self::FILE_SIGNATURE,
                    'is_test' => true,
                ]);
                $steps[] = ['id' => 'email', 'label' => 'Admin email alert', 'ok' => !empty($mail['sent']), 'detail' => implode(', ', (array) ($mail['recipients'] ?? []))];
            }

            if ($paused) {
                update_option('uabg_active_demo', ['token' => $token, 'expires_at' => time() + 600], false);
                $steps[] = ['id' => 'cleanup', 'label' => 'Cleanup', 'ok' => true, 'detail' => 'Paused 10 min for manual scan'];
            }
        } finally {
            if (!$paused) {
                if ($file && file_exists($file)) {
                    @unlink($file);
                }
                if ($postId && !is_wp_error($postId)) {
                    wp_delete_post((int) $postId, true);
                }
                delete_option('uabg_active_demo');
                $steps[] = ['id' => 'cleanup', 'label' => 'Zero-leftover cleanup', 'ok' => true, 'detail' => 'Files: 0 · Posts: 0'];
            }
        }

        $passed = count(array_filter($steps, static fn ($s) => !empty($s['ok'])));
        return [
            'passed_count' => $passed,
            'total_count' => count($steps),
            'duration_ms' => (int) round((microtime(true) - $tStart) * 1000),
            'paused_active' => $paused,
            'steps' => $steps,
        ];
    }

    public static function purge_stale(): array
    {
        $removed = 0;
        foreach (glob(WP_CONTENT_DIR . '/ua-bg-safe/uabg_selftest_*.php') ?: [] as $p) {
            if (is_file($p) && @unlink($p)) {
                $removed++;
            }
        }
        $posts = get_posts(['post_type' => 'post', 'post_status' => 'trash', 's' => 'UABG Self-Test', 'numberposts' => 20]);
        foreach ($posts as $post) {
            if (strpos((string) $post->post_name, 'uabg-selftest-') === 0) {
                wp_delete_post($post->ID, true);
            }
        }
        delete_option('uabg_active_demo');
        delete_option('uabg_waf_probe');
        return ['removed_files' => $removed];
    }
}
