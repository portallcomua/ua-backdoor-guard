<?php
defined('ABSPATH') || exit;

final class UABG_Updater
{
    private const CACHE_KEY = 'uabg_wp_github_release_352';

    public static function boot(): void
    {
        add_filter('pre_set_site_transient_update_plugins', [__CLASS__, 'inject_update']);
    }

    public static function check(bool $force = false): array
    {
        $cached = get_transient(self::CACHE_KEY);
        if (!$force && is_array($cached) && !empty($cached['latest'])) {
            return $cached;
        }
        $res = [
            'current' => UABG_VERSION,
            'latest' => UABG_VERSION,
            'has_update' => false,
            'download_url' => 'https://github.com/' . UABG_GITHUB_REPO . '/releases/latest',
        ];
        $r = wp_remote_get('https://api.github.com/repos/' . UABG_GITHUB_REPO . '/releases/latest', [
            'timeout' => 8,
            'headers' => ['User-Agent' => 'UA-Backdoor-Guard-WP/' . UABG_VERSION, 'Accept' => 'application/vnd.github+json'],
        ]);
        if (!is_wp_error($r) && (int) wp_remote_retrieve_response_code($r) === 200) {
            $data = json_decode((string) wp_remote_retrieve_body($r), true);
            $latest = ltrim((string) ($data['tag_name'] ?? ''), 'vV');
            if ($latest !== '' && preg_match('/^\d+\.\d+\.\d+/', $latest) === 1) {
                $res['latest'] = $latest;
                $res['has_update'] = version_compare($latest, UABG_VERSION, '>');
                foreach ((array) ($data['assets'] ?? []) as $asset) {
                    $dl = (string) ($asset['browser_download_url'] ?? '');
                    if (($asset['name'] ?? '') === 'ua-backdoor-guard.zip' && strpos($dl, 'https://github.com/portallcomua/') === 0) {
                        $res['download_url'] = $dl;
                        break;
                    }
                }
            }
        }
        set_transient(self::CACHE_KEY, $res, 6 * HOUR_IN_SECONDS);
        return $res;
    }

    public static function inject_update($transient)
    {
        if (!is_object($transient) || empty($transient->checked)) {
            return $transient;
        }
        $data = self::check(false);
        if (!empty($data['has_update'])) {
            $file = plugin_basename(UABG_FILE);
            $transient->response[$file] = (object) [
                'slug' => 'ua-backdoor-guard',
                'plugin' => $file,
                'new_version' => $data['latest'],
                'url' => 'https://github.com/' . UABG_GITHUB_REPO,
                'package' => $data['download_url'],
            ];
        }
        return $transient;
    }
}
