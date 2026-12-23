<?php
defined('ABSPATH') || exit;

final class UABG_PayBox
{
    public static function service(): array
    {
        $locale = UABG_I18n::is_uk() ? 'uk_UA' : 'en_US';
        $key = 'uabg_pb_svc_' . md5($locale);
        $cached = get_transient($key);
        if (is_array($cached)) {
            return $cached;
        }
        $url = add_query_arg(['service' => UABG_PAYBOX_SERVICE, 'locale' => $locale], UABG_PAYBOX_API . '/service');
        $r = wp_remote_get($url, ['timeout' => 8, 'headers' => ['Accept' => 'application/json']]);
        if (!is_wp_error($r) && (int) wp_remote_retrieve_response_code($r) === 200) {
            $data = json_decode((string) wp_remote_retrieve_body($r), true);
            if (is_array($data)) {
                $hasOffer = !empty($data['checkout_url']) || !empty($data['url']) || !empty($data['privat_url']);
                set_transient($key, $data, $hasOffer ? 12 * HOUR_IN_SECONDS : 5 * MINUTE_IN_SECONDS);
                return $data;
            }
        }
        return [];
    }

    public static function checkout_url(): string
    {
        $svc = self::service();
        $base = (string) ($svc['checkout_url'] ?? $svc['url'] ?? '');
        if ($base === '' || strpos(strtolower($base), 'https://') !== 0) {
            return '';
        }
        return esc_url_raw(add_query_arg([
            'user_email' => sanitize_email((string) get_option('admin_email')),
            'readonly_user' => 'true',
            'cancel_url' => admin_url('admin.php?page=ua-backdoor-guard'),
        ], $base));
    }

    public static function price(): string
    {
        $svc = self::service();
        return sanitize_text_field((string) ($svc['price'] ?? ''));
    }

    public static function status(bool $force = false): array
    {
        $email = sanitize_email((string) get_option('admin_email'));
        $rawDomain = strtolower((string) wp_parse_url(home_url('/'), PHP_URL_HOST));
        $domain = preg_replace('/^www\\./i', '', $rawDomain);
        $cache = get_option('uabg_pb_status', []);
        $checked = (int) ($cache['checked'] ?? 0);
        $cacheDomain = preg_replace('/^www\\./i', '', strtolower((string) ($cache['domain'] ?? '')));
        if (!$force && is_array($cache) && $cacheDomain === $domain && $checked > 0 && (time() - $checked) < 6 * HOUR_IN_SECONDS) {
            return $cache;
        }
        $r = wp_remote_post(UABG_PAYBOX_API . '/license/status', [
            'timeout' => 8,
            'headers' => ['Accept' => 'application/json'],
            'body' => ['service' => UABG_PAYBOX_SERVICE, 'email' => $email, 'domain' => $domain],
        ]);
        if (is_wp_error($r) || (int) wp_remote_retrieve_response_code($r) !== 200) {
            return is_array($cache) && !empty($cache['valid']) && (time() - $checked) <= 7 * DAY_IN_SECONDS
                ? $cache
                : ['valid' => false, 'status' => 'unreachable', 'checked' => time()];
        }
        $data = json_decode((string) wp_remote_retrieve_body($r), true);
        $env = strtolower(trim((string) ($data['environment'] ?? 'production')));
        $live = ($env === '' || $env === '0' || in_array($env, ['production', 'live', 'whitelist', 'manual', 'gift', 'privat_konvert', 'privat'], true));
        $valid = is_array($data) && (!empty($data['valid']) || !empty($data['premium'])) && $live;

        $fp = hash('sha256', $domain);
        $fingerprints = array_unique([$fp, hash('sha256', $rawDomain)]);
        $bound = (string) get_option('uabg_pb_domain_lock', '');
        $status = sanitize_key((string) ($data['status'] ?? $data['state'] ?? ($valid ? 'active' : 'free')));
        if ($valid) {
            if ($env === 'whitelist' || $status === 'whitelist') {
                update_option('uabg_pb_domain_lock', $fp, false);
            } elseif ($bound === '') {
                update_option('uabg_pb_domain_lock', $fp, false);
            } elseif (!in_array($bound, $fingerprints, true)) {
                $valid = false;
                $status = 'domain_mismatch';
            }
        }
        $res = ['valid' => $valid, 'status' => $status, 'domain' => $domain, 'environment' => $env, 'checked' => time()];
        update_option('uabg_pb_status', $res, false);
        return $res;
    }

    public static function is_pro(): bool
    {
        $c = get_option('uabg_pb_status', []);
        return is_array($c) && !empty($c['valid']) && (time() - (int) ($c['checked'] ?? 0)) <= 7 * DAY_IN_SECONDS;
    }

    public static function privat_request(string $identity, string $email, string $crimea): array
    {
        $r = wp_remote_post(UABG_PAYBOX_API . '/privat/request', [
            'timeout' => 12,
            'headers' => ['Accept' => 'application/json', 'Content-Type' => 'application/json'],
            'body' => wp_json_encode([
                'service' => UABG_PAYBOX_SERVICE,
                'identity' => $identity,
                'email' => $email,
                'crimea' => $crimea,
            ]),
        ]);
        if (is_wp_error($r)) {
            return ['ok' => false, 'message' => $r->get_error_message()];
        }
        $data = json_decode((string) wp_remote_retrieve_body($r), true);
        return is_array($data) ? $data : ['ok' => false, 'message' => 'Invalid Pay Box response'];
    }
}
