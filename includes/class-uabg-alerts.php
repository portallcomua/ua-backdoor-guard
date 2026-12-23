<?php
defined('ABSPATH') || exit;

final class UABG_Alerts
{
    private const WAF_BATCH_SECONDS = 8;

    public static function queue_waf_event(array $event): void
    {
        $fingerprint = md5(($event['category'] ?? 'waf') . '|' . ($event['rule'] ?? '') . '|' . ($event['ip'] ?? ''));
        $option = 'uabg_waf_pending_' . $fingerprint;
        $pending = get_option($option, []);
        if (!is_array($pending)) {
            $pending = [];
        }

        $location = (string) ($event['location'] ?? '/');
        $locations = isset($pending['locations']) && is_array($pending['locations']) ? $pending['locations'] : [];
        if ($location !== '' && !in_array($location, $locations, true) && count($locations) < 20) {
            $locations[] = $location;
        }

        $pending['event'] = $event;
        $pending['locations'] = $locations;
        $pending['count'] = (int) ($pending['count'] ?? 0) + 1;
        update_option($option, $pending, false);

        if (!wp_next_scheduled('uabg_send_queued_waf_alert', [$fingerprint])) {
            wp_schedule_single_event(time() + self::WAF_BATCH_SECONDS, 'uabg_send_queued_waf_alert', [$fingerprint]);
        }
    }

    public static function send_queued_waf_alert(string $fingerprint): void
    {
        $option = 'uabg_waf_pending_' . preg_replace('/[^a-f0-9]/', '', $fingerprint);
        $pending = get_option($option, []);
        if (!is_array($pending) || empty($pending['event'])) {
            return;
        }
        delete_option($option);

        $event = $pending['event'];
        $count = max(1, (int) ($pending['count'] ?? 1));
        $locations = isset($pending['locations']) && is_array($pending['locations']) ? $pending['locations'] : [];
        $event['title'] = (string) ($event['title'] ?? 'WAF security alert') . ' — ' . $count . ' requests';
        $event['location'] = $locations ? implode("\n", $locations) : (string) ($event['location'] ?? '/');
        $event['snippet'] = 'Grouped ' . $count . ' request(s). Unique paths: ' . implode(', ', $locations);
        self::send($event);
    }

    public static function send(array $event): array
    {
        $isTest = !empty($event['is_test']);
        $fp = md5(($event['category'] ?? '') . '|' . ($event['rule'] ?? '') . '|' . ($event['ip'] ?? ''));
        $throttleKey = 'uabg_mail_thr_' . $fp;
        $sentOption = 'uabg_mail_sent_' . $fp;
        $lockKey = 'uabg_mail_lock_' . $fp;

        if (!$isTest) {
            $lastSent = (int) get_option($sentOption, 0);
            if ($lastSent > 0 && time() - $lastSent < 900) {
                return ['sent' => false, 'throttled' => true, 'recipients' => []];
            }
            if ($lastSent > 0) {
                delete_option($sentOption);
            }
            if (!add_option($lockKey, time(), '', false)) {
                $lockedAt = (int) get_option($lockKey, 0);
                if ($lockedAt > 0 && time() - $lockedAt > 120) {
                    delete_option($lockKey);
                    add_option($lockKey, time(), '', false);
                } else {
                    return ['sent' => false, 'throttled' => true, 'recipients' => []];
                }
            }
            // Recheck after acquiring the atomic lock.
            $lastSent = (int) get_option($sentOption, 0);
            if ($lastSent > 0 && time() - $lastSent < 900) {
                delete_option($lockKey);
                return ['sent' => false, 'throttled' => true, 'recipients' => []];
            }
        }

        $admins = get_users(['role' => 'administrator', 'fields' => ['user_email']]);
        $emails = [];
        foreach ($admins as $u) {
            if (is_email($u->user_email)) {
                $emails[] = $u->user_email;
            }
        }
        $fallback = sanitize_email((string) get_option('admin_email'));
        if ($fallback && is_email($fallback)) {
            $emails[] = $fallback;
        }
        $emails = array_values(array_unique($emails));
        if (!$emails) {
            if (!$isTest) delete_option($lockKey);
            return ['sent' => false, 'recipients' => [], 'error' => 'No admin email found'];
        }

        $host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
        $subject = ($isTest ? '[TEST] ' : '') . '[UA Backdoor Guard] ' . ($event['title'] ?? 'Threat Alert') . ' — ' . $host;
        $body = implode("\n", [
            'Site: ' . home_url('/'),
            'Time: ' . gmdate('Y-m-d H:i:s') . ' UTC',
            'Severity: ' . strtoupper((string) ($event['severity'] ?? 'HIGH')),
            'Location: ' . (string) ($event['location'] ?? '-'),
            'Rule: ' . (string) ($event['rule'] ?? '-'),
            'IP: ' . (string) ($event['ip'] ?? '-'),
            'Snippet: ' . substr((string) ($event['snippet'] ?? ''), 0, 1000),
        ]);

        $sent = (bool) wp_mail($emails, $subject, $body);
        if (!$isTest && $sent) {
            update_option($sentOption, time(), false);
            set_transient($throttleKey, 1, 900);
        }
        if (!$isTest) delete_option($lockKey);
        return ['sent' => $sent, 'recipients' => $emails];
    }
}

add_action('uabg_send_queued_waf_alert', ['UABG_Alerts', 'send_queued_waf_alert'], 10, 1);
