<?php
defined('ABSPATH') || exit;

final class UABG_Alerts
{
    public static function send(array $event): array
    {
        $isTest = !empty($event['is_test']);
        $fp = md5(($event['category'] ?? '') . '|' . ($event['rule'] ?? '') . '|' . ($event['ip'] ?? ''));
        if (!$isTest && get_transient('uabg_mail_thr_' . $fp)) {
            return ['sent' => false, 'throttled' => true, 'recipients' => []];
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
            'Snippet: ' . substr((string) ($event['snippet'] ?? ''), 0, 260),
        ]);

        $sent = (bool) wp_mail($emails, $subject, $body);
        if (!$isTest && $sent) {
            set_transient('uabg_mail_thr_' . $fp, 1, 900);
        }
        return ['sent' => $sent, 'recipients' => $emails];
    }
}
