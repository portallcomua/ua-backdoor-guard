<?php
defined('ABSPATH') || exit;

final class UABG_I18n
{
    public static function lang(): string
    {
        $locale = strtolower((string) (function_exists('determine_locale') ? determine_locale() : get_locale()));
        return strpos($locale, 'uk') === 0 ? 'uk' : 'en';
    }

    public static function is_uk(): bool
    {
        return self::lang() === 'uk';
    }

    public static function t(string $key): string
    {
        $map = [
            'lang_badge' => ['uk' => 'Мова: Українська (авто за мовою сайту)', 'en' => 'Language: English (auto for non-Ukrainian site locales)'],
            'selftest_title' => ['uk' => 'Наочний самотест ефективності захисту', 'en' => 'Visual Protection Effectiveness Self-Test'],
            'selftest_desc' => [
                'uk' => 'Створює безпечні маркери у файлі та БД, тестує блокування WAF (HTTP 403) і лист адміністратору, потім підтверджує чистоту.',
                'en' => 'Creates inert file and DB markers, tests HTTP 403 WAF blocking and admin alert email, then verifies clean removal.',
            ],
            'mode_auto' => ['uk' => 'Швидкий (автоприбирання)', 'en' => 'Quick (auto-cleanup)'],
            'mode_paused' => ['uk' => 'Демо з паузою (10 хв)', 'en' => 'Paused demo (10 min)'],
            'paused_banner' => [
                'uk' => 'Демо-маркери активні — запустіть сканування, щоб побачити їх виявлення, потім приберіть.',
                'en' => 'Demo markers are active — run a scan to see detection, then clean up.',
            ],
            'btn_run_st' => ['uk' => 'Запустити самотест', 'en' => 'Run Self-Test'],
            'btn_cleanup' => ['uk' => 'Прибрати тестові сліди', 'en' => 'Clean Up Test Markers'],
            'btn_scan' => ['uk' => 'Швидке сканування', 'en' => 'Quick Scan'],
            'btn_verify_pay' => ['uk' => 'Перевірити оплату', 'en' => 'Verify Payment'],
            'btn_check_upd' => ['uk' => 'Перевірити оновлення', 'en' => 'Check Updates'],
            'btn_download' => ['uk' => 'Завантажити з GitHub', 'en' => 'Download from GitHub'],
            'update_available' => ['uk' => 'Доступна нова версія на GitHub:', 'en' => 'New version available on GitHub:'],
            'pro_active' => ['uk' => 'PRO активовано для цього домену', 'en' => 'PRO active for this domain'],
            'pro_free' => ['uk' => 'Безкоштовна версія Free', 'en' => 'Free edition'],
        ];
        $lang = self::lang();
        return $map[$key][$lang] ?? $map[$key]['en'] ?? $key;
    }
}
