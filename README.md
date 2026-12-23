# UA Backdoor Guard for WordPress

**Current version: 3.5.5**

UA Backdoor Guard protects WordPress installations with a full security audit, quarantine and restore tools, active request defense, a hardened WAF and a visual self-test.

## Features / Можливості

- Ukrainian and English admin interface with automatic locale selection.
- Full batched scan of WordPress files, core integrity, suspicious PHP signatures and database content.
- Administrator account, scheduled task (WP-Cron) and log inspection.
- Quarantine suspicious files, restore them, export scan reports and clear logs.
- Active defense, uploads-folder PHP execution blocking, request filtering, targeted configuration-backup detection and escalating IP rate limiting.
- New-admin and role-change monitoring with security alerts, grouped duplicate notifications and trusted-proxy IP detection.
- Visual self-test with safe file/database markers and WAF verification.
- Free and PRO access: Free includes 5 full scans; PRO unlocks unlimited scans and advanced features.
- PRO checkout and license verification through UA Project Manager / Pay Box (Freemius is configured centrally).
- GitHub Releases updater and version shown in the WordPress admin screen.
- Optional admin footer advertising connected to UA Project Manager.

## Requirements / Вимоги

- WordPress 5.0+
- PHP 7.4+
- Administrator permissions for scans and security settings.

## Installation and updates / Встановлення й оновлення

Install the plugin ZIP from **WordPress → Plugins → Add New → Upload Plugin**. Future releases are delivered through **Plugins → Update Now** using GitHub Releases; manual ZIP reinstall is not the normal update path.

Open **UA Backdoor Guard** in the WordPress admin menu for the complete scanner and quarantine tools. The separate **Self-Test 3.5.3** submenu contains the new visual WAF and update/license checks.

Repository: https://github.com/portallcomua/ua-backdoor-guard
