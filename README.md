# UA Backdoor Guard for WordPress

**Current version: 3.5.0**

UA Backdoor Guard is a WordPress security plugin with a file/database scanner, WAF protection, safe visual self-test and GitHub-based updates.

## Features / Можливості

- Ukrainian and English admin interface with automatic locale selection.
- Batched file scanning and heuristic inspection of suspicious PHP-like files.
- Database review for suspicious injected content.
- Firewall rules for dangerous requests and temporary IP rate limiting.
- Safe visual self-test with inert file/database markers, WAF verification and administrator email test.
- Administrator alerts for detected events.
- Quarantine and security status tools.
- Free and PRO feature access with checkout and entitlement verification through UA Project Manager / Pay Box (Freemius is configured centrally).
- GitHub release updater; update package is published as `ua-backdoor-guard.zip`.
- Optional admin footer advertising connected to UA Project Manager.

## Requirements / Вимоги

- WordPress 5.8+
- PHP 7.4+
- Administrator permissions for plugin settings and scans.

## Installation and updates / Встановлення й оновлення

Install the ZIP from **WordPress → Plugins → Add New → Upload Plugin**. Future releases are delivered through **Plugins → Update Now** using GitHub Releases; manual ZIP reinstall is not the normal update path.

Install the plugin, activate it, then open **UA Backdoor Guard** in the WordPress admin menu. PRO checkout and license verification are managed through the central UA Project Manager service.

Repository: https://github.com/portallcomua/ua-backdoor-guard
