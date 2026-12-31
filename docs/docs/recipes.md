# Recipes

Turnkey, copy-pasteable production setups combining `arpwitch`, `--exec` alert scripts, and hardened `systemd` units:

- **[Slack Alerts (systemd)](recipes/slack-alerts-systemd.md)** - post structured ARP/NDP alerts to a Slack channel using an Incoming Webhook with secrets stored outside the unit file.
- **[Email Alerts (systemd)](recipes/email-alerts-systemd.md)** - receive email alerts on new hosts or ARP MAC-change (spoofing) events with rate-limiting and `msmtp` / `mail`.
- **[Multi-Action Dispatcher](recipes/multi-action-dispatcher.md)** - route `new_ip_*` events to `nmap` XML discovery and `mac_change_*` events to syslog + Slack + email from one `systemd`-managed watcher.
