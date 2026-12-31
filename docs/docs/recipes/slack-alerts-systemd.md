# Recipe: Slack Alerts with `systemd`

This recipe sets up a hardened, non-root `systemd` service that posts real-time ARP/NDP alerts to a Slack Incoming Webhook while keeping the webhook URL out of the `systemd` unit file.

## Prerequisites

- `arpwitch` installed at `/usr/bin/arpwitch` (see [Install & Verify](../install.md))
- `curl` and `jq` installed (`sudo apt-get install -y curl jq` or `sudo dnf install -y curl jq`)
- A Slack Incoming Webhook URL

## 1. Store the Webhook URL Securely

Create `/etc/arpwitch/slack.env` readable only by root (systemd loads `EnvironmentFile` before dropping privileges for `DynamicUser=yes`):

```shell
sudo install -d -m 0755 /etc/arpwitch
sudo tee /etc/arpwitch/slack.env >/dev/null <<'EOF'
SLACK_WEBHOOK_URL="https://hooks.slack.com/services/<WORKSPACE_ID>/<CHANNEL_ID>/<TOKEN>"
EOF
sudo chmod 0600 /etc/arpwitch/slack.env
```

## 2. Install the Slack Alert Script

Create `/usr/local/bin/arpwitch-slack-alert.sh` using `jq -n` so vendor names with quotes or special characters are always valid JSON:

```shell
sudo tee /usr/local/bin/arpwitch-slack-alert.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

host="$(hostname -s 2>/dev/null || hostname)"

icon=":mag:"
case "${ARPWITCH_TRIGGER}" in
  mac_change_*) icon=":rotating_light:" ;;
esac

payload="$(jq -n \
  --arg icon "${icon}" \
  --arg host "${host}" \
  --arg trigger "${ARPWITCH_TRIGGER}" \
  --arg proto "${ARPWITCH_PROTOCOL}" \
  --arg ip "${ARPWITCH_IP}" \
  --arg hw "${ARPWITCH_HW}" \
  --arg vendor "${ARPWITCH_VENDOR:-unknown}" \
  --arg iface "${ARPWITCH_IFACE:-unknown}" \
  --arg ts "${ARPWITCH_TS}" \
  '{
    text: ($icon + " *arpwitch* on `" + $host + "` [`" + $proto + "` / `" + $trigger + "`]\n"
      + "• *IP:* `" + $ip + "`\n"
      + "• *MAC:* `" + $hw + "` (" + $vendor + ")\n"
      + "• *Interface:* `" + $iface + "`  |  *Time:* " + $ts)
  }')"

curl -fsS -m 10 -X POST \
  -H "Content-type: application/json" \
  --data "${payload}" \
  "${SLACK_WEBHOOK_URL}" >/dev/null
EOF
sudo chmod 0755 /usr/local/bin/arpwitch-slack-alert.sh
```

## 3. Test the Script Standalone

```shell
sudo bash -c '
  set -a && source /etc/arpwitch/slack.env && set +a
  ARPWITCH_TRIGGER=mac_change_reply \
  ARPWITCH_PROTOCOL=arp \
  ARPWITCH_IP=192.168.1.10 \
  ARPWITCH_HW=00:d0:ef:11:22:33 \
  ARPWITCH_VENDOR="IGT" \
  ARPWITCH_IFACE=eth0 \
  ARPWITCH_TS="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" \
    /usr/local/bin/arpwitch-slack-alert.sh
'
```

## 4. Create the `systemd` Service

Create `/etc/systemd/system/arpwitch-slack.service`:

```ini
[Unit]
Description=Arpwitch ARP/NDP Monitor (Slack Alerts)
Documentation=https://threatpatrols.github.io/arpwitch/recipes/slack-alerts-systemd/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=arpwitch
EnvironmentFile=/etc/arpwitch/slack.env
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ExecStart=/usr/bin/arpwitch \
  --ignore-probes \
  --exec-on new_ip,mac_change \
  --exec-cooldown 300 \
  --exec-timeout 15 \
  --exec /usr/local/bin/arpwitch-slack-alert.sh \
  -f /var/lib/arpwitch/arpwitch.dat
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

## 5. Enable, Start, and Verify

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now arpwitch-slack.service
sudo journalctl -u arpwitch-slack.service -f -o cat | jq .
```
