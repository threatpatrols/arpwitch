# Recipe: Multi-Action Dispatcher (`nmap` + Slack + Email)

Because `arpwitch` exports structured `ARPWITCH_*` environment variables to every `--exec` child process, a single lightweight dispatcher script can route different triggers to completely different actions - without complicating CLI flags.

In this recipe:

- **`new_ip_*`** triggers an asynchronous `nmap` XML scan saved to `/var/lib/arpwitch/scans/`
- **`mac_change_*`** triggers immediate **syslog**, **email**, and **Slack** alerts

## 1. Configure Secrets & Recipients

```shell
sudo install -d -m 0755 /etc/arpwitch
sudo tee /etc/arpwitch/dispatch.env >/dev/null <<'EOF'
ARPWITCH_MAIL_TO="netops@example.com"
SLACK_WEBHOOK_URL="https://hooks.slack.com/services/<WORKSPACE_ID>/<CHANNEL_ID>/<TOKEN>"
EOF
sudo chmod 0600 /etc/arpwitch/dispatch.env
```

## 2. Install the Dispatcher Script

Create `/usr/local/bin/arpwitch-dispatch.sh`:

```shell
sudo tee /usr/local/bin/arpwitch-dispatch.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

host="$(hostname -s 2>/dev/null || hostname)"

case "${ARPWITCH_TRIGGER}" in
  new_ip_*)
    mkdir -p /var/lib/arpwitch/scans
    nmap -n -T4 -Pn \
      -oX "/var/lib/arpwitch/scans/nmap-${ARPWITCH_IP}-${ARPWITCH_TS_SHORT}.xml" \
      "${ARPWITCH_IP}"
    ;;

  mac_change_*)
    msg="[arpwitch:${host}] MAC CHANGE: ${ARPWITCH_IP} -> ${ARPWITCH_HW} (${ARPWITCH_VENDOR:-unknown}) on ${ARPWITCH_IFACE:-?}"
    logger -t arpwitch "${msg}"

    if [ -n "${ARPWITCH_MAIL_TO:-}" ] && command -v mail >/dev/null 2>&1; then
      printf '%s\nTime: %s\n' "${msg}" "${ARPWITCH_TS}" \
        | mail -s "[arpwitch] MAC change on ${ARPWITCH_IP}" "${ARPWITCH_MAIL_TO}" || true
    fi

    if [ -n "${SLACK_WEBHOOK_URL:-}" ] && command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
      curl -fsS -m 10 -X POST -H "Content-type: application/json" \
        --data "$(jq -n --arg text ":rotating_light: ${msg}" '{text: $text}')" \
        "${SLACK_WEBHOOK_URL}" >/dev/null || true
    fi
    ;;
esac
EOF
sudo chmod 0755 /usr/local/bin/arpwitch-dispatch.sh
```

## 3. Create the `systemd` Service

Create `/etc/systemd/system/arpwitch-dispatch.service`:

```ini
[Unit]
Description=Arpwitch ARP/NDP Monitor (Multi-Action Dispatcher)
Documentation=https://threatpatrols.github.io/arpwitch/recipes/multi-action-dispatcher/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=arpwitch
EnvironmentFile=/etc/arpwitch/dispatch.env
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ExecStart=/usr/bin/arpwitch \
  --ignore-probes \
  --exec-on new_ip,mac_change \
  --exec-concurrency 4 \
  --exec-cooldown 300 \
  --exec-timeout 45 \
  --exec /usr/local/bin/arpwitch-dispatch.sh \
  -f /var/lib/arpwitch/arpwitch.dat
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

## 4. Enable & Start

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now arpwitch-dispatch.service
sudo journalctl -u arpwitch-dispatch.service -f -o cat | jq .
```
