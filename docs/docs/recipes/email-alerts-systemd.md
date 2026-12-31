# Recipe: Email Alerts with `systemd`

This recipe sets up a hardened, non-root `systemd` service that watches your LAN for new hosts or ARP MAC changes (spoofing / NIC swaps) and sends formatted email alerts with per-host cooldown protection.

## Prerequisites

- `arpwitch` installed at `/usr/bin/arpwitch` (see [Install & Verify](../install.md))
- A local mail submission command such as `mail` (`mailutils` / `s-nail`) or `msmtp` configured to relay mail.

## 1. Create the Alert Configuration

Store recipient and sender settings in `/etc/arpwitch/email.env`:

```shell
sudo install -d -m 0755 /etc/arpwitch
sudo tee /etc/arpwitch/email.env >/dev/null <<'EOF'
ARPWITCH_MAIL_TO="netops@example.com"
ARPWITCH_MAIL_SUBJECT_PREFIX="[arpwitch]"
EOF
sudo chmod 0640 /etc/arpwitch/email.env
```

## 2. Install the Email Alert Script

Create `/usr/local/bin/arpwitch-email-alert.sh` reading `arpwitch`'s built-in `ARPWITCH_*` environment variables:

```shell
sudo tee /usr/local/bin/arpwitch-email-alert.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

host="$(hostname -f 2>/dev/null || hostname)"
subject="${ARPWITCH_MAIL_SUBJECT_PREFIX:-[arpwitch]} ${ARPWITCH_TRIGGER}: ${ARPWITCH_IP} (${ARPWITCH_HW}) on ${host}"

printf '%s\n' \
  "Arpwitch Network Alert" \
  "======================" \
  "" \
  "Host:      ${host}" \
  "Trigger:   ${ARPWITCH_TRIGGER}" \
  "Protocol:  ${ARPWITCH_PROTOCOL}" \
  "Operation: ${ARPWITCH_OP}" \
  "IP:        ${ARPWITCH_IP}" \
  "MAC:       ${ARPWITCH_HW}" \
  "Vendor:    ${ARPWITCH_VENDOR:-unknown}" \
  "Target IP: ${ARPWITCH_DST_IP}" \
  "Interface: ${ARPWITCH_IFACE:-unknown}" \
  "Timestamp: ${ARPWITCH_TS}" \
  | mail -s "${subject}" "${ARPWITCH_MAIL_TO}"
EOF
sudo chmod 0755 /usr/local/bin/arpwitch-email-alert.sh
```

## 3. Test the Script Standalone

Before enabling the service, verify mail delivery with mock environment variables:

```shell
sudo bash -c '
  set -a
  source /etc/arpwitch/email.env
  set +a
  ARPWITCH_TRIGGER=mac_change_reply \
  ARPWITCH_PROTOCOL=arp \
  ARPWITCH_OP=reply \
  ARPWITCH_IP=192.168.1.10 \
  ARPWITCH_HW=00:d0:ef:11:22:33 \
  ARPWITCH_VENDOR="IGT" \
  ARPWITCH_DST_IP=192.168.1.10 \
  ARPWITCH_IFACE=eth0 \
  ARPWITCH_TS="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" \
    /usr/local/bin/arpwitch-email-alert.sh
'
```

## 4. Create the `systemd` Service

Create `/etc/systemd/system/arpwitch-email.service` (adjust `--exec-on` to `mac_change` for spoofing-only alerts, or `new_ip,mac_change` to include newly discovered hosts):

```ini
[Unit]
Description=Arpwitch ARP/NDP Monitor (Email Alerts)
Documentation=https://threatpatrols.github.io/arpwitch/recipes/email-alerts-systemd/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=arpwitch
EnvironmentFile=/etc/arpwitch/email.env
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
  --exec /usr/local/bin/arpwitch-email-alert.sh \
  -f /var/lib/arpwitch/arpwitch.dat
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

## 5. Enable, Start, and Monitor

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now arpwitch-email.service
sudo systemctl status arpwitch-email.service

# Watch live NDJSON events
sudo journalctl -u arpwitch-email.service -f -o cat | jq .
```

!!! tip "Tuning Noise"
    Add `--cidr-exclude 172.17.0.0/16 --cidr-exclude 169.254.0.0/16` or bind to a specific interface (`-I eth0`) in `ExecStart` to avoid container/link-local chatter.
