# Examples

## 1. Real-Time Discovery with `jq` and `nmap`

Watch all active interfaces, stream pretty-printed JSON via `jq`, and scan new hosts asynchronously with a 5-minute per-host cooldown:

```shell
sudo arpwitch --exec-nmap --exec-on new_ip --exec-concurrency 4 --exec-cooldown 300 --ignore-probes | jq .
```

## 2. Syslog Alert on ARP Spoofing / MAC Changes

Use `--exec-on mac_change` to fire `--exec` **only** when an existing IP is claimed by a different MAC address (while `stdout` continues streaming all selected events):

```shell
sudo arpwitch --ignore-probes --exec-on mac_change \
  --exec 'logger -t arpwitch "ALERT: ${ARPWITCH_IP} changed MAC to ${ARPWITCH_HW} (${ARPWITCH_VENDOR}) on ${ARPWITCH_IFACE}"'
```

## 3. Slack Webhook Alerts

Send formatted alerts to a Slack Incoming Webhook on new hosts and MAC changes, using `jq` to safely JSON-encode `ARPWITCH_*` environment variables and `--exec-cooldown` to avoid alert storms:

```shell
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T000/B000/XXXX"

sudo -E arpwitch --ignore-probes --exec-on new_ip,mac_change --exec-cooldown 300 \
  --exec 'curl -fsS -X POST -H "Content-type: application/json" \
    --data "$(jq -n \
      --arg trigger "${ARPWITCH_TRIGGER}" \
      --arg ip "${ARPWITCH_IP}" \
      --arg hw "${ARPWITCH_HW}" \
      --arg vendor "${ARPWITCH_VENDOR:-unknown}" \
      --arg iface "${ARPWITCH_IFACE:-unknown}" \
      --arg ts "${ARPWITCH_TS}" \
      "{text: (\"*arpwitch* [\" + \$trigger + \"] `\" + \$ip + \"` -> `\" + \$hw + \"` (\" + \$vendor + \") on \" + \$iface + \" at \" + \$ts)}")" \
    "${SLACK_WEBHOOK_URL}"'
```

## 4. Email Alerts

Send an email notification on ARP MAC-change events using `mail` (from `mailutils` / `s-nail`) or `msmtp`:

```shell
sudo arpwitch --ignore-probes --exec-on mac_change --exec-cooldown 300 \
  --exec 'printf "Arpwitch Alert\n\nTrigger:   %s\nProtocol:  %s\nIP:        %s\nMAC:       %s\nVendor:    %s\nInterface: %s\nTime:      %s\n" \
    "${ARPWITCH_TRIGGER}" "${ARPWITCH_PROTOCOL}" "${ARPWITCH_IP}" "${ARPWITCH_HW}" \
    "${ARPWITCH_VENDOR:-unknown}" "${ARPWITCH_IFACE:-unknown}" "${ARPWITCH_TS}" \
    | mail -s "[arpwitch] ${ARPWITCH_TRIGGER}: ${ARPWITCH_IP} (${ARPWITCH_HW})" netops@example.com'
```

## 5. Multi-Action Dispatcher Script (Routing by Trigger)

To combine multiple actions (e.g., scan new hosts with `nmap` **and** notify Slack + email on MAC changes), point `--exec` at a small script that switches on `${ARPWITCH_TRIGGER}`:

```bash
#!/usr/bin/env bash
# /usr/local/bin/arpwitch-dispatch.sh
set -euo pipefail

case "${ARPWITCH_TRIGGER}" in
  new_ip_*)
    nmap -n -T4 -Pn -oX "/var/lib/arpwitch/nmap-${ARPWITCH_IP}-${ARPWITCH_TS_SHORT}.xml" "${ARPWITCH_IP}"
    ;;
  mac_change_*)
    msg="[arpwitch] MAC CHANGE: ${ARPWITCH_IP} -> ${ARPWITCH_HW} (${ARPWITCH_VENDOR:-unknown}) on ${ARPWITCH_IFACE:-?}"
    logger -t arpwitch "${msg}"
    printf '%s\n' "${msg}" | mail -s "[arpwitch] MAC change on ${ARPWITCH_IP}" netops@example.com
    if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
      curl -fsS -X POST -H "Content-type: application/json" \
        --data "$(jq -n --arg text "${msg}" '{text: $text}')" \
        "${SLACK_WEBHOOK_URL}"
    fi
    ;;
esac
```

Run it with:

```shell
sudo -E arpwitch --ignore-probes --exec-cooldown 300 --exec /usr/local/bin/arpwitch-dispatch.sh
```

## 6. Bind to Specific Interfaces & Exclude Container Subnets

Monitor only `eth0` and `eth1`, enable IPv6 NDP, and ignore Docker bridge and link-local ranges:

```shell
sudo arpwitch -I eth0 -I eth1 --ndp \
  --cidr-exclude 172.17.0.0/16 \
  --cidr-exclude 169.254.0.0/16 \
  -f /var/lib/arpwitch/arpwitch.dat
```

## 7. Custom OUI Database & Live `SIGHUP` Reload

Dump the built-in OUI database, customize it, and load it as the sole OUI source:

```shell
arpwitch --oui-dump > /etc/arpwitch/oui.tsv
printf 'DEADBEEF\tInternal Lab VM\n' >> /etc/arpwitch/oui.tsv
sudo arpwitch --oui-file /etc/arpwitch/oui.tsv
```

Send `SIGHUP` at any time to flush `arpwitch.dat` and reload `--oui-file` without interrupting capture:

```shell
sudo kill -HUP "$(pidof arpwitch)"
```

## 8. Querying Observations & Stats

```shell
# Exact IPv4, IPv6, or MAC lookup
arpwitch -q 192.168.1.1
arpwitch -q cc:32:e5:00:00:00

# Subnet CIDR query (JSON or aligned table)
arpwitch -q 192.168.1.0/24
arpwitch -q 192.168.1.0/24 --format table

# Case-insensitive vendor search
arpwitch -q tp-link --format table

# Summary statistics
arpwitch --stats --format table
```

## 9. Hardened `systemd` Service (Non-Root with `CAP_NET_RAW`)

A copy of this unit is bundled in `.deb` and `.rpm` packages at `/usr/share/doc/arpwitch/arpwitch.service`:

```ini
[Unit]
Description=Arpwitch ARP/NDP Network Monitor
Documentation=https://threatpatrols.github.io/arpwitch/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=arpwitch
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ExecStart=/usr/bin/arpwitch --ignore-probes -f /var/lib/arpwitch/arpwitch.dat
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```
