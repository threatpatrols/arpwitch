# Systemd Examples

## Hardened Non-Root Service (`CAP_NET_RAW`)

`.deb` and `.rpm` packages install this sample unit at `/usr/share/doc/arpwitch/arpwitch.service`. Copy it to `/etc/systemd/system/arpwitch.service`:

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

Enable and start the service:

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now arpwitch.service
```

## Inspecting Events & Reloading

`arpwitch` writes NDJSON events to `stdout` (captured by `journald`) and diagnostics to `stderr`:

```shell
# Tail live NDJSON events
sudo journalctl -u arpwitch.service -f -o cat | jq .

# Flush arpwitch.dat immediately and reload --oui-file without restarting capture
sudo systemctl reload arpwitch.service
```

## Multi-Interface Drop-In Override

Customize interfaces, CIDR exclusions, or IPv6 NDP without editing the base unit file:

```shell
sudo systemctl edit arpwitch.service
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/arpwitch -I eth0 -I eth1 --ndp --ignore-probes \
  --cidr-exclude 172.17.0.0/16 \
  -f /var/lib/arpwitch/arpwitch.dat
```

Then apply:

```shell
sudo systemctl restart arpwitch.service
```

!!! tip "Looking for Alerting Services?"
    See the complete copy-pasteable systemd recipes for **[Email Alerts](../recipes/email-alerts-systemd.md)** and **[Slack Alerts](../recipes/slack-alerts-systemd.md)**.
