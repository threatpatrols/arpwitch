# Examples

## 1. Real-Time Discovery with `jq` and `nmap`

Watch all active interfaces, stream pretty-printed JSON via `jq`, and scan new hosts asynchronously with a 5-minute per-host cooldown:

```shell
sudo arpwitch --exec-nmap --exec-concurrency 4 --exec-cooldown 300 --ignore-probes | jq .
```

## 2. Alert on ARP Spoofing / MAC Changes

Trigger a webhook or alert script whenever `arpwitch` observes a MAC change (`mac_change_*`):

```shell
sudo arpwitch --ignore-probes \
  --exec 'case "${ARPWITCH_TRIGGER}" in mac_change_*) logger -t arpwitch "ALERT: IP {IP} changed MAC to {HW} ({VENDOR})" ;; esac'
```

## 3. Bind to Specific Interfaces

Monitor only `eth0` and `eth1`:

```shell
sudo arpwitch -I eth0 -I eth1 -f /var/lib/arpwitch/arpwitch.dat
```

## 4. Custom OUI Database

Dump the built-in OUI database, customize it, and load it as the sole OUI source:

```shell
arpwitch --oui-dump > /etc/arpwitch/oui.tsv
echo -e "DEADBEEF\tInternal Lab VM" >> /etc/arpwitch/oui.tsv
sudo arpwitch --oui-file /etc/arpwitch/oui.tsv
```

## 5. Querying Observations & Stats

```shell
# Exact IPv4 or MAC lookup
arpwitch -q 192.168.1.1
arpwitch -q cc:32:e5:00:00:00

# Subnet CIDR query
arpwitch -q 192.168.1.0/24

# Case-insensitive vendor search
arpwitch -q tp-link

# Summary statistics
arpwitch --stats
```

## 6. Hardened `systemd` Service (Non-Root with `CAP_NET_RAW`)

```ini
[Unit]
Description=Arpwitch ARP Monitor
After=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=arpwitch
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ExecStart=/usr/bin/arpwitch --ignore-probes -f /var/lib/arpwitch/arpwitch.dat
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
