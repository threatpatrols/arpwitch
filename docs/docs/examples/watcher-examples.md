# Watcher Examples

## Basic Real-Time Watching

Start sniffing all active interfaces immediately, persisting automatically to `./arpwitch.dat`, and pretty-print NDJSON events with `jq`:

```shell
sudo arpwitch | jq .
```

## Watch Specific Interfaces with IPv6 NDP

Monitor only `eth0` and `eth1`, enable IPv6 ICMPv6 Neighbor Discovery (`--ndp`), and ignore `0.0.0.0` / `::` DAD probes:

```shell
sudo arpwitch -I eth0 -I eth1 --ndp --ignore-probes -f /var/lib/arpwitch/arpwitch.dat | jq .
```

## Subnet Filtering (`--cidr-include` / `--cidr-exclude`)

Ignore noisy Docker bridge and link-local ranges:

```shell
sudo arpwitch --ignore-probes \
  --cidr-exclude 172.17.0.0/16 \
  --cidr-exclude 169.254.0.0/16
```

Or watch **only** specific LAN subnets (IPv4 and IPv6):

```shell
sudo arpwitch --ndp \
  --cidr-include 192.168.1.0/24 \
  --cidr-include 10.10.0.0/16 \
  --cidr-include fe80::/10
```

## Automatic `nmap` Discovery on New Hosts

Run `nmap` asynchronously whenever a new IP is observed, with up to 4 concurrent scans and a 5-minute per-host cooldown so ARP capture never stalls:

```shell
sudo arpwitch --exec-nmap --exec-on new_ip \
  --exec-concurrency 4 --exec-cooldown 300 --ignore-probes | jq .
```

## Syslog Alert on ARP Spoofing / MAC Changes

Use `--exec-on mac_change` to fire `--exec` **only** when an already-known IP is claimed by a different MAC address:

```shell
sudo arpwitch --ignore-probes --exec-on mac_change \
  --exec 'logger -t arpwitch "ALERT: ${ARPWITCH_IP} changed MAC to ${ARPWITCH_HW} (${ARPWITCH_VENDOR}) on ${ARPWITCH_IFACE}"'
```

## Select All Requests, Ignore Replies

Stream every ARP request (including previously seen hosts) while suppressing ARP replies:

```shell
sudo arpwitch --request-all --reply-none --dedup-ms 500 | jq .
```
