# Other Command Examples

## Querying the Datafile (`--query`)

By default, `--query` reads `./arpwitch.dat` (override with `-f <path>`) and outputs pretty-printed JSON. Add `--format table` for quick terminal triage.

```shell
# Exact IPv4, IPv6, or MAC lookup (accepts ':' or '-' separators)
arpwitch -q 192.168.1.1
arpwitch -q fe80::1
arpwitch -q cc:32:e5:00:00:00
arpwitch -q CC-32-E5-00-00-00

# Subnet CIDR lookup (IPv4 or IPv6)
arpwitch -q 192.168.1.0/24
arpwitch -q 192.168.1.0/24 --format table
arpwitch -q fe80::/10 --format table

# Case-insensitive vendor substring search
arpwitch -q tp-link --format table

# Dump entire datafile as JSON
arpwitch -f /var/lib/arpwitch/arpwitch.dat -q all | jq .
```

## Summary Statistics (`--stats`)

View host counts, total observations, and potential anomalies (`multi_hw_ips`, `multi_ip_hws`):

```shell
# JSON output
arpwitch -f /var/lib/arpwitch/arpwitch.dat --stats

# Aligned table output
arpwitch -f /var/lib/arpwitch/arpwitch.dat --stats --format table
```

## Built-In OUI Inspection & Custom OUI File

Dump the embedded 32,500+ entry IEEE OUI database as sorted `HEX6<TAB>Vendor` TSV:

```shell
arpwitch --oui-dump | head -n 20
arpwitch --oui-dump | grep -i "raspberry"
```

Customize the table and use `--oui-file` to **replace** the built-in database:

```shell
arpwitch --oui-dump > /etc/arpwitch/oui.tsv
printf 'DEADBEEF\tInternal Lab VM\n' >> /etc/arpwitch/oui.tsv
sudo arpwitch --oui-file /etc/arpwitch/oui.tsv
```

Reload an updated `--oui-file` live without restarting capture:

```shell
sudo kill -HUP "$(pidof arpwitch)"
```

## Shell Completions

Generate tab-completion scripts for `bash`, `zsh`, `fish`, `elvish`, or `powershell`:

```shell
# Bash
arpwitch --completions bash | sudo tee /etc/bash_completion.d/arpwitch >/dev/null

# Zsh
arpwitch --completions zsh > ~/.zfunc/_arpwitch

# Fish
arpwitch --completions fish > ~/.config/fish/completions/arpwitch.fish
```

## Version & Witch

```shell
arpwitch --version
arpwitch --witch
```
