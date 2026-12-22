# Range address inventory and drift checks

`ops/range_addresses.py` is deployment tooling, not shipped to boxes and not
imported by the engine. Keep the real inventory in a local, root-only file
(outside git) — it contains VMIDs, MACs, and range addresses.

```bash
# Read-only drift check against guest-agent observations gathered by the
# operator/PVE tooling as JSON: {"102": ["10.67.2.2"], ...}
python3 ops/range_addresses.py verify \
  --inventory /etc/huitzilopochtli/range-addresses.yaml \
  --observed /tmp/observed-addresses.json

# Render a Debian 13 ifupdown stanza (prints only; review before applying)
python3 ops/range_addresses.py render \
  --inventory /etc/huitzilopochtli/range-addresses.yaml \
  --host huitz-engine-range --with-dhcpcd-actions
```

The inventory is the expected state, not a report of current addresses: a
host reporting a different address (or another host's expected address) fails
`verify`. Apply DHCP reservations/static config only in an owner-approved
window, keep the previous config for rollback, and verify after reboot.
