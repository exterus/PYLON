# Wireless firewall isolation

The wireless mode commands own only `inet pylon`. Do not place unrelated rules or custom tables inside this reserved table. Each successful transition replaces that table atomically, resetting its counters; unrelated tables, including `inet pylon_ingest`, are not changed. A failed transaction returns failure. The scripts no longer load `/etc/nftables-pylon.nft` or enable the global nftables service. Do not load stale legacy files manually. Site-wide firewall persistence is the administrator's responsibility.

LISTEN installs an output-hook block for locally generated IPv4/IPv6 network traffic on the PYLON interface before changing its mode. This is not a hardware RF transmission interlock, bridge/forwarding control, or guarantee against raw link-layer transmission. MAC and TX-power changes remain best-effort, with warnings. LOUD removes the PYLON block only after managed mode and link-up succeed; other firewall controls still apply. PYLON serializes mode operations with a root-owned lock in `/run`. Other firewall managers must not overwrite the reserved table while PYLON uses it.

If LISTEN fails after installing the block, it reports failure and retains the block. Recovery attempts to restore link and NetworkManager control only for a previously up, managed-mode interface that still reports managed mode and has known NetworkManager ownership. Re-enabling NetworkManager can trigger reconnection. MAC addresses and previous connections are not restored. Check the adapter manually after any failure.

## Regression tests

From the repository root, as a normal user:

```sh
python3 tests/test_wireless_firewall.py
```

The mock tests validate Bash syntax, exact scoped transactions, failure propagation, and mode transition order. They execute no live firewall or adapter commands.

On a disposable Linux test VM with Python 3, Bash, nftables, and network namespace support:

```sh
sudo python3 tests/test_wireless_firewall.py --kernel
```

The optional test uses a new network namespace, seeds unrelated canary tables, and checks that they survive repeated mode firewall transactions. If namespace creation is denied, the integration test fails rather than operating on the host. This does not test RF operation or device drivers.

Do not overwrite a deployed, fingerprinted PYLON installation with a repository checkout. Review and validate the candidate separately, then perform an authorized baseline update if adopting it.
