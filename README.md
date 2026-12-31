# PYLON

PYLON combines wireless interface management with defensive telemetry, evidence processing and local audit tools. This checkout is a development build.

## Read-only checks

From the repository root, run these as your normal user.

```bash
./pylon.sh --version
./pylon.sh help
./pylon.sh doctor
./pylon.sh status
```

The version identifies this source tree. The doctor command checks selected commands on PATH. It does not certify deployment readiness. Status queries the local Suricata service, dashboard unit and three timers. Active timers alone do not confirm successful jobs or a passing audit.

Doctor and status return 0 when all listed checks pass, 1 for missing tools or non-active units, and 2 for invalid arguments, invalid version data or unavailable systemd support as applicable.

## Layout and installation

The launcher resolves modules relative to its own directory. Keep VERSION, modules and scripts alongside it. The controller entry points are `./pylon.sh wireless <command>` and `./pylon.sh legacy <command>`. Other listed module names are reserved.

Wireless setup handles dependencies and device naming. It does not install a system-wide launcher. Boot integration still expects a standalone controller at `/usr/local/bin/pylon.sh`. Do not replace that file with this dispatcher or enable boot integration from this checkout.

See [firewall scope](docs/wireless-firewall.md), [defensive telemetry](modules/defensive-telemetry/README.md), [deployment](docs/deployment.md), [testing](docs/testing.md) and [release history](CHANGELOG.md).

## License and acknowledgement

MIT License. See LICENSE for details.

Acknowledgment:
This project references and builds upon morrownr’s rtl8814au driver, which is GPLv2 licensed.
All credit for driver development goes to morrownr and contributors.
