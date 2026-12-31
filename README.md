# PYLON


**Stealth & Control Wrapper for ALFA Wireless Adapters on Kali Linux**
Mainly for the AWUS1900 802.11ac 1900 Mbps Dual band 2.4/5 GHz Wi-Fi USB Adapter

PYLON is a simple shell framework to manage your ALFA USB WiFi adapter for **HTB labs**, **CEH practice**, or personal research.  
It provides easy toggling between **LISTEN mode** and **active managed mode** while minimizing unnecessary wireless footprint.

---

## Features

- 🔒 **Listen mode**:
  - Monitor mode enabled
  - Randomized MAC address
  - TX power lowered to reduce signal leakage
  - `nftables` blocks locally generated IPv4 and IPv6 output on PYLON. Raw link-layer transmissions are outside this rule. See [firewall scope](docs/wireless-firewall.md).

- 📡 **Loud mode** (active):
  - Managed mode enabled
  - Randomized MAC address
  - Removes only the PYLON output block

- 🔀 **Switch command** to toggle between listen/loud
- 📑 **Audit command** to print current adapter state (MACs, driver, nftables, etc.)
- ⚙️ **Boot mode** option — auto-start in LISTEN mode each boot
- Automatic **udev rule** renames your ALFA interface to `PYLON`

---

## Installation

```bash
git clone https://github.com/Exterus/PYLON.git
cd PYLON
sudo ./pylon.sh setup
Usage

After setup, you can toggle modes with:

sudo /usr/local/bin/pylon.sh listen     # LISTEN (monitor, txpower 10, random MAC, local IPv4/IPv6 output blocked on PYLON)
sudo /usr/local/bin/pylon.sh loud       # Active mode (managed, random MAC, PYLON block removed)
sudo /usr/local/bin/pylon.sh switch     # Toggle between modes
sudo /usr/local/bin/pylon.sh audit      # Print current PYLON state
sudo /usr/local/bin/pylon.sh boot-listen on   # Auto start in listen mode at boot

License

MIT License. See LICENSE for details.

Acknowledgment:
This project references and builds upon morrownr’s rtl8814au driver, which is GPLv2 licensed.
All credit for driver development goes to morrownr and contributors.
EOF
