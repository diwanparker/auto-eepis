# auto-eepis

Event-driven captive portal auto-login for **EEPIS WLAN (`eepiswlan`)** across **Windows**, **Linux**, and **rooted Android** — zero polling loops, strict TLS verification, and hardened credential storage.

## Security & Architecture Baseline
- **Zero polling / zero background CPU:** Triggered natively by OS network events on every platform.
- **Strict TLS verification:** No `curl -k` / certificate bypass. Validates `https://iac2.pens.ac.id:8003` against trusted Let's Encrypt ISRG CAs to prevent Evil Twin / MITM credential theft on open campus Wi-Fi.
- **Hardened credential handling:**
  - **Windows:** Encrypted per-user/per-machine via Windows DPAPI (`%LOCALAPPDATA%\auto-eepis\cred.xml`, DACL restricted to current user + `SYSTEM`).
  - **Linux:** Root-only `/etc/auto-eepis/cred.env` (`mode 600`), parsed without `eval`/`source`, streamed to `curl` via stdin (`--config -`) so passwords never appear in `ps` or `/proc/*/cmdline`.
  - **Android:** Root-only `/data/adb/auto-eepis/cred.env` (`mode 600`), streamed directly from Windows DPAPI over ADB without touching PC disk or `/sdcard`, plus `--interface wlan0` binding so mobile data never interferes.
- **Anti-lockout cooldown & concurrency locks:** Prevents duplicate POSTs and avoids hammering RADIUS/LDAP if credentials are rejected.
- **Captive pre-check:** Skips login immediately when internet connectivity is already active.

## Repository Layout
```text
auto-eepis/
├── windows/
│   ├── eepis-login.ps1      # Core Windows PowerShell 5.1+ login script
│   ├── setup.ps1            # Installer, status checker, and uninstaller (no UAC required)
│   └── test-eepis.ps1       # Automated verification suite (30 assertions)
├── linux/
│   ├── eepis-login.sh       # Hardened POSIX sh login script
│   ├── 90-eepis-portal      # NetworkManager dispatcher hook (up, dhcp4-change, connectivity-change)
│   ├── install.sh           # Root installer / status / uninstaller
│   └── test-linux.sh        # Automated verification suite (13 assertions)
└── android/
    ├── eepis-login.sh       # Rooted Android login script (--interface wlan0 + verified ISRG CA bundle)
    ├── 90-auto-eepis.sh     # KernelSU / Magisk service.d zero-polling netlink listener (ip -4 monitor)
    └── deploy-android.ps1   # Windows-to-Android ADB deployer & manager
```

---

## Quick Start

### Windows 10 / 11 (No Admin Required)
Triggers automatically on **WLAN AutoConfig Event `8001` (`SSID = eepiswlan`)**, **NCSI Event `4038` (Hotspot detected)**, and **User Logon (`+5s`)**.

```powershell
# Install and store DPAPI-encrypted credentials
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1

# Check task status & recent logs
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Status

# Update script without re-entering credentials
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -KeepCredential

# Run automated tests
powershell -ExecutionPolicy Bypass -File .\windows\test-eepis.ps1

# Uninstall (add -PurgeData to delete credentials & logs)
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Uninstall -PurgeData
```

### Linux (NetworkManager)
Triggers automatically on **`up`**, **`dhcp4-change`**, and **`connectivity-change` (`PORTAL`)**.

```sh
# Install hook & root-only credentials
sudo sh ./linux/install.sh

# Check status & recent logs
sudo sh ./linux/install.sh --status

# Run automated tests
sh ./linux/test-linux.sh

# Uninstall (add --purge to remove credentials & logs)
sudo sh ./linux/install.sh --uninstall --purge
```

### Android (Rooted — KernelSU / Magisk via ADB)
Triggers automatically on boot and via kernel netlink **`ip -4 monitor addr dev wlan0`** (0% idle CPU, no wakelocks). Reuses credentials directly from Windows DPAPI after running `windows\setup.ps1`.

```powershell
# Deploy scripts, verified ISRG CA bundle, and stream credentials via ADB
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1

# Check netlink monitor status & device logs
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -Status

# Run a manual test login on the device (add -Force to bypass online check)
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -TestLogin

# Uninstall from device
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -Uninstall
```

## License
MIT — see [LICENSE](LICENSE).
