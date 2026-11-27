# auto-eepis

Otomatis login captive portal Wi-Fi kampus **EEPIS WLAN (`eepiswlan`)** tanpa perlu buka browser — tersedia untuk **Windows**, **Linux**, dan **Android (Root)**.

---

## Kenapa Pakai Ini?

* **Otomatis penuh:** Begitu connect ke `eepiswlan`, restart/boot, bangun dari sleep, atau sesi portal habis — langsung login sendiri dalam ~1 detik.
* **Bukan looping (0% CPU saat idle):** Tidak ada script yang jalan terus di background. Semua platform memakai **event hook bawaan OS**, jadi hanya bangun tepat saat ada event jaringan.
* **Aman di Wi-Fi kampus terbuka:**
  * **Validasi HTTPS/TLS ketat** (tidak pakai `curl -k`) untuk mencegah pencurian akun lewat Wi-Fi palsu (Evil Twin / MITM).
  * **Password tidak disimpan plaintext sembarangan** dan tidak pernah ditulis ke log atau argumen proses (`ps`).
  * **Anti-lockout cooldown:** Jika password salah/diganti, script otomatis berhenti mencoba selama 10 menit supaya akun tidak kena blokir.

---

## Cara Clone Repo

```bash
git clone https://github.com/diwanparker/auto-eepis.git
cd auto-eepis
```

---

## 1. Windows 10 / 11

**Syarat:** Tidak perlu Administrator/UAC, tidak perlu install aplikasi tambahan (pakai PowerShell & Task Scheduler bawaan Windows).

### Instalasi
Buka PowerShell di folder repo, lalu jalankan:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1
```

Masukkan **username** (contoh: `nama@it.student.pens.ac.id`) dan **password** (ketik 2x untuk konfirmasi). Selesai!

### Kapan Otomatis Jalan?
* Saat connect / reconnect ke Wi-Fi **`eepiswlan`** (Event `WLAN 8001`).
* Saat sesi portal habis / muncul captive portal (Event `NCSI 4038`).
* Saat laptop baru dinyalakan & kamu masuk desktop Windows (`+5 detik`).
* **Saat pakai Wi-Fi lain / offline:** tidak jalan sama sekali.

### Perintah Sehari-hari (Windows)
```powershell
# Cek status & 10 baris log terakhir
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Status

# Ganti password (jalankan ulang setup)
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1

# Update script tanpa input ulang password
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -KeepCredential

# Tes login manual (tampil detail proses)
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\auto-eepis\eepis-login.ps1" -Verbose

# Hapus total (task + kredensial + log)
powershell -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Uninstall -PurgeData
```

---

## 2. Linux (NetworkManager)

**Syarat:** Linux dengan `NetworkManager` dan `curl` (Ubuntu, Debian, Arch, Fedora, dll.).

### Instalasi
```sh
sudo sh ./linux/install.sh
```

Masukkan username dan password portal (ketik 2x, karakter disembunyikan). Selesai!

### Kapan Otomatis Jalan?
Dipicu langsung oleh **NetworkManager Dispatcher** (`/etc/NetworkManager/dispatcher.d/90-eepis-portal`) saat:
* Wi-Fi `eepiswlan` tersambung (`up` / `dhcp4-change`).
* NetworkManager mendeteksi captive portal (`connectivity-change` → `PORTAL`).

### Perintah Sehari-hari (Linux)
```sh
# Cek status & log terakhir
sudo sh ./linux/install.sh --status

# Ganti password
sudo sh ./linux/install.sh

# Update script tanpa input ulang password
sudo sh ./linux/install.sh --keep-credential

# Hapus total (hook + script + kredensial + log)
sudo sh ./linux/install.sh --uninstall --purge
```

---

## 3. Android (Root — KernelSU / Magisk)

**Syarat:**
* HP sudah root (**KernelSU** atau **Magisk** dengan dukungan `/data/adb/service.d`).
* USB Debugging aktif & terhubung ke PC Windows lewat ADB.
* Sudah menjalankan instalasi Windows (`.\windows\setup.ps1`) terlebih dahulu — kredensial akan dikirim langsung dari penyimpanan terenkripsi Windows ke folder root HP tanpa membuat file password sementara di PC maupun `/sdcard`.

### Instalasi dari Windows
Colokkan HP ke PC, lalu jalankan di PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1
```

Script otomatis memasang:
* Bundel CA Let's Encrypt terverifikasi (`/data/adb/auto-eepis/cacert.pem`) agar TLS ketat tetap jalan di Android lama.
* Kredensial khusus root (`/data/adb/auto-eepis/cred.env`, izin `600`, tidak terbaca aplikasi lain).
* Hook auto-start setiap HP boot (`/data/adb/service.d/90-auto-eepis.sh`) yang memakai kernel netlink `ip -4 monitor addr dev wlan0` (0% CPU, tidak memboroskan baterai).
* Routing terkunci ke `--interface wlan0`, sehingga tetap bekerja walau **Mobile Data (4G/5G)** sedang aktif.

### Perintah Sehari-hari (Android via PC)
```powershell
# Cek status monitor & log di HP
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -Status

# Tes login manual di HP
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -TestLogin

# Update kredensial di HP setelah ganti password di Windows
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1

# Hapus total dari HP
powershell -ExecutionPolicy Bypass -File .\android\deploy-android.ps1 -Uninstall
```

---

## Tanya Jawab Singkat (FAQ)

**1. Apakah ini looping terus-terusan di background dan bikin boros baterai?**
Tidak. Semua platform memakai mekanisme event dari sistem operasi (Task Scheduler Event di Windows, NetworkManager Dispatcher di Linux, dan kernel netlink `ip monitor` di Android). Saat idle, penggunaan CPU = 0%.

**2. Kalau laptop atau HP di-restart/shutdown, apakah masih otomatis jalan?**
Ya. Task Windows, dispatcher Linux, dan service.d Android tersimpan permanen. Di Windows, auto-login jalan tepat setelah kamu unlock/masuk ke akun Windows (karena enkripsi DPAPI baru terbuka setelah login akun).

**3. Kalau connect ke Wi-Fi rumah atau hotspot HP, apakah ikut jalan?**
Tidak. Semua platform menyaring SSID khusus `eepiswlan`. Di Wi-Fi lain, script tidak mengirim request apa pun.

**4. Di HP, bagaimana kalau sesi portal habis di tengah jalan saat Wi-Fi tidak putus?**
Cukup matikan lalu nyalakan Wi-Fi 1 detik di HP — hook netlink langsung login otomatis lagi.

**5. Bagaimana kalau saya ganti password akun PENS?**
* Windows: jalankan ulang `.\windows\setup.ps1`.
* Linux: jalankan ulang `sudo sh ./linux/install.sh`.
* Android: setelah update di Windows, jalankan ulang `.\android\deploy-android.ps1`.

---

## Struktur Folder & Pengujian

```text
auto-eepis/
├── windows/
│   ├── eepis-login.ps1      # Script login utama Windows
│   ├── run-hidden.vbs       # Launcher GUI (wscript.exe) agar tanpa kedipan terminal
│   ├── setup.ps1            # Installer, status, dan uninstaller Windows
│   └── test-eepis.ps1       # Automated test suite Windows (31 test)
├── linux/
│   ├── eepis-login.sh       # Script login utama Linux (POSIX sh)
│   ├── 90-eepis-portal      # Hook NetworkManager dispatcher
│   ├── install.sh           # Installer, status, dan uninstaller Linux
│   └── test-linux.sh        # Automated test suite Linux (13 test)
└── android/
    ├── eepis-login.sh       # Script login utama Android (bound ke wlan0)
    ├── 90-auto-eepis.sh     # Hook KernelSU/Magisk (ip -4 monitor)
    └── deploy-android.ps1   # Deployer & manager Android via ADB
```

Menjalankan test lokal (tanpa menyentuh jaringan kampus):

```powershell
# Test Windows (30 assertions)
powershell -ExecutionPolicy Bypass -File .\windows\test-eepis.ps1
```

```sh
# Test Linux (13 assertions)
sh ./linux/test-linux.sh
```

## Lisensi
[MIT](LICENSE)
