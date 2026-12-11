# MikroTik Log Center

Dashboard log akses perangkat MikroTik (login / logout / gagal login):
siapa, jam berapa, dari IP mana, lewat apa (ssh, api, winbox, web).

## Arsitektur
- 1 container Python 3.13 (stdlib saja, tanpa dependency) + SQLite.
- Menerima syslog **UDP/TCP 514** dari MikroTik, menyimpan ke SQLite.
- Web dashboard + login di **port 8098**.
- RAM idle ~6 MB, image ~50 MB. Retensi default 30 hari.
- **Penelusuran gagal login**: kartu *Gagal 24 jam*, sel *Gagal 24j* per perangkat, dan
  badge **GAGAL** di *Akses terkini* bisa diklik; halaman `/failures` merangkum semua
  kegagalan (filter 24 jam/7/30 hari, total, perangkat terdampak, IP paling sering).
- **Halaman `/logs`**: seluruh log dengan filter arah/periode, **pencarian** (perangkat,
  user, IP, via) dan **pengurutan** — klik judul kolom di desktop, atau pakai kontrol
  *Urutkan* di HP (header tabel disembunyikan pada layar kecil).
- **Menu hamburger** di semua halaman dan semua ukuran layar; tidak ada JS (CSP
  `default-src 'none'`), murni CSS `:checked`.
- **Anti-spam log API**: klien poller (API RouterOS) login/logout tiap beberapa detik dan
  membanjiri log. Ingest menyimpan maksimal satu baris `in`/`out` per metode per jendela
  `NOISY_DEDUPE_SECONDS` (default 3600 s / 1 jam) untuk metode di `NOISY_METHODS` (default `api`);
  baris `fail` selalu disimpan. Untuk merapikan data lama:
  `docker compose exec logcenter python /app/app.py dedupe-noise`.

## Deploy
```bash
git clone <repo> && cd mikrotik-logcenter
cp .env.example .env        # isi ADMIN_PASSWORD
docker compose up -d --build
```
Bootstrap user admin otomatis dari `ADMIN_USER`/`ADMIN_PASSWORD` saat pertama jalan.
Ganti password lewat halaman **Akun** setelah login pertama.

Reset password (tanpa perlu login):
```bash
docker compose exec -e NEW_PASSWORD='passwordbaru123' \
  -e USERNAME_RESET=admin logcenter python /app/app.py reset-password
```
Perintah di atas memutus semua sesi akun itu.

## Konfigurasi MikroTik (RouterOS 7)
```routeros
/system logging action add name=logcenter target=remote \
    remote=<IP-COLLECTOR> remote-port=514 remote-protocol=tcp \
    src-address=<IP-MGMT-ROUTER> syslog-facility=local0
/system logging action set [find name=logcenter] syslog-time-format=iso8601

/system logging add topics=account  action=logcenter   # login/logout sukses
/system logging add topics=error    action=logcenter   # login failure
/system logging add topics=critical action=logcenter
/system logging add topics=system   action=logcenter
```
Verifikasi: `/log warning "logcenter test"` → muncul di dashboard dalam 1-2 detik.

Perangkat dideteksi otomatis dari `/system identity` router (hostname di header syslog).
Tidak perlu registrasi manual.

## Endpoint
| Path | Keterangan |
|---|---|
| `/` | dashboard: total perangkat, akses terkini campuran |
| `/device/<id>` | detail per device: jam, IP, user, via (ssh/api/winbox) |
| `/account` | ganti password |
| `/healthz` | health check (tanpa auth, isi hanya jumlah event) |

## Keamanan
- Password: scrypt (N=2^14), bukan plain/hash lemah.
- Session: token acak 32 byte, disimpan sebagai SHA-256, cookie `HttpOnly` + `SameSite=Lax`, TTL **7 hari** dan diperpanjang otomatis (sliding) selama dipakai; maksimum 5 sesi per akun.
- CSRF token di semua form POST. Token form login disimpan di cookie yang **tidak dirotasi** (buka banyak tab / refresh tidak membatalkan form) + verifikasi `Origin`/`Referer` untuk semua POST.
- Rate limit login: 5 gagal / 10 menit per IP → blokir 15 menit.
- CSP `default-src 'none'` (tanpa script sama sekali, tanpa inline style), `frame-ancestors 'none'`, `nosniff`, `no-referrer`.
- Allow-list IP: web & syslog hanya dari RFC1918 (`WEB_ALLOW_CIDRS`, `ALLOW_CIDRS`).
- Container: non-root (uid 10001), `read_only`, `cap_drop: ALL`, `no-new-privileges`, mem limit 256 MB.
- Semua query SQL parameterized, output HTML di-escape.
- Tidak ada akses internet keluar; tidak ada telemetry.

## Kalau dipasang di belakang NPM/TLS
Set `COOKIE_SECURE=1`, `TRUST_PROXY=1`, lalu proxy host → `http://<IP-COLLECTOR>:8098`.

## Batasan
- Baru mem-parsing log akses (topic `account` + `error`/`critical`). Topic lain diabaikan.
- Belum ada multi-user/role: satu akun admin (bisa ditambah lewat reset-password dengan username lain).
- Belum ada ekspor CSV/API publik.

## Tools (opsional)
`tools/ros.py` — klien RouterOS API (stdlib). Kredensial dari env
(`ROUTER_HOST`, `ROUTER_USER`, `ROUTER_PASS`, `ROUTER_PORT`) atau `ROS_ENV=/path/file.env`.
`tools/probe.py` — cek apakah service API menjawab (membedakan port terbuka vs dibatasi).
`tools/apply_logging.py` — terapkan action + rule logging secara idempotent:
```bash
LOGCENTER_HOST=<IP-COLLECTOR> ROUTER_SRC=<IP-ROUTER> \
ROUTER_HOST=<IP-ROUTER> ROUTER_USER=<user> ROUTER_PASS=<pass> \
python3 tools/apply_logging.py
```
Repo ini tidak menyimpan kredensial apa pun. File `.env`, database, dan `data/`
di-ignore oleh git.
