# Aplikasi Ujian CBT ASAS Interaktif — SMKN 7 Kabupaten Tangerang

Aplikasi Ujian Berbasis Komputer (*Computer-Based Test / CBT*) interaktif berbasis Web (**HTML5, Tailwind CSS, Vanilla JavaScript, PHP PDO, & MySQL**) yang dirancang ringan, responsif di HP maupun laptop, aman dari injeksi API maupun kecurangan, serta mampu melayani ribuan peserta ujian secara bersamaan.

> **Aplikasi Ujian GRATIS** ini dibuat secara sukarelawan sepenuhnya GRATIS oleh **Ahmad Fauzi Akbar, ST**.

---

## Fitur Unggulan

### 1. Portal Siswa — Mode Interaktif (`index.html`)
* **Tampilan Mobile-First & Kartu Login Melayang:** Kartu login terpusat dengan animasi halus, tombol lihat/sembunyikan password, verifikasi matematika (*captcha*) dengan tombol acak ulang, serta kredit pembuat yang langsung tampil tanpa perlu *scroll*.
* **Dasbor & Kartu Jadwal Bersih:** Statistik peserta (`Total Ujian`, `Sisa Mapel`, `Selesai`) tertata rapi tanpa tumpang tindih, nama mata pelajaran serta jadwal tampil utuh tanpa terpotong (`...`), dan dilengkapi kartu panduan ujian yang dapat disembunyikan.
* **Penguncian 1 NIS = 1 HP Tahan iPhone (iOS Safari):** Menggunakan *Double Storage* (`localStorage` + `Cookie`) yang diperkuat **Server-Side `HttpOnly` Cookie (`cbt_device_token`, 30 hari)** untuk pemulihan otomatis (*self-healing*) dari pembersihan Safari ITP, serta deteksi otomatis *In-App Browser* (WhatsApp/Instagram/TikTok) dan *Private Mode*.
* **Ruang Ujian Interaktif & Aksesibilitas:** Urutan soal diacak per siswa, indikator progres `Terjawab X/Y`, *live countdown*, kontrol *zoom* teks & gambar (70%–200%), dukungan rumus matematika (**MathJax**), dan teks Arab + garis bawah tajwid (**Amiri Font**).
* **Hemat Beban Server (*Hybrid LocalStorage*):** Jawaban tersimpan instan di memori HP siswa dan disinkronkan secara asinkron ke server dengan jeda acak (*Randomized Interval Sync* 3–4 menit) guna mencegah *server overload*.
* **Anti-Curang Tanpa Aplikasi Tambahan:** Mendukung *Screen Wake Lock* (anti layar mati), deteksi pindah tab/aplikasi, *split-screen*, dan keluar layar penuh (*fullscreen*) dengan alarm peringatan bertingkat hingga diskualifikasi otomatis.

### 2. Dashboard Admin Multi-User (`admin_interaktif.html`)
* **Analitik Real-Time & Papan Peringkat Juara Umum:** Grafik statistik nilai per kelas, rasio pengerjaan, serta 10 besar rata-rata nilai tertinggi per tingkat kelas (10, 11, dan 12).
* **Navigasi Halaman Modern & Tata Letak Rapi:** Dilengkapi paginasi modern (`<` `(1)` `>` `Baris: 50`) yang seragam di seluruh tabel, skala proporsional nyaman untuk layar laptop, serta lencana `Kelas / Jurusan` sejajar dan rapi pada **Jadwal Ujian**.
* **Manajemen Data Induk & Excel (`.xlsx`):** Kelola Master Mapel, Data Siswa, dan Jadwal Ujian per Tingkat, Jurusan, & Rombel dengan fitur unduh template serta *import/export* Excel langsung.
* **Studio Soal Interaktif:** Editor soal lengkap dengan pratinjau *live* (MathJax & Arab), unggah & kompresi gambar otomatis, impor Excel, dan mode **Preview Siswa**.
* **Rekap Nilai & Intervensi Langsung:** Filter lengkap (Tingkat, Jurusan, Rombel, Mapel, Status) dengan aksi cepat **Kumpulkan Paksa**, **Lanjut Ujian** (tanpa hapus jawaban), dan **Reset Total**.
* **Multi-User RBAC, Log Aktivitas, & Reset HP:** Pembagian peran (*Super Admin*, *Panitia Ujian*, *Proktor Ruang*, *Guru Mapel*) dengan pembatasan hak akses eksklusif **Super Admin** (kelola akun & bersihkan log), serta menu khusus **Log Siswa & Reset HP**.

### 3. Super Admin Database Vault (`superadmin_wipe.html`)
* **Antarmuka *Command Center / Security Vault*:** Panel pemeliharaan database bergaya gelap (*glassmorphism*) yang terpisah dari dashboard operasional harian.
* **Telemetri Baris MySQL *Real-Time*:** Memantau jumlah baris terkini di seluruh tabel (`jawaban_siswa`, `sesi_perangkat_siswa`, `data_siswa`, `jadwal_ujian`, `bank_soal`, `data_mapel`, dan log) sebelum eksekusi.
* **Pembersihan Bertingkat & Verifikasi Ketik Frasa:** Mendukung *Reset Nilai & Kunci HP* (pasca simulasi), *Hapus Data Siswa & Nilai* (ganti tahun ajaran), *Factory Hard Reset Total*, serta pembersihan log dengan konfirmasi ketik frasa (`HAPUS NILAI`, `HAPUS SISWA`, `RESET SEMUA`) dan konsol audit *real-time*.

---

## Arsitektur Keamanan Berlapis (`api.php` & `.htaccess`)

1. **Autentikasi Sesi Server (`$_SESSION`) & RBAC Ketat:** Seluruh endpoint admin dikunci `requireAdminAuth()`, sedangkan operasi sensitif (kelola akun, hapus log, *Wipe Database*) dikunci di sisi server dengan `requireSuperAdmin()` dan hashing password `bcrypt` (`password_verify`).
2. **Penangkal Injeksi API Langsung (*Anti-Direct API Injection*):** Setiap pengiriman jawaban (`saveLJK` & `finishLJK`) wajib lolos verifikasi `nis` + `device_token` (atau `cbt_device_token` cookie server) pada tabel `data_siswa` & `sesi_perangkat_siswa`. Identitas nama/kelas selalu diambil langsung dari database dan mata pelajaran diverifikasi terhadap jadwal.
3. **Proteksi Kunci Jawaban:** Kolom kunci jawaban (`answer`) otomatis dihapus di sisi server sebelum soal dikirim ke browser siswa; koreksi skor 100% dihitung oleh server.
4. **Proteksi Same-Origin & Halaman 403 Bersih:** Menghapus wildcard CORS (`*`), memvalidasi asal domain pada *request* `POST`, dan menampilkan halaman **403 Forbidden** yang rapi jika `api.php` dibuka langsung di browser.
5. **Firewall & Optimasi `.htaccess`:** Paksa HTTPS, blokir akses file sensitif (`.sql`, `.md`, `.env`, `.git`, dll.), blokir bot/skrip penembak API (`curl`, `python`, `postman`, `sqlmap`, *User-Agent* kosong), header keamanan browser, serta kompresi GZIP & *caching* aset statis.

---

## Struktur File Proyek

```text
cbt-asas-smkn7/
├── index.html                 # Portal Ujian Siswa (dari portal_siswa_mode_interaktif.html)
├── admin_interaktif.html      # Dashboard Admin & Panitia (Multi-User + Paginasi Modern)
├── superadmin_wipe.html       # Super Admin Database Vault (Kontrol Pembersihan MySQL)
├── api.php                    # Mesin Backend REST API (PHP PDO, Session Auth, & Security)
├── database_interaktif.sql    # Skema Awal Database MySQL (Master SMK)
├── .htaccess                  # Firewall Apache/LiteSpeed, Proteksi File, & Kompresi GZIP
└── README.md                  # Dokumentasi Proyek
```

---

## Panduan Instalasi di Hosting (cPanel / XAMPP)

1. **Siapkan Database MySQL:**
   * Buat database baru di cPanel / phpMyAdmin, lalu impor file **`database_interaktif.sql`**.
   * Tabel keamanan tambahan (`admin_users`, `admin_activity_logs`, `siswa_activity_logs`, dan `sesi_perangkat_siswa`) akan dibuat dan dimigrasi secara otomatis oleh **`api.php`** saat pertama kali dijalankan.

2. **Konfigurasi `api.php`:**
   Buka **Bagian 1** di baris paling atas file **`api.php`**, lalu sesuaikan dengan kredensial database dan akun Super Admin utama sekolah Anda:
   ```php
   $db_host = "localhost";
   $db_name = "nama_database_anda";
   $db_user = "username_database_anda";
   $db_pass = "password_database_anda";

   $ADMIN_SERVER_USER = "admin";
   $ADMIN_SERVER_PASS = "ganti_password_kuat_anda";
   $ADMIN_SERVER_NAME = "Administrator Utama";
   ```

3. **Unggah Seluruh File ke Server:**
   * Unggah `index.html`, `admin_interaktif.html`, `superadmin_wipe.html`, `api.php`, dan `.htaccess` ke direktori utama (`public_html` atau folder subdomain ujian).
   * *(Catatan Keamanan)* Jangan mengunggah file `.sql` atau `.md` ke server produksi jika tidak diperlukan, atau pastikan `.htaccess` aktif untuk memblokir akses langsung ke file tersebut.
   * **Sangat Disarankan:** Setel visibilitas repository GitHub ke **Private** apabila menyimpan konfigurasi internal sekolah.

4. **Akses Layanan:**
   * **Portal Siswa:** `https://domain-ujian-anda.id/`
   * **Dashboard Admin & Panitia:** `https://domain-ujian-anda.id/admin_interaktif.html`
   * **Super Admin Database Vault:** `https://domain-ujian-anda.id/superadmin_wipe.html`

---

## Catatan Penggunaan untuk Peserta iPhone (iOS)

Agar penguncian perangkat **1 NIS = 1 HP** berjalan mulus di perangkat iPhone:
* Arahkan siswa untuk selalu membuka tautan ujian langsung di aplikasi **Safari (Tab Normal)**, bukan dari browser bawaan WhatsApp/Instagram dan bukan pada **Mode Pribadi (*Private Browsing*)**.
* Jika siswa sebelumnya terlanjur login lewat browser internal aplikasi chat, cukup lakukan **1 kali `Reset HP`** melalui menu **Log Siswa & Reset HP** di Dashboard Admin, lalu minta siswa login ulang lewat Safari normal.

---

## Lisensi & Kredit

Dibuat secara sukarelawan sepenuhnya **GRATIS** untuk mendukung pelaksanaan asesmen digital di **SMKN 7 Kabupaten Tangerang** oleh **Ahmad Fauzi Akbar, ST**. Bebas digunakan dan dikembangkan untuk keperluan pendidikan.