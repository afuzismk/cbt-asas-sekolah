<?php
/**
 * ============================================================================
 * MESIN BACKEND API - PORTAL CBT ASAS INTERAKTIF SMKN 7 KAB. TANGERANG
 * Arsitektur : PHP PDO + MySQL + PHP Session Auth + Device Token & iOS Cookie
 * Keamanan   : Anti-Direct API Injection, Anti-SQL Injection, Same-Origin,
 *              Stripping Kunci Jawaban di Sisi Siswa, & RBAC Super Admin
 * ============================================================================
 */

// Atur zona waktu default ke WIB (Asia/Jakarta)
date_default_timezone_set('Asia/Jakarta');

// Matikan tampilan error mentah ke browser agar tidak merusak format JSON
error_reporting(E_ALL);
ini_set('display_errors', 0);

// ============================================================================
// BAGIAN 1: KONFIGURASI DATABASE & AKUN ADMIN SERVER UTAMA
// >>> SESUAIKAN BAGIAN INI DENGAN DATA cPANEL HOSTING SEKOLAH ANDA <<<
// ============================================================================
$db_host = "localhost";
$db_name = "nama_database_anda";      // Contoh: linx9577_asas
$db_user = "username_database_anda";  // Contoh: linx9577_admin
$db_pass = "password_database_anda";  // Password user database MySQL Anda

// Akun Super Admin Utama (Permanen - memiliki akses penuh hapus log, kelola user, & Wipe DB)
$ADMIN_SERVER_USER = "admin";
$ADMIN_SERVER_PASS = "ganti_password_kuat_anda";
$ADMIN_SERVER_NAME = "Administrator Utama";

// ============================================================================
// BAGIAN 2: KONFIGURASI SESI PHP & KEAMANAN SAME-ORIGIN
// ============================================================================
$isHttps = (
    (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ||
    (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') ||
    (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443)
);

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => $isHttps,
    'httponly' => true,
    'samesite' => 'Strict'
]);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Header Keamanan Standar & Anti-Cache
header("Content-Type: application/json; charset=utf-8");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: SAMEORIGIN");
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");

// Validasi Same-Origin (Tolak akses lintas domain asing / tidak memakai wildcard *)
$currentHost = strtolower($_SERVER['HTTP_HOST'] ?? '');
$requestOrigin = $_SERVER['HTTP_ORIGIN'] ?? '';
$requestReferer = $_SERVER['HTTP_REFERER'] ?? '';

if (!empty($requestOrigin)) {
    $originHost = strtolower(parse_url($requestOrigin, PHP_URL_HOST) ?? '');
    $originPort = parse_url($requestOrigin, PHP_URL_PORT);
    $originFullHost = $originPort ? ($originHost . ':' . $originPort) : $originHost;

    if ($originFullHost === $currentHost || $originHost === $currentHost) {
        header("Access-Control-Allow-Origin: " . $requestOrigin);
        header("Access-Control-Allow-Credentials: true");
        header("Vary: Origin");
    } else {
        http_response_code(403);
        echo json_encode(['status' => 'error', 'message' => 'Akses lintas domain ditolak.'], JSON_UNESCAPED_UNICODE);
        exit;
    }
}

header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type");

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// Tolak request POST yang berasal dari luar domain resmi sekolah
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $validOrigin = false;

    if (!empty($requestOrigin)) {
        $oHost = strtolower(parse_url($requestOrigin, PHP_URL_HOST) ?? '');
        $oPort = parse_url($requestOrigin, PHP_URL_PORT);
        $oFull = $oPort ? ($oHost . ':' . $oPort) : $oHost;
        if ($oFull === $currentHost || $oHost === $currentHost) {
            $validOrigin = true;
        }
    }

    if (!$validOrigin && !empty($requestReferer)) {
        $rHost = strtolower(parse_url($requestReferer, PHP_URL_HOST) ?? '');
        $rPort = parse_url($requestReferer, PHP_URL_PORT);
        $rFull = $rPort ? ($rHost . ':' . $rPort) : $rHost;
        if ($rFull === $currentHost || $rHost === $currentHost) {
            $validOrigin = true;
        }
    }

    if (!$validOrigin) {
        http_response_code(403);
        echo json_encode(['status' => 'error', 'message' => 'Akses ditolak.'], JSON_UNESCAPED_UNICODE);
        exit;
    }
}

// ============================================================================
// BAGIAN 3: FUNGSI BANTUAN & PENJAGA KEAMANAN
// ============================================================================

/**
 * Mengirim respon JSON standar dan menghentikan eksekusi skrip
 */
function sendJson($data, $httpCode = 200) {
    if ($httpCode !== 200) {
        http_response_code($httpCode);
    }
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

/**
 * Menanam Server-Side HttpOnly Cookie khusus untuk ketahanan perangkat iOS Safari
 * (Kebal terhadap penghapusan otomatis 7 hari ITP pada localStorage Safari)
 */
function setStudentDeviceCookie($token, $isHttps) {
    $cleanToken = trim((string)$token);
    if ($cleanToken === '') {
        return;
    }
    setcookie('cbt_device_token', $cleanToken, [
        'expires'  => time() + (86400 * 30), // Aktif 30 hari
        'path'     => '/',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax'
    ]);
}

/**
 * Menolak akses langsung ke api.php:
 * - Jika dibuka dari browser (HTML), tampilkan halaman 403 Forbidden yang rapi.
 * - Jika dipanggil lewat script/API, kirim respon JSON generik tanpa membocorkan nama parameter.
 */
function sendForbiddenDirectAccess() {
    $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
    http_response_code(403);

    if (stripos($accept, 'text/html') !== false) {
        header("Content-Type: text/html; charset=utf-8");
        echo '<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>403 Akses Ditolak - CBT SMKN 7</title><style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.card{max-width:420px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:20px;padding:32px 26px;text-align:center;box-shadow:0 20px 50px rgba(0,0,0,.45)}.badge{display:inline-block;background:rgba(239,68,68,.15);color:#f87171;border:1px solid rgba(239,68,68,.35);font-size:11px;font-weight:800;letter-spacing:.08em;padding:4px 12px;border-radius:999px;margin-bottom:14px;text-transform:uppercase}h1{font-size:20px;font-weight:800;color:#fff;margin-bottom:10px}p{font-size:13px;line-height:1.6;color:#94a3b8;margin-bottom:22px}a{display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:700;font-size:13px;padding:11px 22px;border-radius:12px;transition:.2s}a:hover{background:#047857}</style></head><body><div class="card"><span class="badge">403 Forbidden</span><h1>Akses Langsung Ditolak</h1><p>Halaman ini merupakan layanan sistem internal CBT SMKN 7 Kabupaten Tangerang dan tidak dapat diakses secara langsung.</p><a href="index.html">Kembali ke Portal Ujian</a></div></body></html>';
        exit;
    }

    echo json_encode(['status' => 'error', 'message' => 'Akses ditolak.'], JSON_UNESCAPED_UNICODE);
    exit;
}

/**
 * Mengunci seluruh endpoint Admin agar hanya bisa diakses oleh sesi login resmi
 */
function requireAdminAuth() {
    if (empty($_SESSION['admin_auth']) || $_SESSION['admin_auth'] !== true) {
        sendJson([
            'status'  => 'error',
            'message' => 'Unauthorized: Sesi login admin tidak valid atau sudah berakhir.'
        ], 401);
    }
}

/**
 * Mengunci endpoint sensitif khusus Admin Utama (Super Admin)
 */
function requireSuperAdmin() {
    requireAdminAuth();
    $role = strtolower(trim($_SESSION['admin_role'] ?? ''));
    if ($role !== 'super admin') {
        sendJson([
            'status'  => 'error',
            'message' => 'Akses ditolak: Fitur ini hanya diizinkan untuk Admin Utama (Super Admin).'
        ], 403);
    }
}

/**
 * Memecah string kelas siswa (contoh: "10 TPM 1" -> tingkat: 10, jurusan: "TPM", rombel: "1")
 */
function parseKelasSiswa($kelasStr) {
    $clean = strtoupper(trim(preg_replace('/\s+/', ' ', (string)$kelasStr)));
    $parts = explode(' ', $clean);

    $tingkat = 0;
    if (isset($parts[0]) && is_numeric($parts[0])) {
        $tingkat = (int)$parts[0];
    } elseif (preg_match('/\b(10|11|12)\b/', $clean, $m)) {
        $tingkat = (int)$m[1];
    }

    $jurusan = isset($parts[1]) ? $parts[1] : 'ALL';
    $rombel  = isset($parts[2]) ? $parts[2] : '';

    return [
        'clean'   => $clean,
        'tingkat' => $tingkat,
        'jurusan' => $jurusan,
        'rombel'  => $rombel
    ];
}

/**
 * Verifikasi ketat identitas siswa dan kecocokan token perangkat (1 NIS = 1 HP).
 * Mendukung pemulihan otomatis melalui Server-Side HttpOnly Cookie (cbt_device_token)
 * apabila localStorage iPhone/Safari terhapus saat ujian berlangsung.
 * Mengembalikan data siswa ASLI dari database (mengabaikan nama/kelas palsu dari client).
 */
function verifyStudentSession($pdo, $nis, $deviceToken) {
    $nisClean = strtoupper(trim((string)$nis));
    $tokenClean = trim((string)$deviceToken);
    $cookieToken = trim((string)($_COOKIE['cbt_device_token'] ?? ''));

    if ($nisClean === '' || ($tokenClean === '' && $cookieToken === '')) {
        sendJson(['status' => 'error', 'message' => 'Akses ditolak: Sesi perangkat tidak valid.'], 401);
    }

    // 1. Pastikan NIS benar-benar terdaftar pada tabel data_siswa
    $stmtSiswa = $pdo->prepare("SELECT nis, nama, kelas FROM data_siswa WHERE nis = ? LIMIT 1");
    $stmtSiswa->execute([$nisClean]);
    $siswa = $stmtSiswa->fetch(PDO::FETCH_ASSOC);

    if (!$siswa) {
        sendJson(['status' => 'error', 'message' => 'Akses ditolak: NIS tidak terdaftar.'], 403);
    }

    // 2. Cocokkan device_token (atau Server Cookie HttpOnly) dengan sesi perangkat aktif di server
    $stmtSesi = $pdo->prepare("SELECT device_token FROM sesi_perangkat_siswa WHERE nis = ? LIMIT 1");
    $stmtSesi->execute([$nisClean]);
    $sesi = $stmtSesi->fetch(PDO::FETCH_ASSOC);

    $dbToken = $sesi ? (string)$sesi['device_token'] : '';
    $isTokenMatch = ($dbToken !== '' && $tokenClean !== '' && hash_equals($dbToken, $tokenClean));
    $isCookieMatch = ($dbToken !== '' && $cookieToken !== '' && hash_equals($dbToken, $cookieToken));

    if (!$sesi || (!$isTokenMatch && !$isCookieMatch)) {
        sendJson(['status' => 'error', 'message' => 'Sesi perangkat tidak sah atau kunci HP sudah direset. Silakan login ulang.'], 403);
    }

    $parsed = parseKelasSiswa($siswa['kelas']);
    return [
        'nis'     => $siswa['nis'],
        'nama'    => $siswa['nama'],
        'kelas'   => $siswa['kelas'],
        'tingkat' => $parsed['tingkat'],
        'jurusan' => $parsed['jurusan'],
        'rombel'  => $parsed['rombel']
    ];
}

/**
 * Mencatat aktivitas siswa ke tabel siswa_activity_logs
 */
function logSiswaActivity($pdo, $nis, $nama, $kelas, $aktivitas, $perangkat = '') {
    try {
        $ua = trim((string)$perangkat);
        if ($ua === '') {
            $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown Device';
        }
        $ua = substr($ua, 0, 240);

        $stmt = $pdo->prepare("INSERT INTO siswa_activity_logs (waktu, nis, nama, kelas, aktivitas, perangkat) VALUES (NOW(), ?, ?, ?, ?, ?)");
        $stmt->execute([$nis, $nama, $kelas, $aktivitas, $ua]);
    } catch (Exception $e) {
        // Jangan gagalkan transaksi utama hanya karena pencatatan log
    }
}

/**
 * Mencatat aktivitas admin ke tabel admin_activity_logs
 */
function logAdminActivity($pdo, $username, $nama, $role, $aktivitas, $perangkat = '') {
    try {
        $ua = trim((string)$perangkat);
        if ($ua === '') {
            $ua = substr($_SERVER['HTTP_USER_AGENT'] ?? 'Browser', 0, 140);
        } else {
            $ua = substr($ua, 0, 140);
        }

        $stmt = $pdo->prepare("INSERT INTO admin_activity_logs (waktu, username, nama, role, aktivitas, perangkat) VALUES (NOW(), ?, ?, ?, ?, ?)");
        $stmt->execute([$username, $nama, $role, $aktivitas, $ua]);
    } catch (Exception $e) {
        // Jangan gagalkan transaksi utama hanya karena pencatatan log
    }
}

/**
 * Mengonversi format datetime MySQL ke ISO 8601 (WIB) agar terbaca konsisten di JavaScript
 */
function toIsoDateTime($mysqlDate) {
    if (empty($mysqlDate) || $mysqlDate === '0000-00-00 00:00:00') {
        return '';
    }
    $ts = strtotime($mysqlDate);
    return $ts ? date('c', $ts) : '';
}

/**
 * Mengonversi input datetime-local HTML (YYYY-MM-DDTHH:MM) ke format MySQL DATETIME
 */
function toMysqlDateTime($inputDate) {
    $val = trim((string)$inputDate);
    if ($val === '') {
        return null;
    }
    $ts = strtotime($val);
    return $ts ? date('Y-m-d H:i:s', $ts) : null;
}

/**
 * Mengambil Bank Soal yang cocok untuk siswa/mapel tertentu (prioritas spesifik jurusan -> fallback ALL)
 */
function findBankSoal($pdo, $tingkat, $jurusan, $mapel) {
    // 1. Cari yang paling spesifik: tingkat + jurusan + mapel
    $stmt = $pdo->prepare("SELECT soal_json FROM bank_soal WHERE tingkat = ? AND UPPER(jurusan) = UPPER(?) AND UPPER(mapel) = UPPER(?) LIMIT 1");
    $stmt->execute([(int)$tingkat, $jurusan, $mapel]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    // 2. Fallback: tingkat + ALL + mapel (untuk mata pelajaran umum)
    if (!$row && strtoupper($jurusan) !== 'ALL') {
        $stmt->execute([(int)$tingkat, 'ALL', $mapel]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
    }

    // 3. Fallback tambahan jika tingkat = 0 (jadwal lintas tingkat)
    if (!$row) {
        $stmtAny = $pdo->prepare("SELECT soal_json FROM bank_soal WHERE UPPER(mapel) = UPPER(?) ORDER BY (tingkat = ?) DESC, (UPPER(jurusan) = UPPER(?)) DESC LIMIT 1");
        $stmtAny->execute([$mapel, (int)$tingkat, $jurusan]);
        $row = $stmtAny->fetch(PDO::FETCH_ASSOC);
    }

    if (!$row || empty($row['soal_json'])) {
        return [];
    }

    $decoded = json_decode($row['soal_json'], true);
    return is_array($decoded) ? $decoded : [];
}

/**
 * Menghitung skor ujian siswa dari kunci jawaban di bank_soal
 */
function hitungSkorUjian($soalMap, $jawabanSiswa) {
    $benar = 0;
    $soalAktif = 0;

    if (is_array($soalMap)) {
        foreach ($soalMap as $no => $q) {
            if (!is_array($q)) continue;
            $kunci = strtoupper(trim((string)($q['answer'] ?? '')));
            $hasContent = !empty($q['text']) || !empty($q['image']);
            if ($hasContent && $kunci !== '') {
                $soalAktif++;
                $jwb = strtoupper(trim((string)($jawabanSiswa[$no] ?? $jawabanSiswa[(string)$no] ?? '')));
                if ($jwb !== '' && $jwb === $kunci) {
                    $benar++;
                }
            }
        }
    }

    $salah = max(0, $soalAktif - $benar);
    $skor = $soalAktif > 0 ? (int)round(($benar / $soalAktif) * 100) : 0;

    return [
        'benar' => $benar,
        'salah' => $salah,
        'skor'  => $skor
    ];
}

/**
 * Memastikan seluruh tabel keamanan & log otomatis tersedia di MySQL
 */
function ensureSecurityTables($pdo) {
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `admin_users` (
            `id` int(11) NOT NULL AUTO_INCREMENT,
            `username` varchar(100) NOT NULL,
            `nama` varchar(150) NOT NULL,
            `password_hash` varchar(255) NOT NULL,
            `role` varchar(50) NOT NULL DEFAULT 'Panitia Ujian',
            `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
            PRIMARY KEY (`id`),
            UNIQUE KEY `uniq_username` (`username`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    // Kompatibilitas otomatis jika tabel lama admin_users masih memakai kolom 'password' (bukan 'password_hash')
    try {
        $adminCols = $pdo->query("SHOW COLUMNS FROM `admin_users`")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('password_hash', $adminCols, true)) {
            if (in_array('password', $adminCols, true)) {
                $pdo->exec("ALTER TABLE `admin_users` CHANGE COLUMN `password` `password_hash` varchar(255) NOT NULL");
            } else {
                $pdo->exec("ALTER TABLE `admin_users` ADD COLUMN `password_hash` varchar(255) NOT NULL DEFAULT '' AFTER `nama`");
            }
        } elseif (in_array('password', $adminCols, true)) {
            $pdo->exec("UPDATE `admin_users` SET `password_hash` = `password` WHERE (`password_hash` IS NULL OR `password_hash` = '') AND `password` IS NOT NULL");
            $pdo->exec("ALTER TABLE `admin_users` MODIFY COLUMN `password` varchar(255) DEFAULT ''");
        }
        if (!in_array('role', $adminCols, true)) {
            $pdo->exec("ALTER TABLE `admin_users` ADD COLUMN `role` varchar(50) NOT NULL DEFAULT 'Panitia Ujian'");
        }
        if (!in_array('nama', $adminCols, true)) {
            $pdo->exec("ALTER TABLE `admin_users` ADD COLUMN `nama` varchar(150) NOT NULL DEFAULT ''");
        }
    } catch (Exception $e) {
        // Abaikan jika sudah sesuai atau hak ALTER terbatas
    }

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `admin_activity_logs` (
            `id` int(11) NOT NULL AUTO_INCREMENT,
            `waktu` datetime NOT NULL DEFAULT current_timestamp(),
            `username` varchar(100) NOT NULL,
            `nama` varchar(150) NOT NULL,
            `role` varchar(50) NOT NULL,
            `aktivitas` text NOT NULL,
            `perangkat` varchar(150) DEFAULT NULL,
            PRIMARY KEY (`id`),
            KEY `idx_waktu` (`waktu`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `siswa_activity_logs` (
            `id` int(11) NOT NULL AUTO_INCREMENT,
            `waktu` datetime NOT NULL DEFAULT current_timestamp(),
            `nis` varchar(50) NOT NULL,
            `nama` varchar(150) NOT NULL,
            `kelas` varchar(50) DEFAULT '',
            `aktivitas` text NOT NULL,
            `perangkat` varchar(255) DEFAULT '',
            PRIMARY KEY (`id`),
            KEY `idx_nis` (`nis`),
            KEY `idx_waktu` (`waktu`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `sesi_perangkat_siswa` (
            `nis` varchar(50) NOT NULL,
            `device_token` varchar(150) NOT NULL,
            `device_info` varchar(255) DEFAULT '',
            `login_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
            PRIMARY KEY (`nis`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    // Kompatibilitas otomatis jika tabel lama sesi_perangkat_siswa belum memiliki kolom login_at / device_info
    try {
        $cols = $pdo->query("SHOW COLUMNS FROM `sesi_perangkat_siswa`")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('device_info', $cols, true)) {
            $pdo->exec("ALTER TABLE `sesi_perangkat_siswa` ADD COLUMN `device_info` varchar(255) DEFAULT ''");
        }
        if (!in_array('login_at', $cols, true)) {
            $pdo->exec("ALTER TABLE `sesi_perangkat_siswa` ADD COLUMN `login_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()");
        }
    } catch (Exception $e) {
        // Abaikan jika sudah sesuai
    }
}

/**
 * Mendeteksi nama kolom password aktif pada tabel admin_users ('password_hash' atau 'password')
 */
function getAdminPassColumn($pdo) {
    try {
        $cols = $pdo->query("SHOW COLUMNS FROM `admin_users`")->fetchAll(PDO::FETCH_COLUMN);
        if (in_array('password_hash', $cols, true)) {
            return 'password_hash';
        }
        if (in_array('password', $cols, true)) {
            return 'password';
        }
    } catch (Exception $e) {
        // Fallback default
    }
    return 'password_hash';
}

// ============================================================================
// BAGIAN 4: INISIALISASI KONEKSI DATABASE PDO
// ============================================================================
try {
    $dsn = "mysql:host={$db_host};dbname={$db_name};charset=utf8mb4";
    $pdo = new PDO($dsn, $db_user, $db_pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false
    ]);
    $pdo->exec("SET time_zone = '+07:00'");
    ensureSecurityTables($pdo);
} catch (PDOException $e) {
    sendJson(['status' => 'error', 'message' => 'Gagal terhubung ke database MySQL. Periksa konfigurasi di api.php.'], 500);
}

// ============================================================================
// BAGIAN 5: ROUTE GET (getAdminData & getSiswaData)
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $action = isset($_GET['action']) ? trim($_GET['action']) : '';

    if ($action === '') {
        sendForbiddenDirectAccess();
    }

    try {
        // --------------------------------------------------------------------
        // GET 1: AMBIL SELURUH DATA DASHBOARD ADMIN (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'getAdminData') {
            requireAdminAuth();

            // 1. Master Mapel
            $mapel = $pdo->query("SELECT id, tingkat, jurusan, nama_mapel FROM data_mapel ORDER BY tingkat ASC, nama_mapel ASC")->fetchAll();

            // 2. Data Siswa
            $siswa = $pdo->query("SELECT nis, nama, kelas FROM data_siswa ORDER BY kelas ASC, nama ASC")->fetchAll();

            // 3. Jadwal Ujian
            $rawJadwal = $pdo->query("SELECT id, tingkat, jurusan, kelas_target, mapel, hari, sesi, waktu_mulai, waktu_selesai FROM jadwal_ujian ORDER BY hari ASC, sesi ASC, tingkat ASC, mapel ASC")->fetchAll();
            $jadwal = [];
            foreach ($rawJadwal as $j) {
                $jadwal[] = [
                    'id'      => $j['id'],
                    'tingkat' => (int)$j['tingkat'],
                    'jurusan' => $j['jurusan'] ?: 'ALL',
                    'kelas'   => $j['kelas_target'] ?: 'ALL',
                    'mapel'   => $j['mapel'],
                    'hari'    => (int)$j['hari'],
                    'sesi'    => (int)$j['sesi'],
                    'mulai'   => toIsoDateTime($j['waktu_mulai']),
                    'selesai' => toIsoDateTime($j['waktu_selesai'])
                ];
            }

            // 4. Bank Soal (lengkap dengan kunci untuk Admin)
            $rawBank = $pdo->query("SELECT tingkat, jurusan, mapel, soal_json FROM bank_soal ORDER BY tingkat ASC, mapel ASC")->fetchAll();
            $banksoal = [];
            foreach ($rawBank as $b) {
                $decodedSoal = json_decode($b['soal_json'], true);
                $banksoal[] = [
                    'tingkat' => (int)$b['tingkat'],
                    'jurusan' => $b['jurusan'] ?: 'ALL',
                    'mapel'   => $b['mapel'],
                    'soal'    => is_array($decodedSoal) ? $decodedSoal : (object)[]
                ];
            }

            // 5. Rekap Jawaban & Nilai
            $jawaban = $pdo->query("SELECT id, nis, nama, kelas, tingkat, jurusan, mapel, hari, sesi, skor, benar, salah, status, last_updated FROM jawaban_siswa ORDER BY last_updated DESC")->fetchAll();

            // 6. Daftar Akun Admin (tanpa password_hash)
            $adminUsers = $pdo->query("SELECT id, username, nama, role FROM admin_users ORDER BY id ASC")->fetchAll();

            // 7. Log Aktivitas Admin (500 terbaru)
            $rawAdminLogs = $pdo->query("SELECT id, waktu, username, nama, role, aktivitas, perangkat FROM admin_activity_logs ORDER BY id DESC LIMIT 500")->fetchAll();
            $activityLogs = [];
            foreach ($rawAdminLogs as $lg) {
                $lg['waktu'] = toIsoDateTime($lg['waktu']);
                $activityLogs[] = $lg;
            }

            // 8. Log Aktivitas Siswa (1000 terbaru)
            $rawSiswaLogs = $pdo->query("SELECT id, waktu, nis, nama, kelas, aktivitas, perangkat FROM siswa_activity_logs ORDER BY id DESC LIMIT 1000")->fetchAll();
            $siswaLogs = [];
            foreach ($rawSiswaLogs as $lg) {
                $lg['waktu'] = toIsoDateTime($lg['waktu']);
                $siswaLogs[] = $lg;
            }

            // 9. Perangkat HP Terkunci
            $lockedDevices = $pdo->query("SELECT nis, device_info, login_at FROM sesi_perangkat_siswa ORDER BY login_at DESC")->fetchAll();

            sendJson([
                'status'        => 'success',
                'mapel'         => $mapel,
                'siswa'         => $siswa,
                'jadwal'        => $jadwal,
                'banksoal'      => $banksoal,
                'jawaban'       => $jawaban,
                'adminUsers'    => $adminUsers,
                'activityLogs'  => $activityLogs,
                'siswaLogs'     => $siswaLogs,
                'lockedDevices' => $lockedDevices
            ]);
        }

        // --------------------------------------------------------------------
        // GET 2: LOGIN & AMBIL DATA UJIAN SISWA (1 NIS = 1 HP + PEMULIHAN iOS)
        // --------------------------------------------------------------------
        if ($action === 'getSiswaData') {
            $nis = strtoupper(trim((string)($_GET['nis'] ?? '')));
            $deviceToken = trim((string)($_GET['device_token'] ?? ''));
            $cookieToken = trim((string)($_COOKIE['cbt_device_token'] ?? ''));
            $deviceInfo = trim((string)($_GET['device_info'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? '')));

            if ($nis === '') {
                sendJson(['status' => 'error', 'message' => 'NIS wajib diisi.'], 400);
            }
            if ($deviceToken === '' && $cookieToken === '') {
                sendJson(['status' => 'error', 'message' => 'Token perangkat tidak terdeteksi. Pastikan tidak memakai Mode Pribadi (Private) lalu muat ulang browser.'], 400);
            }

            // Cek keberadaan siswa di tabel data_siswa
            $stmtSiswa = $pdo->prepare("SELECT nis, nama, kelas FROM data_siswa WHERE nis = ? LIMIT 1");
            $stmtSiswa->execute([$nis]);
            $student = $stmtSiswa->fetch();

            if (!$student) {
                sendJson(['status' => 'error', 'message' => 'NIS tidak ditemukan dalam data peserta ujian.'], 404);
            }

            $parsed = parseKelasSiswa($student['kelas']);
            $tingkatSiswa = $parsed['tingkat'];
            $jurusanSiswa = $parsed['jurusan'];
            $rombelSiswa  = $parsed['rombel'];
            $kelasUpper   = $parsed['clean'];

            // Kunci Perangkat (1 NIS = 1 HP) dengan Pemulihan Otomatis Server Cookie untuk iOS Safari
            $stmtLock = $pdo->prepare("SELECT device_token FROM sesi_perangkat_siswa WHERE nis = ? LIMIT 1");
            $stmtLock->execute([$nis]);
            $existingLock = $stmtLock->fetch();

            $activeToken = $deviceToken !== '' ? $deviceToken : $cookieToken;
            $recoveredViaCookie = false;

            if ($existingLock) {
                $dbToken = (string)$existingLock['device_token'];
                $matchClient = ($deviceToken !== '' && hash_equals($dbToken, $deviceToken));
                $matchCookie = ($cookieToken !== '' && hash_equals($dbToken, $cookieToken));

                if (!$matchClient && !$matchCookie) {
                    logSiswaActivity($pdo, $nis, $student['nama'], $student['kelas'], 'Gagal Login (Akun terkunci di HP/Perangkat lain)', $deviceInfo);
                    sendJson([
                        'status'  => 'error',
                        'message' => 'Akun NIS ini sedang aktif/terkunci di HP lain! Silakan hubungi Proktor/Panitia untuk melakukan Reset HP.'
                    ], 403);
                }

                // Jika cocok lewat Server Cookie (misal localStorage Safari iOS terhapus), pulihkan token resmi
                $activeToken = $dbToken;
                if (!$matchClient && $matchCookie) {
                    $recoveredViaCookie = true;
                }

                $stmtUpdLock = $pdo->prepare("UPDATE sesi_perangkat_siswa SET device_info = ?, login_at = NOW() WHERE nis = ?");
                $stmtUpdLock->execute([substr($deviceInfo, 0, 240), $nis]);
            } else {
                // Login pertama kali atau setelah di-Reset HP oleh Proktor
                if ($activeToken === '') {
                    $activeToken = 'DEV-' . strtoupper(bin2hex(random_bytes(8)));
                }
                $stmtInsLock = $pdo->prepare("INSERT INTO sesi_perangkat_siswa (nis, device_token, device_info) VALUES (?, ?, ?)");
                $stmtInsLock->execute([$nis, $activeToken, substr($deviceInfo, 0, 240)]);
            }

            // Selalu perbarui Server-Side HttpOnly Cookie agar Safari iOS tetap mengingat perangkat ini (30 hari)
            setStudentDeviceCookie($activeToken, $isHttps);

            $loginNote = $recoveredViaCookie
                ? 'Login Berhasil ke Portal Siswa (Sesi iOS/Safari Dipulihkan)'
                : 'Login Berhasil ke Portal Siswa';
            logSiswaActivity($pdo, $nis, $student['nama'], $student['kelas'], $loginNote, $deviceInfo);

            // Ambil jadwal ujian yang sesuai dengan Tingkat, Jurusan, & Rombel siswa
            $allJadwal = $pdo->query("SELECT id, tingkat, jurusan, kelas_target, mapel, hari, sesi, waktu_mulai, waktu_selesai FROM jadwal_ujian ORDER BY hari ASC, sesi ASC")->fetchAll();
            $ujianTersedia = [];

            foreach ($allJadwal as $j) {
                $jTingkat = (int)$j['tingkat'];
                $jJurusan = strtoupper(trim((string)($j['jurusan'] ?: 'ALL')));
                $jTargetStr = strtoupper(trim((string)($j['kelas_target'] ?: 'ALL')));

                // Filter 1: Tingkat
                if ($jTingkat !== 0 && $jTingkat !== $tingkatSiswa) {
                    continue;
                }

                // Filter 2: Jurusan
                if ($jJurusan !== 'ALL' && $jJurusan !== '' && $jJurusan !== $jurusanSiswa) {
                    continue;
                }

                // Filter 3: Rombel / Kelas Target (mendukung multi target dipisah koma)
                $targets = array_map('trim', explode(',', $jTargetStr));
                $isTargetMatch = false;
                foreach ($targets as $t) {
                    if ($t === '' || $t === 'ALL') {
                        $isTargetMatch = true;
                        break;
                    }
                    if ($t === $kelasUpper || $t === $jurusanSiswa || $t === ($tingkatSiswa . ' ' . $jurusanSiswa) || $t === ($jurusanSiswa . ' ' . $rombelSiswa)) {
                        $isTargetMatch = true;
                        break;
                    }
                    if (ctype_digit($t)) {
                        if ((int)$t === $tingkatSiswa || ($rombelSiswa !== '' && $t === $rombelSiswa)) {
                            $isTargetMatch = true;
                            break;
                        }
                    } elseif (strpos($kelasUpper, $t) !== false) {
                        $isTargetMatch = true;
                        break;
                    }
                }

                if (!$isTargetMatch) {
                    continue;
                }

                // Cari Bank Soal yang cocok dan HAPUS kunci jawaban ('answer') sebelum dikirim ke siswa!
                $rawSoal = findBankSoal($pdo, $tingkatSiswa, $jurusanSiswa, $j['mapel']);
                $safeSoal = [];
                foreach ($rawSoal as $qNum => $qItem) {
                    if (!is_array($qItem)) continue;
                    if (empty($qItem['text']) && empty($qItem['image'])) continue;
                    $safeSoal[$qNum] = [
                        'id'      => $qItem['id'] ?? (int)$qNum,
                        'text'    => $qItem['text'] ?? '',
                        'image'   => $qItem['image'] ?? '',
                        'options' => $qItem['options'] ?? []
                        // Kunci jawaban ('answer') sengaja TIDAK dikirim ke browser siswa!
                    ];
                }

                if (!empty($safeSoal)) {
                    $ujianTersedia[] = [
                        'id'           => $j['id'],
                        'mapel'        => $j['mapel'],
                        'hari'         => (int)$j['hari'],
                        'sesi'         => (int)$j['sesi'],
                        'waktuMulai'   => toIsoDateTime($j['waktu_mulai']),
                        'waktuSelesai' => toIsoDateTime($j['waktu_selesai']),
                        'dataSoal'     => (object)$safeSoal
                    ];
                }
            }

            // Ambil Riwayat & Jawaban Tersimpan siswa
            $stmtRiwayat = $pdo->prepare("SELECT mapel, status, jawaban_json FROM jawaban_siswa WHERE nis = ?");
            $stmtRiwayat->execute([$nis]);
            $rowsRiwayat = $stmtRiwayat->fetchAll();

            $riwayat = [];
            $jawabanTersimpan = [];
            foreach ($rowsRiwayat as $r) {
                $riwayat[] = [
                    'mapel'  => $r['mapel'],
                    'status' => $r['status']
                ];
                if ($r['status'] !== 'Selesai' && $r['status'] !== 'Diskualifikasi') {
                    $decodedAns = json_decode($r['jawaban_json'], true);
                    if (is_array($decodedAns)) {
                        $jawabanTersimpan[$r['mapel']] = $decodedAns;
                    }
                }
            }

            sendJson([
                'status'              => 'success',
                'synced_device_token' => $activeToken,
                'siswa'               => $student,
                'tingkat'             => $tingkatSiswa,
                'jurusan'             => $jurusanSiswa,
                'jadwal'              => $ujianTersedia,
                'riwayat'             => $riwayat,
                'jawabanTersimpan'    => !empty($jawabanTersimpan) ? (object)$jawabanTersimpan : (object)[]
            ]);
        }

        sendForbiddenDirectAccess();
    } catch (Exception $e) {
        sendJson(['status' => 'error', 'message' => 'Kesalahan server: ' . $e->getMessage()], 500);
    }
}

// ============================================================================
// BAGIAN 6: ROUTE POST (AUTH, UJIAN SISWA, & CRUD ADMIN)
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawInput = file_get_contents('php://input');
    $payload = json_decode($rawInput, true);

    if (!is_array($payload) || empty($payload['action'])) {
        sendJson(['status' => 'error', 'message' => 'Akses ditolak.'], 403);
    }

    $action = trim((string)$payload['action']);

    try {
        // --------------------------------------------------------------------
        // POST 1: LOGIN ADMIN / PANITIA / PROKTOR (MEMBUAT SESI PHP)
        // --------------------------------------------------------------------
        if ($action === 'adminLogin') {
            $username = strtolower(trim((string)($payload['username'] ?? '')));
            $password = trim((string)($payload['password'] ?? ''));

            if ($username === '' || $password === '') {
                sendJson(['status' => 'error', 'message' => 'Username dan Password wajib diisi.'], 400);
            }

            // 1. Cek Akun Super Admin Utama dari konfigurasi api.php
            if (hash_equals(strtolower($ADMIN_SERVER_USER), $username) && hash_equals($ADMIN_SERVER_PASS, $password)) {
                session_regenerate_id(true);
                $_SESSION['admin_auth']     = true;
                $_SESSION['admin_username'] = $ADMIN_SERVER_USER;
                $_SESSION['admin_nama']     = $ADMIN_SERVER_NAME;
                $_SESSION['admin_role']     = 'Super Admin';

                sendJson([
                    'status'   => 'success',
                    'username' => $ADMIN_SERVER_USER,
                    'nama'     => $ADMIN_SERVER_NAME,
                    'role'     => 'Super Admin'
                ]);
            }

            // 2. Cek Akun Multi-User di tabel admin_users
            $passCol = getAdminPassColumn($pdo);
            $stmtUser = $pdo->prepare("SELECT id, username, nama, `{$passCol}` AS password_hash, role FROM admin_users WHERE LOWER(username) = ? LIMIT 1");
            $stmtUser->execute([$username]);
            $userRow = $stmtUser->fetch();

            $isPasswordValid = false;
            if ($userRow) {
                if (password_verify($password, $userRow['password_hash'])) {
                    $isPasswordValid = true;
                } elseif (hash_equals((string)$userRow['password_hash'], $password)) {
                    // Migrasi otomatis password lama ke hash bcrypt aman
                    $isPasswordValid = true;
                    $newHash = password_hash($password, PASSWORD_DEFAULT);
                    $pdo->prepare("UPDATE admin_users SET `{$passCol}` = ? WHERE id = ?")->execute([$newHash, $userRow['id']]);
                }
            }

            if ($userRow && $isPasswordValid) {
                session_regenerate_id(true);
                $_SESSION['admin_auth']     = true;
                $_SESSION['admin_username'] = $userRow['username'];
                $_SESSION['admin_nama']     = $userRow['nama'];
                $_SESSION['admin_role']     = $userRow['role'];

                sendJson([
                    'status'   => 'success',
                    'username' => $userRow['username'],
                    'nama'     => $userRow['nama'],
                    'role'     => $userRow['role']
                ]);
            }

            // Catat percobaan login gagal di server
            logAdminActivity($pdo, $username, 'Tidak Dikenal', 'Guest', "Gagal Login Admin (Percobaan username: {$username})");
            sendJson(['status' => 'error', 'message' => 'Username atau Password salah!'], 401);
        }

        // --------------------------------------------------------------------
        // POST 2: LOGOUT ADMIN (HAPUS SESI PHP)
        // --------------------------------------------------------------------
        if ($action === 'adminLogout') {
            $_SESSION = [];
            if (ini_get("session.use_cookies")) {
                $params = session_get_cookie_params();
                setcookie(session_name(), '', time() - 42000, $params["path"], $params["domain"], $params["secure"], $params["httponly"]);
            }
            session_destroy();
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 3: SIMPAN & KUMPULKAN JAWABAN SISWA (TERPROTEKSI TOKEN HP!)
        // Menangkal total serangan injeksi NIS palsu (ATTACKER / 12345 / dll.)
        // --------------------------------------------------------------------
        if ($action === 'saveLJK' || $action === 'finishLJK') {
            $nisInput = $payload['nis'] ?? '';
            $tokenInput = $payload['device_token'] ?? '';
            $mapel = strtoupper(trim((string)($payload['mapel'] ?? '')));
            $hari  = (int)($payload['hari'] ?? 1);
            $sesi  = (int)($payload['sesi'] ?? 1);
            $jawaban = is_array($payload['jawaban'] ?? null) ? $payload['jawaban'] : [];

            // Verifikasi ketat NIS + Token Perangkat (atau Server Cookie) & ambil data ASLI dari tabel data_siswa
            $student = verifyStudentSession($pdo, $nisInput, $tokenInput);

            if ($mapel === '') {
                sendJson(['status' => 'error', 'message' => 'Mata pelajaran tidak valid.'], 400);
            }

            // Pastikan mata pelajaran benar-benar terdaftar di jadwal_ujian atau bank_soal
            $stmtCekMapel = $pdo->prepare("SELECT 1 FROM jadwal_ujian WHERE UPPER(mapel) = ? LIMIT 1");
            $stmtCekMapel->execute([$mapel]);
            if (!$stmtCekMapel->fetchColumn()) {
                $stmtCekBank = $pdo->prepare("SELECT 1 FROM bank_soal WHERE UPPER(mapel) = ? LIMIT 1");
                $stmtCekBank->execute([$mapel]);
                if (!$stmtCekBank->fetchColumn()) {
                    sendJson(['status' => 'error', 'message' => 'Mata pelajaran tidak terdaftar pada jadwal ujian.'], 403);
                }
            }

            // Cek apakah ujian untuk siswa & mapel ini sudah ditutup/diskualifikasi
            $stmtExist = $pdo->prepare("SELECT status FROM jawaban_siswa WHERE nis = ? AND mapel = ? LIMIT 1");
            $stmtExist->execute([$student['nis'], $mapel]);
            $existRow = $stmtExist->fetch();

            if ($existRow && ($existRow['status'] === 'Selesai' || $existRow['status'] === 'Diskualifikasi')) {
                sendJson(['status' => 'error', 'message' => 'Ujian ini sudah selesai atau dikunci di server.'], 403);
            }

            // Hitung skor di sisi server berdasarkan bank_soal
            $soalMap = findBankSoal($pdo, $student['tingkat'], $student['jurusan'], $mapel);
            $hasil = hitungSkorUjian($soalMap, $jawaban);

            $statusAkhir = 'Sedang Mengerjakan';
            if ($action === 'finishLJK') {
                $override = trim((string)($payload['statusOverride'] ?? ''));
                $statusAkhir = ($override === 'Diskualifikasi') ? 'Diskualifikasi' : 'Selesai';
            }

            $jawabanJson = json_encode(!empty($jawaban) ? $jawaban : (object)[], JSON_UNESCAPED_UNICODE);

            $stmtSave = $pdo->prepare("
                INSERT INTO jawaban_siswa (nis, nama, kelas, tingkat, jurusan, mapel, hari, sesi, jawaban_json, skor, benar, salah, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    nama = VALUES(nama),
                    kelas = VALUES(kelas),
                    tingkat = VALUES(tingkat),
                    jurusan = VALUES(jurusan),
                    hari = VALUES(hari),
                    sesi = VALUES(sesi),
                    jawaban_json = VALUES(jawaban_json),
                    skor = VALUES(skor),
                    benar = VALUES(benar),
                    salah = VALUES(salah),
                    status = VALUES(status)
            ");
            $stmtSave->execute([
                $student['nis'],
                $student['nama'],
                $student['kelas'],
                $student['tingkat'],
                $student['jurusan'],
                $mapel,
                $hari,
                $sesi,
                $jawabanJson,
                $hasil['skor'],
                $hasil['benar'],
                $hasil['salah'],
                $statusAkhir
            ]);

            if ($action === 'finishLJK') {
                $logText = ($statusAkhir === 'Diskualifikasi')
                    ? "Diskualifikasi Ujian: {$mapel}"
                    : "Mengumpulkan Ujian: {$mapel} (Skor: {$hasil['skor']})";
                logSiswaActivity($pdo, $student['nis'], $student['nama'], $student['kelas'], $logText);
            }

            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 4: CATAT LOG AKTIVITAS ADMIN (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'recordActivityLog') {
            requireAdminAuth();
            $aktivitas = trim((string)($payload['aktivitas'] ?? ''));
            $perangkat = trim((string)($payload['perangkat'] ?? ''));
            if ($aktivitas !== '') {
                logAdminActivity(
                    $pdo,
                    $_SESSION['admin_username'],
                    $_SESSION['admin_nama'],
                    $_SESSION['admin_role'],
                    $aktivitas,
                    $perangkat
                );
            }
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 5: MANAJEMEN AKUN ADMIN & PEMBERSIHAN LOG (KHUSUS SUPER ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'syncLocalAdminUsers') {
            requireSuperAdmin();
            $users = is_array($payload['users'] ?? null) ? $payload['users'] : [];
            $passCol = getAdminPassColumn($pdo);
            $stmt = $pdo->prepare("INSERT IGNORE INTO admin_users (username, nama, `{$passCol}`, role) VALUES (?, ?, ?, ?)");
            foreach ($users as $u) {
                $uname = strtolower(trim((string)($u['username'] ?? '')));
                $unama = trim((string)($u['nama'] ?? ''));
                $upass = trim((string)($u['password'] ?? ''));
                $urole = trim((string)($u['role'] ?? 'Panitia Ujian'));
                if ($uname !== '' && $uname !== strtolower($ADMIN_SERVER_USER) && $unama !== '' && $upass !== '') {
                    $stmt->execute([$uname, $unama, password_hash($upass, PASSWORD_DEFAULT), $urole]);
                }
            }
            sendJson(['status' => 'success']);
        }

        if ($action === 'saveAdminUser') {
            requireSuperAdmin();
            $nama = trim((string)($payload['nama'] ?? ''));
            $username = strtolower(preg_replace('/\s+/', '', (string)($payload['username'] ?? '')));
            $password = trim((string)($payload['password'] ?? ''));
            $role = trim((string)($payload['role'] ?? 'Panitia Ujian'));

            if ($nama === '' || $username === '' || $password === '') {
                sendJson(['status' => 'error', 'message' => 'Nama, Username, dan Password wajib diisi.'], 400);
            }
            if ($username === strtolower($ADMIN_SERVER_USER)) {
                sendJson(['status' => 'error', 'message' => 'Username tersebut digunakan oleh Akun Utama Server.'], 400);
            }

            $allowedRoles = ['Super Admin', 'Panitia Ujian', 'Proktor Ruang', 'Guru Mapel'];
            if (!in_array($role, $allowedRoles, true)) {
                $role = 'Panitia Ujian';
            }

            $hash = password_hash($password, PASSWORD_DEFAULT);
            $passCol = getAdminPassColumn($pdo);
            $stmt = $pdo->prepare("
                INSERT INTO admin_users (username, nama, `{$passCol}`, role)
                VALUES (?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE nama = VALUES(nama), `{$passCol}` = VALUES(`{$passCol}`), role = VALUES(role)
            ");
            $stmt->execute([$username, $nama, $hash, $role]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'deleteAdminUser') {
            requireSuperAdmin();
            $id = (int)($payload['id'] ?? 0);
            if ($id > 0) {
                $pdo->prepare("DELETE FROM admin_users WHERE id = ?")->execute([$id]);
            }
            sendJson(['status' => 'success']);
        }

        if ($action === 'clearActivityLogs') {
            requireSuperAdmin();
            $pdo->exec("TRUNCATE TABLE admin_activity_logs");
            sendJson(['status' => 'success']);
        }

        if ($action === 'clearSiswaLogs') {
            requireSuperAdmin();
            $pdo->exec("TRUNCATE TABLE siswa_activity_logs");
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 6: RESET KUNCI PERANGKAT HP SISWA (ADMIN / PANITIA / PROKTOR)
        // --------------------------------------------------------------------
        if ($action === 'resetDeviceSiswa') {
            requireAdminAuth();
            $nis = strtoupper(trim((string)($payload['nis'] ?? '')));
            if ($nis === '') {
                sendJson(['status' => 'error', 'message' => 'NIS kosong.'], 400);
            }

            $pdo->prepare("DELETE FROM sesi_perangkat_siswa WHERE nis = ?")->execute([$nis]);

            $stmtS = $pdo->prepare("SELECT nama, kelas FROM data_siswa WHERE nis = ? LIMIT 1");
            $stmtS->execute([$nis]);
            $sRow = $stmtS->fetch();
            $sNama = $sRow ? $sRow['nama'] : 'Siswa';
            $sKelas = $sRow ? $sRow['kelas'] : '-';

            $actorLabel = $_SESSION['admin_nama'] . ' (' . $_SESSION['admin_role'] . ')';
            logSiswaActivity($pdo, $nis, $sNama, $sKelas, "Kunci Perangkat HP Direset oleh {$actorLabel}");

            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 7: MASTER MATA PELAJARAN (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'saveMapel') {
            requireAdminAuth();
            $tingkat = (int)($payload['tingkat'] ?? 10);
            $jurusan = strtoupper(trim((string)($payload['jurusan'] ?? 'ALL')));
            $mapel   = strtoupper(trim((string)($payload['mapel'] ?? '')));

            if ($mapel === '') {
                sendJson(['status' => 'error', 'message' => 'Nama mapel wajib diisi.'], 400);
            }

            $stmt = $pdo->prepare("INSERT IGNORE INTO data_mapel (tingkat, jurusan, nama_mapel) VALUES (?, ?, ?)");
            $stmt->execute([$tingkat, $jurusan ?: 'ALL', $mapel]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'deleteMapel') {
            requireAdminAuth();
            $id = (int)($payload['id'] ?? 0);
            $pdo->prepare("DELETE FROM data_mapel WHERE id = ?")->execute([$id]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'importMapel') {
            requireAdminAuth();
            $rows = is_array($payload['data'] ?? null) ? $payload['data'] : [];
            $count = 0;

            $pdo->beginTransaction();
            $stmt = $pdo->prepare("INSERT IGNORE INTO data_mapel (tingkat, jurusan, nama_mapel) VALUES (?, ?, ?)");
            foreach ($rows as $r) {
                $tk = (int)($r['tingkat'] ?? 10);
                $jr = strtoupper(trim((string)($r['jurusan'] ?? 'ALL'))) ?: 'ALL';
                $mp = strtoupper(trim((string)($r['mapel'] ?? '')));
                if ($mp !== '') {
                    $stmt->execute([$tk, $jr, $mp]);
                    $count++;
                }
            }
            $pdo->commit();
            sendJson(['status' => 'success', 'count' => $count]);
        }

        // --------------------------------------------------------------------
        // POST 8: DATA SISWA (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'saveSiswa') {
            requireAdminAuth();
            $nis   = strtoupper(trim((string)($payload['nis'] ?? '')));
            $nama  = strtoupper(trim((string)($payload['nama'] ?? '')));
            $kelas = strtoupper(trim((string)($payload['kelas'] ?? '')));

            if ($nis === '' || $nama === '' || $kelas === '') {
                sendJson(['status' => 'error', 'message' => 'NIS, Nama, dan Kelas wajib diisi.'], 400);
            }

            $stmt = $pdo->prepare("
                INSERT INTO data_siswa (nis, nama, kelas)
                VALUES (?, ?, ?)
                ON DUPLICATE KEY UPDATE nama = VALUES(nama), kelas = VALUES(kelas)
            ");
            $stmt->execute([$nis, $nama, $kelas]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'deleteSiswa') {
            requireAdminAuth();
            $nis = strtoupper(trim((string)($payload['nis'] ?? '')));
            $pdo->prepare("DELETE FROM data_siswa WHERE nis = ?")->execute([$nis]);
            $pdo->prepare("DELETE FROM sesi_perangkat_siswa WHERE nis = ?")->execute([$nis]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'importSiswa') {
            requireAdminAuth();
            $rows = is_array($payload['data'] ?? null) ? $payload['data'] : [];
            $count = 0;

            $pdo->beginTransaction();
            $stmt = $pdo->prepare("
                INSERT INTO data_siswa (nis, nama, kelas)
                VALUES (?, ?, ?)
                ON DUPLICATE KEY UPDATE nama = VALUES(nama), kelas = VALUES(kelas)
            ");
            foreach ($rows as $r) {
                $nis = strtoupper(trim((string)($r['nis'] ?? '')));
                $nama = strtoupper(trim((string)($r['nama'] ?? '')));
                $kelas = strtoupper(trim((string)($r['kelas'] ?? '')));
                if ($nis !== '' && $nama !== '' && $kelas !== '') {
                    $stmt->execute([$nis, $nama, $kelas]);
                    $count++;
                }
            }
            $pdo->commit();
            sendJson(['status' => 'success', 'count' => $count]);
        }

        // --------------------------------------------------------------------
        // POST 9: JADWAL UJIAN (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'saveExam') {
            requireAdminAuth();
            $id      = trim((string)($payload['id'] ?? ''));
            if ($id === '') {
                $id = 'EXM-' . round(microtime(true) * 1000);
            }
            $tingkat = (int)($payload['tingkat'] ?? 0);
            $jurusan = strtoupper(trim((string)($payload['jurusan'] ?? 'ALL'))) ?: 'ALL';
            $kelas   = strtoupper(trim((string)($payload['kelas'] ?? 'ALL'))) ?: 'ALL';
            $mapel   = strtoupper(trim((string)($payload['mapel'] ?? '')));
            $hari    = (int)($payload['hari'] ?? 1);
            $sesi    = (int)($payload['sesi'] ?? 1);
            $mulai   = toMysqlDateTime($payload['mulai'] ?? '');
            $selesai = toMysqlDateTime($payload['selesai'] ?? '');

            if ($mapel === '') {
                sendJson(['status' => 'error', 'message' => 'Mata pelajaran wajib dipilih.'], 400);
            }

            $stmt = $pdo->prepare("
                INSERT INTO jadwal_ujian (id, tingkat, jurusan, kelas_target, mapel, hari, sesi, waktu_mulai, waktu_selesai)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    tingkat = VALUES(tingkat),
                    jurusan = VALUES(jurusan),
                    kelas_target = VALUES(kelas_target),
                    mapel = VALUES(mapel),
                    hari = VALUES(hari),
                    sesi = VALUES(sesi),
                    waktu_mulai = VALUES(waktu_mulai),
                    waktu_selesai = VALUES(waktu_selesai)
            ");
            $stmt->execute([$id, $tingkat, $jurusan, $kelas, $mapel, $hari, $sesi, $mulai, $selesai]);
            sendJson(['status' => 'success', 'id' => $id]);
        }

        if ($action === 'deleteExam') {
            requireAdminAuth();
            $id = trim((string)($payload['id'] ?? ''));
            $pdo->prepare("DELETE FROM jadwal_ujian WHERE id = ?")->execute([$id]);
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 10: BANK SOAL INTERAKTIF (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'saveBankSoal') {
            requireAdminAuth();
            $tingkat  = (int)($payload['tingkat'] ?? 10);
            $jurusan  = strtoupper(trim((string)($payload['jurusan'] ?? 'ALL'))) ?: 'ALL';
            $mapel    = strtoupper(trim((string)($payload['mapel'] ?? '')));
            $soalData = $payload['soalData'] ?? [];

            if ($mapel === '') {
                sendJson(['status' => 'error', 'message' => 'Mata pelajaran belum dipilih.'], 400);
            }

            $soalJson = json_encode($soalData, JSON_UNESCAPED_UNICODE);
            $stmt = $pdo->prepare("
                INSERT INTO bank_soal (tingkat, jurusan, mapel, soal_json)
                VALUES (?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE soal_json = VALUES(soal_json)
            ");
            $stmt->execute([$tingkat, $jurusan, $mapel, $soalJson]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'deleteBankSoal') {
            requireAdminAuth();
            $tingkat = (int)($payload['tingkat'] ?? 10);
            $jurusan = strtoupper(trim((string)($payload['jurusan'] ?? 'ALL'))) ?: 'ALL';
            $mapel   = strtoupper(trim((string)($payload['mapel'] ?? '')));

            $stmt = $pdo->prepare("DELETE FROM bank_soal WHERE tingkat = ? AND UPPER(jurusan) = UPPER(?) AND UPPER(mapel) = UPPER(?)");
            $stmt->execute([$tingkat, $jurusan, $mapel]);
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 11: INTERVENSI MONITORING NILAI (WAJIB LOGIN ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'selesaikanSiswa') {
            requireAdminAuth();
            $nis   = strtoupper(trim((string)($payload['nis'] ?? '')));
            $mapel = strtoupper(trim((string)($payload['mapel'] ?? '')));

            $stmt = $pdo->prepare("SELECT id, tingkat, jurusan, jawaban_json FROM jawaban_siswa WHERE nis = ? AND UPPER(mapel) = ? LIMIT 1");
            $stmt->execute([$nis, $mapel]);
            $row = $stmt->fetch();

            if (!$row) {
                sendJson(['status' => 'error', 'message' => 'Data pengerjaan siswa tidak ditemukan.'], 404);
            }

            $jwbArr = json_decode($row['jawaban_json'], true);
            $soalMap = findBankSoal($pdo, $row['tingkat'], $row['jurusan'], $mapel);
            $hasil = hitungSkorUjian($soalMap, is_array($jwbArr) ? $jwbArr : []);

            $stmtUpd = $pdo->prepare("UPDATE jawaban_siswa SET skor = ?, benar = ?, salah = ?, status = 'Selesai' WHERE id = ?");
            $stmtUpd->execute([$hasil['skor'], $hasil['benar'], $hasil['salah'], $row['id']]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'aktifkanSiswa') {
            requireAdminAuth();
            $nis   = strtoupper(trim((string)($payload['nis'] ?? '')));
            $mapel = strtoupper(trim((string)($payload['mapel'] ?? '')));

            $stmt = $pdo->prepare("UPDATE jawaban_siswa SET status = 'Sedang Mengerjakan' WHERE nis = ? AND UPPER(mapel) = ?");
            $stmt->execute([$nis, $mapel]);
            sendJson(['status' => 'success']);
        }

        if ($action === 'resetSiswa') {
            requireAdminAuth();
            $nis   = strtoupper(trim((string)($payload['nis'] ?? '')));
            $mapel = strtoupper(trim((string)($payload['mapel'] ?? '')));

            $pdo->prepare("DELETE FROM jawaban_siswa WHERE nis = ? AND UPPER(mapel) = ?")->execute([$nis, $mapel]);
            $pdo->prepare("DELETE FROM sesi_perangkat_siswa WHERE nis = ?")->execute([$nis]);
            sendJson(['status' => 'success']);
        }

        // --------------------------------------------------------------------
        // POST 12: SUPER ADMIN VAULT - FORMAT / WIPE DATABASE (KHUSUS SUPER ADMIN)
        // --------------------------------------------------------------------
        if ($action === 'formatDatabase') {
            requireSuperAdmin();
            $type = strtolower(trim((string)($payload['type'] ?? '')));

            if ($type === 'nilai') {
                $pdo->exec("TRUNCATE TABLE jawaban_siswa");
                $pdo->exec("TRUNCATE TABLE sesi_perangkat_siswa");
                sendJson(['status' => 'success', 'message' => 'Data nilai dan kunci perangkat HP berhasil dikosongkan.']);
            } elseif ($type === 'siswa') {
                $pdo->exec("TRUNCATE TABLE jawaban_siswa");
                $pdo->exec("TRUNCATE TABLE sesi_perangkat_siswa");
                $pdo->exec("TRUNCATE TABLE data_siswa");
                sendJson(['status' => 'success', 'message' => 'Data siswa, nilai, dan kunci HP berhasil dikosongkan.']);
            } elseif ($type === 'semua') {
                $pdo->exec("TRUNCATE TABLE jawaban_siswa");
                $pdo->exec("TRUNCATE TABLE sesi_perangkat_siswa");
                $pdo->exec("TRUNCATE TABLE bank_soal");
                $pdo->exec("TRUNCATE TABLE jadwal_ujian");
                $pdo->exec("TRUNCATE TABLE data_siswa");
                $pdo->exec("TRUNCATE TABLE data_mapel");
                sendJson(['status' => 'success', 'message' => 'Seluruh 6 tabel utama database CBT berhasil di-reset total.']);
            } else {
                sendJson(['status' => 'error', 'message' => 'Tipe pembersihan tidak valid.'], 400);
            }
        }

        sendJson(['status' => 'error', 'message' => 'Akses ditolak.'], 403);
    } catch (Exception $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        sendJson(['status' => 'error', 'message' => 'Kesalahan eksekusi database: ' . $e->getMessage()], 500);
    }
}

sendForbiddenDirectAccess();