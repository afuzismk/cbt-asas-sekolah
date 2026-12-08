-- Hapus tabel lama (Pastikan database kosong)
DROP TABLE IF EXISTS `jawaban_siswa`;
DROP TABLE IF EXISTS `bank_soal`;
DROP TABLE IF EXISTS `jadwal_ujian`;
DROP TABLE IF EXISTS `data_siswa`;
DROP TABLE IF EXISTS `data_mapel`;

-- TABEL MASTER MATA PELAJARAN (Dengan Jurusan)
CREATE TABLE `data_mapel` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `tingkat` int(11) NOT NULL,
  `jurusan` varchar(50) NOT NULL DEFAULT 'ALL',
  `nama_mapel` varchar(150) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `tingkat_jurusan_mapel` (`tingkat`, `jurusan`, `nama_mapel`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TABEL DATA SISWA
CREATE TABLE `data_siswa` (
  `nis` varchar(50) NOT NULL,
  `nama` varchar(150) NOT NULL,
  `kelas` varchar(50) NOT NULL,
  PRIMARY KEY (`nis`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TABEL JADWAL UJIAN
CREATE TABLE `jadwal_ujian` (
  `id` varchar(100) NOT NULL,
  `tingkat` int(11) NOT NULL,
  `jurusan` varchar(50) NOT NULL DEFAULT 'ALL',
  `kelas_target` text NOT NULL,
  `mapel` varchar(150) NOT NULL,
  `hari` int(11) NOT NULL,
  `sesi` int(11) NOT NULL,
  `waktu_mulai` datetime DEFAULT NULL,
  `waktu_selesai` datetime DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TABEL BANK SOAL INTERAKTIF
CREATE TABLE `bank_soal` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `tingkat` int(11) NOT NULL,
  `jurusan` varchar(50) NOT NULL DEFAULT 'ALL',
  `mapel` varchar(150) NOT NULL,
  `soal_json` longtext NOT NULL, 
  PRIMARY KEY (`id`),
  UNIQUE KEY `t_j_m_unik` (`tingkat`, `jurusan`, `mapel`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TABEL JAWABAN SISWA
CREATE TABLE `jawaban_siswa` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `nis` varchar(50) NOT NULL,
  `nama` varchar(150) NOT NULL,
  `kelas` varchar(50) NOT NULL,
  `tingkat` int(11) NOT NULL,
  `jurusan` varchar(50) NOT NULL DEFAULT 'ALL',
  `mapel` varchar(150) NOT NULL,
  `hari` int(11) NOT NULL,
  `sesi` int(11) NOT NULL,
  `jawaban_json` text NOT NULL,
  `skor` int(11) NOT NULL DEFAULT 0,
  `benar` int(11) NOT NULL DEFAULT 0,
  `salah` int(11) NOT NULL DEFAULT 0,
  `status` varchar(50) NOT NULL DEFAULT 'Sedang Mengerjakan',
  `last_updated` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `nis_mapel` (`nis`,`mapel`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;