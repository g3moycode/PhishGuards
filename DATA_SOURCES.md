# Sumber data, konvensi label, dan reproduksi

Dokumen ini menjelaskan data yang benar-benar dipakai. Angka pada tabel adalah jumlah baris pada tahap yang disebutkan; jumlah sumber asli, gabungan historis, hasil integrasi, dan input model tidak dapat dipertukarkan. Bukti lokal utama: `reports/provenance/label_correction_summary.json`, `reports/modern_support.json`, dan `reports/preparation.json`.

## 1. Label dan ruang lingkup

CSV proyek memakai **0 = phishing, 1 = legitimate/sah**. Target internal model memakai **1 = phishing** agar skor dan kontribusi SHAP positif selalu mengarah ke phishing. `engine.py` mengembalikan kelas sesuai konvensi CSV, dan UI menjelaskan arah skor tersebut.

Model memakai fitur leksikal dari URL: hostname, domain terdaftar, path, query, dan struktur karakter. Fitur HTML, kemiripan judul halaman, probabilitas reputasi TLD dari sumber, status DNS, WHOIS, serta permintaan ke alamat target tidak digunakan. Public Suffix List dibaca dari snapshot paket `tldextract` tanpa pembaruan jaringan saat inferensi. Label adalah anotasi historis dataset; tidak membuktikan status keamanan alamat pada hari ini.

Extractor final **3.0.2 memakai 54 fitur mentah termasuk TLD**. Skema HTTP/HTTPS, awalan `www.`, dan isi `#fragment` diabaikan dalam representasi ML; parser tetap mempertahankan hostname dan fragment asli untuk tampilan. Parameter query dan path tetap dianalisis. Isi fragment yang dipakai JavaScript dapat memengaruhi aplikasi web, tetapi perilaku itu berada di luar cakupan model ini.

Penghilangan fragment diputuskan sebelum uji akhir setelah audit latih/validasi menemukan ketimpangan contoh fragment menurut sumber dan kelas. Ablation satu variabel dengan konfigurasi/bobot sama menghasilkan accuracy validasi turun sekitar **0,07 poin persentase**, sehingga keputusan ini didasarkan pada ketahanan representasi, bukan klaim peningkatan accuracy. Bukti ada pada `reports/provenance/fragment_ablation/comparison.json` dan `methodology.json`. Ablation mempertahankan kolom fragment konstan untuk perbandingan terkontrol; pelatihan final semua metode menghapus kolom tersebut. Angka ablation bukan hasil model final.

## 2. Sumber historis

| Sumber | Versi/asal data | Pemakaian dalam proyek |
|---|---|---|
| PhiUSIIL | Prasad & Chandra, UCI; sumber asli 235.795 URL | Sumber utama proposal. Gabungan V3 menyimpan 235.370 baris setelah pembersihan historis. Fitur bawaan berbasis isi halaman tidak digunakan; fitur URL diekstrak ulang. |
| Malicious URLs dataset | Dataset gabungan Kaggle `sid321axn/malicious-urls-dataset` | Hanya kelas benign dan phishing dari proyek lama; malware/defacement bukan label phishing otomatis. Setelah audit, 422.123 baris tetap bernama Kaggle, sedangkan 91.787 kecocokan PhishStorm yang diperbaiki dipisahkan sumbernya. |
| PhishStorm | Referensi Aalto dan notebook pembuat gabungan Kaggle | Referensi pemulihan label untuk baris yang sudah ada dalam dataset pengguna; bukan tambahan URL baru. |
| LegitPhish | Mendeley Data, versi 2 | Suplemen historis 396 URL sah yang sudah dipilih pada proyek lama. Ini subset kecil, bukan keseluruhan dataset ataupun benchmark independen. |

Total gabungan V3 asli adalah **749.695** baris. Setelah 19 baris referensi tanpa label valid dikarantina, tabel historis terkoreksi menjadi **749.676** baris: 235.370 PhiUSIIL + 422.123 Kaggle + 91.787 PhishStorm_corrected + 396 LegitPhish. Angka ini mendahului parser final.

Sumber dan atribusi:

- Prasad, A. & Chandra, S. (2024), [PhiUSIIL di UCI](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), [artikel sumber](https://doi.org/10.1016/j.cose.2023.103545). UCI mencantumkan CC BY 4.0 dan label 1=sah, 0=phishing.
- [Dataset Kaggle oleh sid321axn](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset). Dataset adalah gabungan beberapa sumber; metadata Kaggle tidak menggantikan atribusi sumber asal. Ketentuan lisensi gabungan tidak disimpulkan dari lisensi PhiUSIIL atau PhreshPhish.
- [PhishStorm, metadata Aalto](https://research.aalto.fi/en/datasets/phishstorm-phishing-legitimate-url-dataset/), [DOI dataset](https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5).
- Potpelwar, R., Kulkarni, U., & Waghmare, J. (2025), [LegitPhish v2](https://data.mendeley.com/datasets/hx4m73v2sf/2), DOI 10.17632/hx4m73v2sf.2; halaman sumber mencantumkan CC BY 4.0. Klaim verifikasi dari penerbit bukan verifikasi ulang situs oleh proyek ini.

## 3. Kesalahan label PhishStorm dan perbaikannya

PhishStorm mendefinisikan **0=sah, 1=phishing**. Notebook pembuat gabungan Kaggle pada sel berindeks 50 justru memetakan nilai `1.0` ke benign. Setelah proyek mengubah benign ke 1 dan phishing ke 0, makna label pada bagian ini terbalik.

Audit mencocokkan **URL lengkap yang telah dinormalisasi menurut pipeline V3**, hanya untuk baris sumber Kaggle dan referensi tanpa konflik label. Tidak ada perubahan berdasarkan nama domain populer, prediksi model, atau label manual agar contoh demo lolos.

| Tindakan terverifikasi | Baris |
|---|---:|
| Label lama phishing → sah menurut sumber | 47.979 |
| Label lama sah → phishing menurut sumber | 43.808 |
| Total label diperbaiki | **91.787** |
| Label referensi tidak tersedia/valid; dikarantina | **19** |

Manifest `label_corrections.csv.gz` mencatat indeks, URL, label lama/baru, label referensi, dan split. Penetapan split lama dipertahankan. Metadata audit, notebook sumber, daftar karantina, dan eksperimen ablation label disimpan di `reports/provenance/`. Ablation tersebut memakai konfigurasi tersendiri untuk mengisolasi efek perbaikan label; angkanya bukan kinerja model akhir.

Notebook sumber dipatok pada commit [ffd04ead40f85a82338b9d7a044595d9a312dfd7](https://github.com/sid321axn/Detection_of_Malicious_URLs/blob/ffd04ead40f85a82338b9d7a044595d9a312dfd7/malicious_url_preprocess.ipynb). Endpoint unduhan langsung Aalto mengembalikan HTTP 403 saat audit. Byte referensi berasal dari [salinan publik yang dipatok](https://raw.githubusercontent.com/Vishalya-s/Phishing-Website-Detector/0ef464e518afee26b2fecef82a837e20b5adaa28/ml/urlset.csv); dokumen ini tidak mengklaim unduhan file berhasil langsung dari Aalto.

SHA-256 referensi PhishStorm: `f7229c4f5f105a74f5b72df71ed8154f9fca10b6535b488192434fd988c848d3`.

Audit dapat diterapkan ulang pada **file V3 asli yang hash-nya cocok**, menggunakan manifest lokal:

```powershell
python apply_label_manifest.py --input "PATH_KE_V3/prepared_data.csv" --manifest reports/provenance/label_corrections.csv.gz --quarantine reports/provenance/quarantined_missing_reference_labels.csv --summary reports/provenance/label_correction_summary.json --output data/rebuilt_legacy.csv.gz
```

Perintah tersebut menolak input berbeda dan tidak mengubah file aslinya. Output berisi kolom historis lengkap; dataset ringkas yang siap dipakai sudah tersedia sebagai `data/corrected_urls.csv.gz`. Audit sumber penuh melalui `correct_labels.py` membutuhkan `--input`, `--reference`, `--notebook`, dan `--output` yang menunjuk file lokal yang dimaksud; default historis script tersebut tidak menjadi petunjuk lokasi file di komputer lain.

## 4. Suplemen modern PhreshPhish

Sumber: Dalton dkk. (2025), [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish), [paper arXiv:2507.10854](https://arxiv.org/abs/2507.10854). Revisi yang dipakai: **`eca603e0ecd4f698f8d4d226c088659e72681239`**. [Dataset card pada revisi tersebut](https://huggingface.co/datasets/phreshphish/phreshphish/blob/eca603e0ecd4f698f8d4d226c088659e72681239/README.md) mencantumkan CC BY 4.0 dan penggunaan untuk riset anti-phishing. Atribusi penulis dan sumber tersebut harus dipertahankan.

Kolektor mengambil **100.000 baris pertama dari split resmi TRAIN**, dengan urutan shard lalu baris yang tetap. Tidak ada pemilihan menurut skor model. Hanya kolom `sha256`, `url`, `label`, dan `date` dibaca melalui HTTP Range; kolom HTML tidak dipilih dan alamat target tidak dibuka. Hash berkas metadata mentah yang dipakai: `bdb8f8772d70a8f471dfd89dfbd94c05a7f25d71f84752233e6f72e926310a1d`.

Ada dua hasil filter yang berbeda dan keduanya dicatat:

- `fresh_train_recipe.json` adalah **audit kandidat kolektor yang lebih ketat**, menghasilkan 77.339 baris setelah semua domain validasi/uji lama juga ditandai terlindungi. Angka ini bukan jumlah suplemen final.
- `add_modern_support.py` mengintegrasikan **metadata mentah** dengan kebijakan domain lama mewarisi split lama dan domain baru dibagi berdasarkan kelompok. Setelah validasi, perlindungan domain, konflik label, dan deduplikasi tahap integrasi, **85.668** baris ditambahkan sebelum parser final: 64.390 latih, 11.705 validasi, 9.573 uji; kelas terdiri atas 38.634 phishing dan 47.034 sah. Lihat `reports/modern_support.json` dan manifestnya.

Seluruh domain probe eksternal serta delapan domain diagnostik yang sebelumnya dibahas dikeluarkan dari suplemen: `apple.com`, `binus.ac.id`, `github.com`, `google.com`, `tokopedia.com`, `wikipedia.org`, `youtube.com`, dan `zoom.us`. Ini perlindungan terhadap penambahan contoh diagnostik ke data pengembangan, bukan daftar putih saat inferensi; data historis pada domain tersebut tetap mengikuti asal dan split lamanya.

Untuk domain baru, StratifiedGroupKFold 20 fold dengan seed 42 menetapkan fold 0–2 sebagai validasi, 3–5 sebagai uji, sisanya latih. Domain lama mengikuti split yang sudah ada. Jadi rasio 70/15/15 merupakan sasaran pembagian kelompok, bukan jaminan jumlah baris persis.

## 5. Dataset setelah parser final

| Tahap | Baris |
|---|---:|
| Historis setelah karantina | 749.676 |
| Tambahan PhreshPhish saat integrasi | 85.668 |
| Input sebelum pembersihan final | 835.344 |
| URL invalid/format tidak didukung | −3.746 |
| Duplikasi kanonik | −104 |
| **Dataset fitur final** | **831.494** |
| Latih | 587.469 |
| Validasi | 123.762 |
| Uji internal | 120.263 |

Label final: 221.384 phishing, 610.110 sah. Audit preparasi mencatat **0 domain tumpang tindih** antar-split, 0 konflik label kanonik, dan 0 konflik domain lintas-split. Versi extractor dan perubahan cache tertulis di `reports/preparation.json`; uji parser, batch/inferensi, dan metadata model mendampingi artefak. `reports/input_coverage.json` adalah audit input historis 749.676 baris; gunakan `preparation.json` untuk denominator dataset gabungan final.

Data yang ditolak tetap dapat diaudit melalui `reports/invalid_rows.csv`. Penolakan mengikuti dukungan parser, bukan berdasarkan apakah prediksi benar. Karena gabungan historis telah pernah dilihat dalam iterasi sebelumnya, hasil uji internal tidak diperlakukan sebagai evaluasi eksternal yang sepenuhnya belum tersentuh.

## 6. Probe eksternal terpisah

Probe dibekukan sebelum prediksi: **5.000 baris pertama split resmi TEST PhreshPhish**, urutan shard/baris tetap. Setelah duplikasi, validitas URL, dan domain pengembangan tersisih, tersimpan **3.131 baris**: 1.705 sah dan 1.426 phishing. Hash: `0654b566cc1eb343974cf92be57d13e33443dd9b46eeb6e1c246b3630e979be0`.

Ini **sampel convenience**, bukan sampel acak representatif, keseluruhan test resmi, atau benchmark resmi dengan base rate yang ditentukan penerbit. `reports/provenance/external_probe_recipe.json` merekam keadaan saat koleksi sebelum prediksi. **Evaluasi final sudah dijalankan** dan tercatat di `reports/external_probe.json`: seluruh 3.131 baris dinilai, tanpa pengecualian tambahan dan dengan 0 domain tumpang tindih terhadap latih/validasi. Probe tidak menjadi input pelatihan atau pemilihan threshold; domainnya juga dikeluarkan dari suplemen modern.

Model yang dibekukan adalah **XGBoost_support3**, threshold **0,30**, extractor **3.0.2**. SHA-256 `models/selection.json` yang tercatat saat evaluasi adalah `2c1cefa15cc73f6d061ff288746e6870ee31a7bca5598e04849ace9df8921ea9`.

| Metrik final | Uji internal (120.263 URL) | Probe eksternal (3.131 URL) |
|---|---:|---:|
| Accuracy | 89,38% | 86,78% |
| Precision phishing | 80,30% | 84,99% |
| Recall phishing | 80,95% | 86,19% |
| F1 phishing | 80,62% | 85,58% |
| ROC-AUC | 0,9497 | 0,9393 |
| False positive rate | 7,46% | 12,73% |
| False negative rate | 19,05% | 13,81% |

Confusion matrix probe: 1.488 sah dikenali, 217 sah salah ditandai, 197 phishing terlewat, dan 1.229 phishing terdeteksi. Angka ini tidak membuktikan tercapainya target proposal 95% atau keamanan seluruh URL baru. Kasus diagnostik Zoom BINUS sintetis tetap menghasilkan skor phishing **80,65%** pada ambang 30%; kegagalan tersebut tercatat di `reports/diagnostic_urls.csv` dan tidak disembunyikan. URL sintetis itu bukan halaman langsung yang label keamanannya diverifikasi independen.

## 7. Reproduksi tanpa ketergantungan folder penulis

Reproduksi utama cukup memakai `data/development_urls.csv.gz` dan perintah dalam README; semua fitur dihitung ulang. Snapshot metadata TRAIN mentah dan probe yang benar-benar dipakai juga tersedia di `data/source_snapshots/`. Untuk koleksi metadata sumber secara opsional, gunakan environment `requirements-train.txt`. Script memakai katalog revisi tetap di `reports/provenance/phreshphish_repo.json`, menerima path melalui CLI, dan menulis ke folder baru:

```powershell
python fetch_external_probe.py --baseline data/corrected_urls.csv.gz --output-dir data/source_fetch/probe
python fetch_fresh_train.py --baseline data/corrected_urls.csv.gz --probe data/source_fetch/probe/phreshphish_external_probe.csv --output-dir data/source_fetch/train
```

Argumen `--catalog` dapat menunjuk katalog identik yang disalin ke tempat lain. `--current-features` opsional menambahkan domain terlindungi dan dapat mengubah jumlah baris yang lolos; jangan mengubah aturan atau probe yang dibekukan setelah hasil dilihat. Output koleksi ulang disimpan terpisah dari bukti asli, dan hash gzip dapat berbeda karena metadata kompresi meskipun isi tabel sama. Jaringan diperlukan untuk mengunduh metadata sumber, bukan saat menganalisis URL di aplikasi.

Untuk mengulang integrasi pada salinan proyek, arahkan script ke metadata mentah dan probe yang dibekukan, lalu jalankan preparasi/pelatihan dari README:

```powershell
python add_modern_support.py --sample data/source_snapshots/phreshphish_train_first100k_raw.csv.gz --probe data/source_snapshots/phreshphish_external_probe.csv
python evaluate_external.py --probe data/source_snapshots/phreshphish_external_probe.csv
```

Jalankan `evaluate_external.py` hanya sesudah model dan threshold ditetapkan. Pengambilan sumber dapat gagal jika server menolak permintaan range atau koneksi terputus; kolektor berhenti dengan error dan tidak menggantinya dengan data buatan. Snapshot data gabungan, sumber/revisi, manifest, hash, split, versi paket, parameter, dan metrik disertakan agar hasil dapat diperiksa tanpa mengandalkan nama folder pada komputer penulis.
