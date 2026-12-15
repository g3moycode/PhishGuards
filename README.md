# PhishGuard — demo Streamlit Community Cloud

Paket ini menjalankan model PhishGuard yang sudah dilatih. Semua empat tab aplikasi tersedia: Analisis URL, Perbandingan model, Audit pengujian, dan Metode & privasi. Kode pelatihan, data eksperimen, laporan lengkap, presentasi, dan instrumen uji pengguna tetap tersedia di paket PhishGuard AOL terpisah.

## 1. Upload ke GitHub

1. Extract All ZIP ini ke folder baru, lalu buka folder hasil ekstrak sampai terlihat `app.py`.
2. Buat repository GitHub milik sendiri, misalnya `phishguard-demo`. Untuk demo yang bisa dibuka umum, repository Public memberikan alur paling langsung. Repository Private juga didukung Streamlit dengan izin akses tambahan.
3. Pada GitHub pilih **Add file → Upload files**, atau **uploading an existing file** jika repository masih kosong.
4. Seret semua isi folder hasil ekstrak ke area upload, termasuk folder `.streamlit`, `models`, dan `reports`. Upload file hasil ekstrak, bukan ZIP-nya. Pastikan `app.py` dan `requirements.txt` terlihat langsung di halaman utama repository.
5. Simpan perubahan ke branch `main` dengan tombol commit yang ditampilkan GitHub. Jika nama branch berbeda, gunakan nama branch itu ketika deploy.

## 2. Deploy ke Streamlit

1. Buka https://share.streamlit.io/ lalu masuk/daftar dan hubungkan akun GitHub yang memiliki repository tadi.
2. Pilih **Create app → Yup, I have an app.**
3. Isi Repository dengan repository sendiri, Branch `main`, dan Main file path `app.py`.
4. App URL boleh dibiarkan otomatis atau diganti dengan nama yang masih tersedia.
5. Buka **Advanced settings**, pilih **Python 3.12**, dan biarkan **Secrets kosong**. Aplikasi ini tidak memerlukan API key. Klik **Save**.
6. Klik **Deploy**, tunggu pemasangan dependensi selesai, lalu buka URL `*.streamlit.app` yang benar-benar diberikan platform.
7. Coba satu URL, periksa empat tab, lalu buka link dari perangkat lain. Kalau aplikasi dibuat private, atur sharing atau undang penguji sesuai kebutuhan. Jangan mencantumkan link contoh sebagai link demo yang sudah aktif.

Jika gagal, buka **Manage app → Logs** dan periksa error pertama. `ModuleNotFoundError` biasanya berarti requirements tidak lengkap/berada di lokasi yang salah; `FileNotFoundError` pada model berarti file di folder models belum ikut di-upload. Jangan menjalankan training untuk memperbaiki masalah file yang belum ter-upload.

## Isi yang harus ikut

| Lokasi | File |
| --- | --- |
| Root | app.py, engine.py, ui_helpers.py, encoding.py, url_features.py, styles.css, requirements.txt |
| .streamlit | config.toml |
| models | selection.json, encoding.json, xgboost_support3.ubj |
| reports | evaluation.json, model_comparison.csv, external_probe.json, subgroup_metrics.csv, tld_errors.csv, cross_validation.csv, diagnostic_urls.csv |

File README, DATA_SOURCES, DEPLOYMENT_CHECK, dan DEPLOYMENT_MANIFEST menyertakan petunjuk, atribusi, serta catatan pemeriksaan. Semua folder data training dan model pembanding besar tidak diperlukan untuk menjalankan demo; tab perbandingan menampilkan hasil evaluasi tersimpan. Dokumen DATA_SOURCES mengacu pada berkas provenance di paket lengkap AOL, bukan menjanjikan bahwa arsip penelitian itu ikut dalam paket demo.

## Penyesuaian untuk hosting

- Server tidak dikunci ke alamat loopback laptop, dan berjalan headless.
- Dependensi menggunakan varian CPU resmi XGBoost pada versi 3.4.1 yang sama. Tidak ada pelatihan ulang.
- URL pengguna dikirim ke server aplikasi; teks privasi menyebut lokasi pemrosesan ini. Model tidak mengunduh halaman target dan tidak menghubungi API model AI eksternal. Riwayat hanya berada dalam memori sesi server.
- Model aktif, encoding, ambang 0.30, dan hasil evaluasi sama dengan paket AOL. Deployment tidak mengubah akurasi atau skor model. Skor bukan kepastian keamanan URL.
- Paket ini disiapkan dan diperiksa sebelum upload. Aplikasi baru menjadi demo online setelah deployment di akun pemilik berhasil; lihat DEPLOYMENT_CHECK.json untuk pemeriksaan yang benar-benar dilakukan.

## Rujukan pengaturan

- Streamlit deploy: https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy
- Dependensi: https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies
- Menghubungkan GitHub: https://docs.streamlit.io/deploy/streamlit-community-cloud/get-started/connect-your-github-account
- Upload file: https://docs.github.com/en/repositories/working-with-files/managing-files/adding-a-file-to-a-repository
- XGBoost CPU: https://xgboost.readthedocs.io/en/stable/install.html#minimal-installation-cpu-only

Atribusi data: lihat DATA_SOURCES.md. PhishGuard adalah proyek Artificial Intelligence Kelompok 15.
