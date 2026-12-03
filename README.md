# 🎬 Naskah Presentasi Video — Phishing URL Detector (Durasi ±10 Menit)

Gunakan naskah ini untuk merekam video presentasi dan penjelasan kode berdurasi **±10 menit** (kecepatan bicara santai sekitar 130 kata/menit).  
Setiap segmen dilengkapi **arahan klik file & nomor baris** di editor (VS Code) agar penonton mudah mengikuti alur penjelasan Anda.

---

### Segmen 1: Pembukaan, Masalah, & Gambaran Umum (00:00 – 01:15)

> 👉 **Arahkan Layar:** Tampilkan **Explorer (daftar folder & file proyek)** di sebelah kiri VS Code.

**Naskah:**
> "Halo semuanya! Pada video kali ini, kita akan membahas secara lengkap cara kerja dan kode dari sistem **Phishing URL Detector** menggunakan Machine Learning **Random Forest** dengan Python dan Flask.
>
> Kenapa sistem ini dibuat? Serangan phishing sering kali menyamar menggunakan tautan yang sangat mirip dengan situs asli—misalnya mengganti huruf `o` menjadi angka `0` seperti `faceb00k-login.xyz`, atau menyembunyikan domain asli di balik subdomain panjang. Jika pengguna mengklik tautan itu secara langsung, akun mereka bisa langsung dicuri.
>
> Di sistem ini, kita membangun pendeteksi URL phishing yang bekerja **100% offline**. Artinya, sistem tidak perlu membuka atau melakukan *request* ke website target yang berisiko. Cukup dari teks URL-nya saja, sistem memverifikasi domain resmi terlebih dahulu, lalu mengekstrak **22 fitur leksikal** dan memprediksi apakah tautan tersebut aman (`0`) atau phishing (`1`)."

> 👉 **Arahkan Layar:** Klik **`requirements.txt`** (baris 1–6), lalu klik **`data/url_dataset.csv`** (tunjukkan baris 1–10).

**Naskah:**
> "Untuk library yang dipakai, kita bisa lihat di `requirements.txt`: kita menggunakan **pandas** dan **numpy** untuk olah data, **scikit-learn** untuk algoritma Random Forest, **matplotlib** untuk grafik evaluasi, **joblib** untuk menyimpan model, dan **Flask** sebagai web server-nya.
>
> Lalu di `data/url_dataset.csv`, kita punya dataset berisi **10.000 URL** yang seimbang—5.000 tautan aman dengan label `0`, dan 5.000 tautan phishing dengan label `1`."

---

### Segmen 2: Live Demo Aplikasi Web (01:15 – 02:30)

> 👉 **Arahkan Layar:** Buka **Terminal** di VS Code, ketik `python app.py` lalu tekan Enter. Setelah server berjalan di `http://127.0.0.1:5000`, pindah ke **Browser**.

**Naskah:**
> "Sebelum membedah kodenya, mari kita lihat dulu hasil jadinya. Kita jalankan `python app.py`, lalu buka `http://127.0.0.1:5000` di browser.
>
> Di sini tampilannya sederhana dan bersih. Mari kita uji pertama dengan tautan resmi: klik tombol contoh **`facebook.com`** (`https://www.facebook.com/login`). Hasilnya langsung keluar: **Kemungkinan AMAN**, skor phishing **0%**, dengan keterangan bahwa domain terverifikasi resmi milik Facebook—jadi halaman login di domain asli tidak dianggap berbahaya.
>
> Sekarang kita uji tautan phishing. Klik contoh **`faceb00k-login.xyz`** dan **`instagram.com.verify-akun.top`**. Lihat perubahannya: statusnya langsung merah **Terdeteksi PHISHING**, skornya tinggi, dan di bagian bawah muncul daftar alasan mencurigakannya—mulai dari peniruan merek, penggunaan TLD berisiko, kata pancingan, hingga tidak memakai HTTPS.
>
> Nah, bagaimana sistem bisa melakukan semua ini di balik layar? Mari kita bedah kodenya satu per satu!"

---

### Segmen 3: Bedah `src/features.py` — Ekstraksi 22 Fitur & Whitelist (02:30 – 05:15)

> 👉 **Arahkan Layar:** Klik file **`src/features.py`**. Scroll ke **baris 18–68 (`BRANDS` & `ALL_OFFICIAL_DOMAINS`)**.

**Naskah:**
> "Kita mulai dari otak pemrosesan URL-nya, yaitu file `src/features.py`.
>
> Pertama di baris 18, kita mendefinisikan dictionary **`BRANDS`** yang memetakan nama merek populer—seperti Facebook, Google, Tokopedia, Shopee, hingga bank seperti BCA dan BRI—ke daftar domain resminya. Di baris 66, semua domain resmi tersebut dikumpulkan ke dalam `frozenset` bernama **`ALL_OFFICIAL_DOMAINS`** supaya proses pengecekan berjalan sangat cepat dalam waktu $O(1)$."

> 👉 **Arahkan Layar:** Scroll ke **baris 71–107 (`SUSPICIOUS_WORDS`, `SUSPICIOUS_TLDS`, `FEATURE_NAMES`)**.

**Naskah:**
> "Di baris 71 sampai 88, kita menyimpan daftar kata pancingan di **`SUSPICIOUS_WORDS`** seperti `login`, `verify`, `hadiah`, `klaim`, serta ekstensi domain murah yang sering disalahgunakan di **`SUSPICIOUS_TLDS`** seperti `.xyz`, `.top`, `.tk`, `.click`.
>
> Lalu di baris 99, **`FEATURE_NAMES`** mendefinisikan urutan tepat **22 fitur** yang nantinya menjadi input bagi model Random Forest."

> 👉 **Arahkan Layar:** Scroll ke **baris 114–165 (`_shannon_entropy`, `split_host`, `_normalize_leetspeak`, `_text_contains_brand`)**.

**Naskah:**
> "Mari lihat fungsi pembantunya. Di baris 114 ada **`_shannon_entropy`**, yang menghitung tingkat keacakan karakter pada hostname. Situs phishing yang dibuat otomatis biasanya punya nama domain acak dengan nilai entropi tinggi.
>
> Di baris 132 ada **`split_host`**, yang memisahkan domain utama, suffix TLD—termasuk TLD dua tingkat seperti `.co.id` atau `.go.id`—serta menghitung jumlah subdomain.
>
> Yang menarik ada di baris 148, fungsi **`_normalize_leetspeak`** dan **`_text_contains_brand`**. Penipu sering memakai trik *leetspeak*—mengganti huruf `o` jadi `0`, atau `i`/`l` jadi `1`, contohnya `faceb00k` atau `paypa1`. Fungsi ini menormalkan angka tersebut kembali menjadi huruf sebelum mencocokkan nama merek, sehingga trik peniruan langsung ketahuan."

> 👉 **Arahkan Layar:** Scroll ke **baris 177–215 (`check_official_domain`)**, lalu ke **baris 259–308 (`extract_features`)**.

**Naskah:**
> "Di baris 177, fungsi **`check_official_domain`** berperan sebagai filter keamanan awal. Pertama, ia langsung menolak URL jika ada simbol `@`, alamat IP langsung, atau punycode `xn--`. Jika lolos, ia mengecek apakah domain utamanya ada di daftar `BRANDS`, atau berakhiran `.go.id` dan `.ac.id`. Ini memastikan domain pemerintah, kampus, dan situs resmi tetap aman meskipun path-nya bertuliskan `/login`.
>
> Terakhir di baris 259, fungsi utama **`extract_features`** menggabungkan semuanya—menghitung panjang URL, panjang path, jumlah titik, tanda hubung, rasio angka, status HTTPS, peniruan merek di host maupun path (`_detect_brand_impersonation`), dan mengembalikan **22 angka** dalam satu list."

---

### Segmen 4: Bedah `src/train.py` — Pelatihan & Evaluasi Model (05:15 – 07:30)

> 👉 **Arahkan Layar:** Klik file **`src/train.py`**. Tunjukkan **baris 42–63 (Konstanta)** dan **baris 70–114 (`_find_data_file` & `_load_dataset`)**.

**Naskah:**
> "Sekarang kita lihat bagaimana 22 fitur tadi dipakai untuk melatih model di file `src/train.py`.
>
> Di baris 42 hingga 63 kita atur konfigurasinya: `RANDOM_STATE = 42` agar hasil konsisten, `TEST_SIZE = 0.2` yang berarti 80% data untuk latihan dan 20% untuk pengujian, serta `N_ESTIMATORS = 150` pohon keputusan untuk Random Forest.
>
> Di baris 70 dan 93, fungsi **`_find_data_file`** dan **`_load_dataset`** membaca file `data/url_dataset.csv`, otomatis mendeteksi kolom URL dan label, membuang data kosong atau duplikat, serta memastikan label hanya berisi `0` (Legitimate) dan `1` (Phishing)."

> 👉 **Arahkan Layar:** Scroll ke **baris 183–252 (`main`)**, sorot baris 213–236 dan baris 248–250.

**Naskah:**
> "Masuk ke fungsi **`main`** di baris 183. Jika dataset sangat besar, fungsi `_balanced_sample` bisa mengambil sampel seimbang agar training cepat, atau pakai flag `--full` untuk semua data.
>
> Di baris 214, **`_extract_all_features`** mengubah seluruh 10.000 URL menjadi tabel berisi 22 fitur menggunakan *list comprehension* yang cepat. Setelah dibagi 80:20 secara *stratified* di baris 218, kita melatih **`RandomForestClassifier`** di baris 224 dengan `n_jobs=-1` agar memanfaatkan semua core CPU.
>
> Setelah model dilatih, kita evaluasi di baris 235 dan menyimpan modelnya ke `models/phishing_rf.joblib` menggunakan `joblib.dump`."

> 👉 **Arahkan Layar:** Jalankan `python src/train.py` di terminal (atau tunjukkan outputnya), lalu klik **`reports/confusion_matrix.png`** dan **`reports/feature_importance.png`**.

**Naskah:**
> "Mari kita lihat hasil evaluasinya di folder `reports/`. Pada `confusion_matrix.png`, dari 2.000 data uji (1.000 aman dan 1.000 phishing), model mencapai akurasi sekitar **99,45%** dengan kesalahan prediksi yang sangat minim.
>
> Dan di `feature_importance.png`, kita bisa melihat fitur mana yang paling berpengaruh bagi Random Forest dalam mengambil keputusan—seperti panjang URL (`url_length`), jumlah tanda hubung (`num_hyphens`), entropi hostname (`hostname_entropy`), jumlah angka (`num_digits`), dan TLD mencurigakan (`suspicious_tld`)."

---

### Segmen 5: Bedah `app.py` & `templates/index.html` — Backend & Web UI (07:30 – 09:20)

> 👉 **Arahkan Layar:** Klik file **`app.py`**. Tunjukkan **baris 26–45 (Inisialisasi model & konstanta)**.

**Naskah:**
> "Sekarang bagaimana model `.joblib` tadi disajikan ke web? Kita buka `app.py`.
>
> Di baris 32, file `models/phishing_rf.joblib` dimuat **satu kali saja** saat server pertama kali menyala, sehingga setiap permintaan cek URL dari user bisa diproses dalam hitungan milidetik tanpa perlu melatih ulang. Di baris 37, kita ambil indeks kelas `1` (phishing) dari `model.classes_` dan menetapkan ambang batas `PHISH_THRESHOLD = 0.5`."

> 👉 **Arahkan Layar:** Scroll ke **baris 54–101 (`_INDICATOR_RULES`, `build_indicators`, `_predict_phishing`, `_make_safe_response`)**, lalu scroll ke **baris 108–129 (`index` & `api_predict`)**.

**Naskah:**
> "Di baris 54 ada **`_INDICATOR_RULES`**. Ini adalah aturan berbasis data yang menerjemahkan angka fitur menjadi kalimat penjelasan bagi manusia—misalnya jika `url_length > 75`, sistem menampilkan pesan *'URL sangat panjang'*.
>
> Lalu inti alur web ada di endpoint `POST /api/predict` pada baris 114:
> 1. Validasi URL: pastikan tidak kosong dan maksimal 2000 karakter.
> 2. **Langkah 1 (baris 124)**: panggil `check_official_domain(url)`. Jika domain resmi, langsung kembalikan respons aman `0.0` tanpa membebani model ML.
> 3. **Langkah 2 (baris 129)**: jika bukan domain whitelist, panggil `_predict_phishing(url)` yang mengekstrak 22 fitur, menghitung probabilitas Random Forest, dan mengembalikan JSON ke browser."

> 👉 **Arahkan Layar:** Klik **`templates/index.html`**, scroll ke **baris 64–87 (HTML form & card hasil)**, lalu **baris 96–146 (JavaScript `check()` & `render()`)**.

**Naskah:**
> "Terakhir di sisi tampilan, file `templates/index.html` berisi form input URL dan chip contoh di baris 64–77. Saat tombol **Periksa** diklik, fungsi JavaScript **`check()`** di baris 96 mengirim URL ke `/api/predict` menggunakan `fetch` dengan metode `POST`. Begitu JSON respons kembali, fungsi **`render()`** di baris 117 menampilkan badge hijau atau merah, menganimasikan progress bar skor phishing, serta mencetak daftar indikatornya."

---

### Segmen 6: Penutup & Keterbatasan (09:20 – 10:00)

> 👉 **Arahkan Layar:** Kembali ke **Browser** (tampilan web aplikasi).

**Naskah:**
> "Sebagai penutup, sistem deteksi URL phishing ini menunjukkan bagaimana kombinasi **aturan whitelist domain resmi** dan **Machine Learning Random Forest** pada 22 fitur leksikal mampu mendeteksi tautan berbahaya secara cepat dan 100% offline.
>
> Tentu masih ada ruang pengembangan ke depannya—misalnya menambahkan pengecekan umur domain lewat WHOIS, validasi sertifikat SSL secara *real-time*, atau menguji algoritma lain seperti XGBoost.
>
> Itu dia penjelasan lengkap sistem dan kodenya. Terima kasih sudah menonton, semoga bermanfaat untuk belajar maupun proyek kalian!"
