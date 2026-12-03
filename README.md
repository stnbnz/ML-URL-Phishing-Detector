# 🛡️ ML URL Phishing Detector

Aplikasi web berbasis **Machine Learning (Random Forest)** dengan pendekatan **Hybrid (Whitelist Domain Resmi + Analisis Leksikal)** untuk mendeteksi apakah sebuah URL tergolong **Aman (`0` / Legitimate)** atau **Berbahaya (`1` / Phishing)**.

Seluruh proses deteksi berjalan **100% offline** tanpa perlu mengakses atau membuka tautan yang diperiksa, sehingga aman dari risiko paparan situs berbahaya.

---

## ✨ Fitur Utama

- **Deteksi Offline Instan:** Menganalisis struktur teks URL tanpa melakukan *request* ke situs tujuan.
- **22 Fitur Leksikal URL:** Mengukur panjang URL, jumlah subdomain, entropi Shannon hostname, keberadaan IP address, simbol `@`, punycode (`xn--`), TLD mencurigakan, kata pancingan, hingga deteksi *leetspeak* peniruan merek (misal `faceb00k`, `paypa1`).
- **Whitelist Domain Resmi:** Memverifikasi domain resmi populer (global & Indonesia, serta `.go.id` / `.ac.id`) agar halaman sah seperti `/login` tidak terkena *false positive*.
- **Antarmuka Web & REST API:** Dilengkapi web Flask modern (`templates/index.html`) dan endpoint `POST /api/predict` yang mengembalikan skor probabilitas beserta daftar indikator kecurigaan.

---

## 🚀 Cara Menjalankan

### 1. Clone Repositori & Pasang Dependensi
```bash
git clone https://github.com/stnbnz/ML-URL-Phishing-Detector.git
cd ML-URL-Phishing-Detector
pip install -r requirements.txt
```

### 2. Jalankan Aplikasi Web
Model terlatih sudah tersedia di `models/phishing_rf.joblib`, sehingga web dapat langsung dijalankan:
```bash
python app.py
```
Buka browser dan akses **[http://127.0.0.1:5000](http://127.0.0.1:5000)**.

---

## 🔌 API Endpoint

### `POST /api/predict`

**Request (JSON):**
```json
{
  "url": "http://faceb00k-login.xyz/verify.php"
}
```

**Response (JSON):**
```json
{
  "url": "http://faceb00k-login.xyz/verify.php",
  "is_phishing": true,
  "probability": 1.0,
  "indicators": [
    "Nama merek terkenal dipakai pada domain yang bukan domain resminya",
    "Ekstensi domain (TLD) sering dipakai situs berbahaya",
    "Banyak kata pancingan (login, verify, akun, hadiah, ...)",
    "Tidak memakai HTTPS"
  ]
}
```

---

## 📁 Struktur Proyek

```text
ML-URL-Phishing-Detector/
├── app.py                              # Server Flask & endpoint API /api/predict
├── features.py                         # Forwarder modul src.features dari root
├── requirements.txt                    # Daftar library Python
├── README.md                           # Dokumentasi proyek
├── data/
│   └── url_dataset.csv                 # Dataset 10.000 URL (0 = legitimate, 1 = phishing)
├── models/
│   └── phishing_rf.joblib              # Model Random Forest terlatih
├── reports/
│   ├── confusion_matrix.png            # Visualisasi confusion matrix hasil uji
│   └── feature_importance.png          # Visualisasi fitur paling berpengaruh
├── src/
│   ├── __init__.py
│   ├── features.py                     # Ekstraksi 22 fitur leksikal & cek domain resmi
│   └── train.py                        # Pipeline training & evaluasi Random Forest
├── templates/
│   └── index.html                      # Tampilan antarmuka web (HTML/CSS/JS)
└── tests/
    └── test_template_script_bindings.py # Unit test konsistensi ID elemen HTML & JS
```

---

## 🧠 Cara Kerja Sistem

```text
[ Input URL ] ──▶ [ Cek Whitelist Resmi ] ──(Ya)──▶ [ Aman (0.0%) ]
                          │
                       (Tidak)
                          ▼
              [ Ekstraksi 22 Fitur Leksikal ] ──▶ [ Random Forest ] ──▶ [ Skor & Indikator ]
```

1. **Verifikasi Domain Resmi (`check_official_domain`)**: Memastikan domain resmi (seperti `facebook.com`, `google.com`, `tokopedia.com`, `.go.id`, `.ac.id`) yang bebas dari manipulasi `@`, IP address, atau punycode langsung dinyatakan aman.
2. **Ekstraksi 22 Fitur (`extract_features`)**: Mengubah URL menjadi vektor 22 nilai numerik meliputi panjang komponen URL, rasio digit, entropi Shannon, status HTTPS, jumlah subdomain, TLD mencurigakan, kata pancingan, serta peniruan merek di host maupun path.
3. **Klasifikasi Random Forest**: Model dengan 150 pohon keputusan menghitung probabilitas kelas phishing (`1`). Jika probabilitas $\ge 0.5$, URL diklasifikasikan sebagai **Phishing**.

---

## 🔄 Melatih Ulang Model & Evaluasi

Untuk melatih ulang model dari dataset CSV di folder `data/`:

```bash
python src/train.py              # sampling seimbang (default maks. 20.000 URL)
python src/train.py --full       # gunakan seluruh baris dataset
python src/train.py --limit 5000 # atur batas jumlah sampel
```

### Hasil Evaluasi pada `data/url_dataset.csv`
Dataset terdiri dari **10.000 URL** (5.000 Legitimate `0`, 5.000 Phishing `1`) dengan pembagian 80% latih / 20% uji (*stratified*):

| Metrik | Skor |
| :--- | :---: |
| **Accuracy** | **99.45%** |
| **Precision** | **99.80%** |
| **Recall** | **99.10%** |
| **F1-Score** | **99.45%** |

Grafik hasil evaluasi tersimpan di `reports/confusion_matrix.png` dan `reports/feature_importance.png`.

---

## 🧪 Pengujian

Jalankan unit test untuk memverifikasi binding elemen HTML dan JavaScript pada template:

```bash
python -m unittest discover -s tests
```

---

## 📌 Catatan & Keterbatasan

- Deteksi berfokus pada **fitur leksikal URL** (teks tautan), sehingga tidak memeriksa umur domain (WHOIS), status sertifikat SSL secara *real-time*, maupun konten HTML halaman tujuan.
- Untuk penggunaan produksi berskala luas, disarankan mengombinasikan analisis leksikal ini dengan pengecekan reputasi domain atau *threat intelligence feed* eksternal.
