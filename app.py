














import sys
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request

from src.features import (
    ALL_OFFICIAL_DOMAINS,
    check_official_domain,
    extract_features,
)


ROOT = Path(__file__).resolve().parent

MODEL_PATH = ROOT / "models" / "phishing_rf.joblib"
if not MODEL_PATH.exists():
    sys.exit("Model belum ada. Jalankan dulu:  python src/train.py")

_bundle = joblib.load(MODEL_PATH)
model = _bundle["model"]
feature_names: list[str] = _bundle["features"]

# Index kelas phishing (label = 1) di output predict_proba()
_PHISH_CLASS_IDX: int = list(model.classes_).index(1)

# Ambang batas probabilitas untuk dianggap phishing
PHISH_THRESHOLD: float = 0.5

# Batas panjang URL yang diterima API
MAX_URL_LENGTH: int = 2000

app = Flask(__name__)



# Aturan indikator: (nama_fitur, kondisi, pesan).
_INDICATOR_RULES: list[tuple[str, object, str]] = [
    ("brand_in_host_unofficial", lambda v: v, "Nama merek terkenal dipakai pada domain yang bukan domain resminya"),
    ("brand_in_path_unofficial", lambda v: v, "Nama merek muncul di URL pada domain yang tidak dikenal"),
    ("has_at_symbol", lambda v: v, "Mengandung simbol @ (bisa menyembunyikan tujuan sebenarnya)"),
    ("has_ip_address", lambda v: v, "Memakai alamat IP, bukan nama domain"),
    ("suspicious_tld", lambda v: v, "Ekstensi domain (TLD) sering dipakai situs berbahaya"),
    ("has_punycode", lambda v: v, "Memakai punycode (xn--), bisa meniru huruf domain lain"),
    ("suspicious_word_count", lambda v: v >= 2, "Banyak kata pancingan (login, verify, akun, hadiah, ...)"),
    ("num_hyphens", lambda v: v >= 2, "Banyak tanda hubung pada URL"),
    ("num_subdomains", lambda v: v >= 3, "Jumlah subdomain tidak wajar"),
    ("url_length", lambda v: v > 75, "URL sangat panjang"),
    ("uses_https", lambda v: not v, "Tidak memakai HTTPS"),
]


def build_indicators(features: dict) -> list[str]:
    """Kumpulkan daftar ciri mencurigakan berdasarkan nilai fitur URL."""
    return [
        message
        for key, condition, message in _INDICATOR_RULES
        if key in features and condition(features[key])
    ]


def _predict_phishing(url: str) -> dict:
    """Jalankan prediksi ML dan kembalikan dict hasil."""
    values = extract_features(url)
    x = pd.DataFrame([values], columns=feature_names)
    proba = float(model.predict_proba(x)[0][_PHISH_CLASS_IDX])
    return {
        "url": url,
        "is_phishing": proba >= PHISH_THRESHOLD,
        "probability": round(proba, 4),
        "indicators": build_indicators(dict(zip(feature_names, values))),
    }


def _make_safe_response(url: str, brand_name: str) -> dict:
    """Buat respons untuk URL yang terverifikasi sebagai domain resmi."""
    return {
        "url": url,
        "is_phishing": False,
        "probability": 0.0,
        "indicators": [
            f"Domain resmi terverifikasi ({brand_name}).",
            "Halaman seperti login, akun, atau transaksi pada domain resmi ini adalah sah dan aman.",
        ],
    }


@app.route("/")
def index() -> str:
    """Halaman utama."""
    return render_template("index.html")


@app.route("/api/predict", methods=["POST"])
def api_predict():
    """Endpoint API: terima URL, kembalikan skor phishing + indikator."""
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()

    if not url or len(url) > MAX_URL_LENGTH:
        return jsonify({"error": f"Masukkan URL (maksimal {MAX_URL_LENGTH} karakter)."}), 400

    # Langkah 1: Cek whitelist domain resmi
    is_official, brand_name = check_official_domain(url)
    if is_official:
        return jsonify(_make_safe_response(url, brand_name))

    # Langkah 2: Prediksi dengan model ML
    return jsonify(_predict_phishing(url))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
