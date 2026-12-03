"""
train.py — Latih model Random Forest untuk deteksi URL phishing.

Jalankan dari folder utama proyek:
    python src/train.py              # sampling otomatis (default: 20.000 URL)
    python src/train.py --full       # gunakan seluruh data
    python src/train.py --limit 5000 # batasi jumlah sampel
"""

import argparse
import sys
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")  # agar bisa jalan tanpa display (headless)
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

try:
    from src.features import FEATURE_NAMES, extract_features
except ImportError:
    from features import FEATURE_NAMES, extract_features


# ---------------------------------------------------------------------------
# Konstanta Path & Konfigurasi
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "phishing_rf.joblib"
REPORT_DIR = ROOT / "reports"

RANDOM_STATE = 42
TEST_SIZE = 0.2
N_ESTIMATORS = 150

# Nama-nama kolom yang mungkin dipakai di berbagai dataset
_CANDIDATE_URL_COLS = ["url", "URL", "domain", "Domain", "link", "Link", "address"]
_CANDIDATE_LABEL_COLS = ["label", "Label", "ClassLabel", "class", "target", "result"]

# Urutan prioritas file dataset
_CANDIDATE_DATA_FILES = [
    "url_dataset.csv",
    "urlset.csv",
    "dataset_url.csv",
]

# Label mapping
LABEL_LEGITIMATE = 0
LABEL_PHISHING = 1


# ---------------------------------------------------------------------------
# Fungsi-fungsi Utilitas
# ---------------------------------------------------------------------------

def _find_data_file() -> Path:
    """Cari file CSV dataset di folder data/ berdasarkan urutan prioritas."""
    for name in _CANDIDATE_DATA_FILES:
        path = ROOT / "data" / name
        if path.exists():
            return path

    # Fallback: ambil CSV pertama yang ditemukan
    csv_files = list((ROOT / "data").glob("*.csv"))
    if csv_files:
        return csv_files[0]

    raise FileNotFoundError("Tidak ditemukan file CSV di dalam folder data/")


def _detect_column(df: pd.DataFrame, candidates: list[str], fallback: str) -> str:
    """Deteksi nama kolom dari daftar kandidat, fallback ke kolom pertama/terakhir."""
    for col in candidates:
        if col in df.columns:
            return col
    return fallback


def _load_dataset(data_file: Path) -> tuple[pd.DataFrame, str, str]:
    """Baca CSV, deteksi kolom URL & label, bersihkan data.

    Returns:
        (dataframe_bersih, nama_kolom_url, nama_kolom_label)
    """
    try:
        df = pd.read_csv(data_file, encoding="utf-8", on_bad_lines="skip", low_memory=False)
    except UnicodeDecodeError:
        df = pd.read_csv(data_file, encoding="latin-1", on_bad_lines="skip", low_memory=False)

    url_col = _detect_column(df, _CANDIDATE_URL_COLS, fallback=df.columns[0])
    label_col = _detect_column(df, _CANDIDATE_LABEL_COLS, fallback=df.columns[-1])

    # Bersihkan: hanya simpan baris dengan label 0 atau 1
    df[label_col] = pd.to_numeric(df[label_col], errors="coerce")
    df = df.dropna(subset=[url_col, label_col])
    df[label_col] = df[label_col].astype(int)
    df = df[df[label_col].isin([LABEL_LEGITIMATE, LABEL_PHISHING])]
    df = df.drop_duplicates(subset=url_col)

    return df, url_col, label_col


def _balanced_sample(
    df: pd.DataFrame,
    label_col: str,
    max_total: int,
) -> pd.DataFrame:
    """Ambil sampel seimbang (jumlah sama per kelas) untuk efisiensi training."""
    n_per_class = max_total // 2
    df_legit = df[df[label_col] == LABEL_LEGITIMATE]
    df_phish = df[df[label_col] == LABEL_PHISHING]
    n_sample = min(n_per_class, len(df_legit), len(df_phish))

    sampled = pd.concat([
        df_legit.sample(n=n_sample, random_state=RANDOM_STATE),
        df_phish.sample(n=n_sample, random_state=RANDOM_STATE),
    ])
    # Acak ulang urutan baris
    return sampled.sample(frac=1, random_state=RANDOM_STATE)


def _extract_all_features(urls: pd.Series) -> pd.DataFrame:
    """Ekstrak 22 fitur leksikal dari setiap URL."""
    # List comprehension lebih cepat daripada apply() untuk fungsi Python murni
    return pd.DataFrame(
        [extract_features(u) for u in urls],
        columns=FEATURE_NAMES,
    )


def _save_confusion_matrix(y_true, y_pred, path: Path) -> None:
    """Simpan grafik confusion matrix ke file PNG."""
    cm = confusion_matrix(y_true, y_pred)
    disp = ConfusionMatrixDisplay(cm, display_labels=["Legitimate (0)", "Phishing (1)"])
    fig, ax = plt.subplots(figsize=(5, 4))
    disp.plot(ax=ax, cmap="Blues", colorbar=False)
    ax.set_title("Confusion Matrix (0=Legitimate, 1=Phishing)")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def _save_feature_importance(importances: pd.Series, path: Path) -> None:
    """Simpan grafik feature importance ke file PNG."""
    sorted_imp = importances.sort_values()
    fig, ax = plt.subplots(figsize=(7, 6))
    sorted_imp.plot(kind="barh", ax=ax, color="#3b82f6")
    ax.set_title("Feature Importance (Random Forest)")
    ax.set_xlabel("Importance")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def _print_evaluation(y_true, y_pred) -> None:
    """Cetak metrik evaluasi model ke stdout."""
    print("=== HASIL EVALUASI DATA UJI ===")
    print(f"Accuracy : {accuracy_score(y_true, y_pred):.4f}")
    print(f"Precision: {precision_score(y_true, y_pred, pos_label=LABEL_PHISHING):.4f}")
    print(f"Recall   : {recall_score(y_true, y_pred, pos_label=LABEL_PHISHING):.4f}")
    print(f"F1-score : {f1_score(y_true, y_pred, pos_label=LABEL_PHISHING):.4f}\n")
    print(classification_report(y_true, y_pred, target_names=["Legitimate (0)", "Phishing (1)"]))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    """Entry point: muat data, latih model, evaluasi, simpan."""
    parser = argparse.ArgumentParser(description="Latih model Random Forest deteksi URL phishing")
    parser.add_argument("--full", action="store_true", help="Gunakan seluruh data (tanpa sampling)")
    parser.add_argument("--limit", type=int, default=20000, help="Batas jumlah sampel (default: 20000)")
    args = parser.parse_args()

    # 1. Muat dataset ---------------------------------------------------------
    data_file = _find_data_file()
    print(f"Membaca dataset dari: {data_file}")

    df, url_col, label_col = _load_dataset(data_file)

    print(f"Kolom URL          : '{url_col}'")
    print(f"Kolom Label        : '{label_col}' (0 = Legitimate, 1 = Phishing)")
    print("Distribusi Label:")
    label_counts = df[label_col].value_counts().rename({
        LABEL_LEGITIMATE: "0 (Legitimate / Aman)",
        LABEL_PHISHING: "1 (Phishing / Bahaya)",
    })
    print(label_counts.to_string(), "\n")

    # 2. Sampling (opsional) --------------------------------------------------
    if not args.full and len(df) > args.limit:
        df = _balanced_sample(df, label_col, args.limit)
        n_half = len(df) // 2
        print(f"Menggunakan {len(df)} sampel seimbang ({n_half} Legitimate, {n_half} Phishing).")
        print("Gunakan flag --full jika ingin melatih pada seluruh data.\n")

    # 3. Ekstraksi fitur ------------------------------------------------------
    print("Mengekstrak 22 fitur leksikal dari URL...")
    X = _extract_all_features(df[url_col])
    y = df[label_col].astype(int)

    # 4. Bagi data latih (80%) dan uji (20%) ----------------------------------
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE,
    )

    # 5. Latih Random Forest --------------------------------------------------
    print("Melatih model Random Forest...")
    model = RandomForestClassifier(
        n_estimators=N_ESTIMATORS,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,  # gunakan semua core CPU
        random_state=RANDOM_STATE,
    )
    model.fit(X_train, y_train)

    # 6. Evaluasi -------------------------------------------------------------
    y_pred = model.predict(X_test)
    _print_evaluation(y_test, y_pred)

    # 7. Simpan grafik --------------------------------------------------------
    REPORT_DIR.mkdir(exist_ok=True)
    _save_confusion_matrix(y_test, y_pred, REPORT_DIR / "confusion_matrix.png")

    importance = pd.Series(model.feature_importances_, index=FEATURE_NAMES)
    _save_feature_importance(importance, REPORT_DIR / "feature_importance.png")

    print("10 Fitur Terpenting:")
    print(importance.sort_values(ascending=False).head(10).round(4).to_string(), "\n")

    # 8. Simpan model ---------------------------------------------------------
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES}, MODEL_PATH)
    print(f"Model tersimpan   : {MODEL_PATH}")
    print(f"Grafik tersimpan  : {REPORT_DIR}")


if __name__ == "__main__":
    main()
