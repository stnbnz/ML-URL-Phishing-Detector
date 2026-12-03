"""
features.py — Ekstraksi fitur leksikal dari URL (offline, tanpa akses internet).





Setiap URL diubah menjadi vektor 22 angka untuk klasifikasi Random Forest.
"""

import math
import re
from collections import Counter
from urllib.parse import urlparse

# Peta nama brand -> daftar domain resminya.
# Dipakai untuk deteksi *brand impersonation* (peniruan merek).
BRANDS: dict[str, list[str]] = {
    # --- Global ---
    "facebook": ["facebook.com", "fb.com", "messenger.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "google": ["google.com", "google.co.id"],
    "gmail": ["gmail.com"],
    "youtube": ["youtube.com", "youtu.be"],
    "tiktok": ["tiktok.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com", "github.io"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com"],
    "outlook": ["outlook.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com"],
    "amazon": ["amazon.com"],
    "netflix": ["netflix.com"],
    "paypal": ["paypal.com"],
    "telegram": ["telegram.org", "t.me"],
    "spotify": ["spotify.com"],
    "discord": ["discord.com", "discord.gg"],
    "zoom": ["zoom.us"],
    "slack": ["slack.com"],
    "yahoo": ["yahoo.com"],
    "wikipedia": ["wikipedia.org", "wikimedia.org"],
    "stackoverflow": ["stackoverflow.com", "stackexchange.com"],
    # --- Indonesia ---
    "tokopedia": ["tokopedia.com"],
    "shopee": ["shopee.co.id", "shopee.com"],
    "lazada": ["lazada.co.id"],
    "bukalapak": ["bukalapak.com"],
    "blibli": ["blibli.com"],
    "traveloka": ["traveloka.com"],
    "tiket": ["tiket.com"],
    "gojek": ["gojek.com", "gopay.co.id"],
    "gopay": ["gopay.co.id", "gojek.com"],
    "dana": ["dana.id"],
    "ovo": ["ovo.id"],
    "linkaja": ["linkaja.id"],
    "klikbca": ["klikbca.com"],
    "bca": ["bca.co.id", "klikbca.com"],
    "mandiri": ["bankmandiri.co.id", "mandiri.co.id"],
    "bni": ["bni.co.id"],
    "bri": ["bri.co.id", "bri.id"],
}

# Set semua domain resmi (untuk lookup O(1))
ALL_OFFICIAL_DOMAINS: frozenset[str] = frozenset(
    d for domains in BRANDS.values() for d in domains
)

# Kata-kata yang sering muncul di URL phishing
SUSPICIOUS_WORDS: list[str] = [
    "login", "signin", "verify", "verifikasi", "secure", "account", "akun",
    "update", "confirm", "konfirmasi", "password", "wallet", "webscr",
    "hadiah", "undian", "promo", "bonus", "gratis", "free", "claim",
    "klaim", "suspend", "blokir", "limited", "unlock", "recovery", "support",
]

# TLD murah/gratis yang sering dipakai phishing
SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "site", "online",
    "icu", "buzz", "link", "live", "shop", "info", "work", "club",
})

# TLD dua tingkat (agar "shopee.co.id" terbaca sebagai satu domain utama)
_TWO_LEVEL_SUFFIXES: frozenset[str] = frozenset({
    "co.id", "ac.id", "go.id", "or.id", "sch.id", "web.id", "my.id",
    "net.id", "co.uk", "com.au", "co.jp", "com.sg", "com.my",
})

_IP_PATTERN: re.Pattern[str] = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

# Karakter spesial yang dihitung sebagai fitur
_SPECIAL_CHARS: str = "@?&=%~#$!*"

# Batas panjang brand untuk memilih strategi pencocokan
_SHORT_BRAND_MAX_LEN: int = 4

# Urutan 22 nama fitur yang dihasilkan extract_features()
FEATURE_NAMES: list[str] = [
    "url_length", "hostname_length", "path_length", "query_length",
    "num_dots", "num_hyphens", "num_underscores", "num_slashes",
    "num_digits", "digit_ratio", "num_special_chars",
    "has_at_symbol", "has_ip_address", "uses_https", "has_port",
    "num_subdomains", "suspicious_tld", "has_punycode",
    "suspicious_word_count", "hostname_entropy",
    "brand_in_host_unofficial", "brand_in_path_unofficial",
]


# ---------------------------------------------------------------------------
# Fungsi-fungsi Utilitas (Private)
# ---------------------------------------------------------------------------

def _shannon_entropy(text: str) -> float:
    """Hitung entropi Shannon — teks acak punya entropi tinggi."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    # Generator expression lebih hemat memori daripada list comprehension
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _parse_url(raw_url: str) -> tuple:
    """Normalisasi dan parse URL, tambahkan skema jika belum ada."""
    url = str(raw_url).strip()
    if "://" not in url:
        url = "http://" + url
    return url, urlparse(url)


def split_host(host: str) -> tuple[str, str, int]:
    """Pisahkan hostname menjadi (registered_domain, suffix, jumlah_subdomain)."""
    parts = host.split(".")

    # Cek TLD dua tingkat dulu (misal: co.id, com.au)
    if len(parts) >= 3:
        two_level = f"{parts[-2]}.{parts[-1]}"
        if two_level in _TWO_LEVEL_SUFFIXES:
            return ".".join(parts[-3:]), two_level, len(parts) - 3

    if len(parts) >= 2:
        return ".".join(parts[-2:]), parts[-1], len(parts) - 2

    return host, "", 0


def _normalize_leetspeak(text: str) -> set[str]:
    """Ubah leetspeak menjadi huruf biasa: 'faceb00k' -> 'facebook'."""
    lowered = text.lower()
    base = lowered.translate(str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s"}))
    # Angka '1' bisa berarti 'i' atau 'l', jadi hasilkan kedua varian
    return {base.replace("1", "i"), base.replace("1", "l")}


def _text_contains_brand(text: str, brand: str) -> bool:
    """Cek apakah teks mengandung nama brand (dengan normalisasi leetspeak)."""
    for variant in _normalize_leetspeak(text):
        if len(brand) <= _SHORT_BRAND_MAX_LEN:
            # Brand pendek (bca, bni) -> cocokkan per token agar tidak false positive
            if brand in re.split(r"[^a-z0-9]+", variant):
                return True
        elif brand in variant:
            return True
    return False


def _is_ip_address(host: str) -> bool:
    """Cek apakah hostname berupa alamat IP (misal: 203.0.113.45)."""
    return bool(_IP_PATTERN.match(host))


# ---------------------------------------------------------------------------
# Fungsi-fungsi Utama (Public)
# ---------------------------------------------------------------------------

def check_official_domain(url: str) -> tuple[bool, str]:
    """Cek apakah URL berasal dari domain resmi terverifikasi.

    Returns:
        (True, "NamaBrand") jika domain resmi, (False, "") jika bukan.
    """
    url_clean, parsed = _parse_url(url)
    if not url_clean:
        return False, ""

    netloc = parsed.netloc.lower()
    host = (parsed.hostname or "").lower()

    # Tolak jika mengandung trik phishing umum
    if not host or "@" in netloc or _is_ip_address(host) or "xn--" in host:
        return False, ""

    reg_domain, suffix, _ = split_host(host)

    # Cocokkan dengan daftar domain resmi
    for brand, official_domains in BRANDS.items():
        if reg_domain not in official_domains:
            continue
        # Pastikan tidak ada peniruan brand lain pada hostname
        has_other_brand = any(
            _text_contains_brand(host, other_brand)
            for other_brand in BRANDS
            if other_brand != brand and other_brand not in reg_domain
        )
        if not has_other_brand:
            return True, brand.capitalize()

    # Domain pemerintah (.go.id) dan akademik (.ac.id) Indonesia
    if suffix == "go.id" or host.endswith(".go.id"):
        return True, "Pemerintah RI (.go.id)"
    if suffix == "ac.id" or host.endswith(".ac.id"):
        return True, "Institusi Akademik (.ac.id)"

    return False, ""


def _detect_brand_impersonation(
    host: str,
    reg_domain: str,
    path: str,
    query: str,
    is_ip: bool,
) -> tuple[int, int]:
    """Deteksi apakah URL meniru merek terkenal di tempat yang salah.

    Returns:
        (brand_in_host, brand_in_path) — masing-masing 0 atau 1.
    """
    brand_in_host = 0
    brand_in_path = 0

    # Cek nama brand di hostname (tapi domain-nya bukan domain resmi brand tsb)
    if not is_ip:
        for brand, official_domains in BRANDS.items():
            if _text_contains_brand(host, brand) and reg_domain not in official_domains:
                brand_in_host = 1
                break

    # Cek nama brand di path/query (tapi domain-nya bukan domain resmi mana pun)
    if reg_domain not in ALL_OFFICIAL_DOMAINS:
        combined = f"{path}?{query}"
        for brand in BRANDS:
            if _text_contains_brand(combined, brand):
                brand_in_path = 1
                break

    return brand_in_host, brand_in_path


def _count_suspicious_words(url_lower: str, is_trusted: bool) -> int:
    """Hitung jumlah kata mencurigakan — di-skip jika domain resmi."""
    if is_trusted:
        return 0
    # sum() dengan generator lebih cepat daripada loop manual
    return sum(url_lower.count(word) for word in SUSPICIOUS_WORDS)


def extract_features(url: str) -> list:
    """Ubah satu URL menjadi vektor 22 angka sesuai urutan FEATURE_NAMES."""
    url_clean, parsed = _parse_url(url)

    netloc = parsed.netloc.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url_clean.lower()

    reg_domain, suffix, num_subdomains = split_host(host)
    is_ip = _is_ip_address(host)
    if is_ip:
        num_subdomains = 0

    digit_count = sum(ch.isdigit() for ch in url_clean)
    special_count = sum(url_clean.count(c) for c in _SPECIAL_CHARS)

    brand_in_host, brand_in_path = _detect_brand_impersonation(
        host, reg_domain, path, query, is_ip,
    )

    is_trusted = reg_domain in ALL_OFFICIAL_DOMAINS
    if not is_trusted:
        is_trusted, _ = check_official_domain(url_clean)

    return [
        len(url_clean),                                    # url_length
        len(host),                                         # hostname_length
        len(path),                                         # path_length
        len(query),                                        # query_length
        host.count("."),                                   # num_dots
        host.count("-"),                                   # num_hyphens
        url_clean.count("_"),                              # num_underscores
        path.count("/"),                                   # num_slashes
        digit_count,                                       # num_digits
        digit_count / max(len(url_clean), 1),              # digit_ratio
        special_count,                                     # num_special_chars
        int("@" in netloc),                                # has_at_symbol
        int(is_ip),                                        # has_ip_address
        int(parsed.scheme == "https"),                     # uses_https
        int(parsed.port is not None),                      # has_port
        num_subdomains,                                    # num_subdomains
        int(suffix.split(".")[-1] in SUSPICIOUS_TLDS),     # suspicious_tld
        int("xn--" in host),                               # has_punycode
        _count_suspicious_words(url_lower, is_trusted),    # suspicious_word_count
        _shannon_entropy(host),                            # hostname_entropy
        brand_in_host,                                     # brand_in_host_unofficial
        brand_in_path,                                     # brand_in_path_unofficial
    ]


# ---------------------------------------------------------------------------
# Demo: jalankan langsung untuk melihat fitur dari contoh URL phishing
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    contoh = "https://www.facebook.com.verify-akun.xyz/login.php?id=123"
    for nama, nilai in zip(FEATURE_NAMES, extract_features(contoh)):
        print(f"{nama:28s} {nilai}")
