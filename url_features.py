"""One offline URL parser and feature extractor used by training and the app.

No DNS, HTTP request, reputation list, or hard-coded trusted domain is used.
The Public Suffix List snapshot is bundled with tldextract. HTTPS and leading
www are deliberately excluded from model features: some historical corpora
omit the scheme or systematically prepend www. The original host is retained
for display, grouping, and validation; this does not claim host equivalence.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from functools import lru_cache
from ipaddress import ip_address
import math
import re
from urllib.parse import urlsplit, urlunsplit

import tldextract

EXTRACTOR_VERSION = "3.0.2"
_suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_WORD = re.compile(r"[a-zA-Z]+")
_HOST_LABEL = re.compile(r"^[a-z0-9_-]+$", re.I)
_SECURITY_WORDS = re.compile(r"(?:log[ -]?in|sign[ -]?in|verif|password|credential|account|secure|wallet|confirm|update)", re.I)
_EMBEDDED_URL = re.compile(r"https?(?:://|%3[aA]%2[fF]%2[fF])", re.I)


@dataclass(frozen=True)
class ParsedURL:
    normalized_url: str
    hostname: str
    registrable_domain: str
    tld: str
    domain_label: str
    subdomain: str
    path: str
    query: str
    fragment: str
    username: str | None
    port: int | None
    uses_https: int
    protocol_known: bool
    is_ip: bool


@lru_cache(maxsize=50000)
def _domain_parts(host: str):
    parts = _suffix(host)
    return (parts.top_domain_under_public_suffix or host,
            parts.suffix or "unknown", parts.domain or host, parts.subdomain)


def parse_url(value: str, *, allow_schemeless: bool = True) -> ParsedURL:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Masukkan URL yang ingin diperiksa.")
    value = value.strip()
    if len(value) > 16384:
        raise ValueError("URL terlalu panjang. Batas input aplikasi adalah 16.384 karakter.")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("URL mengandung spasi atau karakter kontrol. Gunakan URL lengkap yang disalin dari browser.")
    if "\\" in value:
        raise ValueError("Gunakan garis miring / pada URL, bukan backslash.")
    known = bool(_SCHEME.match(value))
    if known:
        candidate = value
    elif allow_schemeless:
        # Reject explicit unsupported URI schemes while allowing host:port.
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value) and not re.match(r"^[^/:]+:\d+(?:/|$)", value):
            raise ValueError("Hanya URL HTTP atau HTTPS yang didukung.")
        candidate = "http:" + value if value.startswith("//") else "http://" + value
    else:
        raise ValueError("Masukkan URL lengkap yang diawali http:// atau https://.")
    try:
        p = urlsplit(candidate)
        if p.scheme.lower() not in {"http", "https"} or not p.hostname:
            raise ValueError("Hanya URL HTTP atau HTTPS dengan hostname yang valid yang didukung.")
        port = p.port  # invalid/non-numeric/out-of-range ports raise ValueError
        if p.hostname.endswith(".."):
            raise ValueError("Hostname memiliki lebih dari satu titik penutup.")
        raw_host = p.hostname.removesuffix(".").lower()
        try:
            ip_address(raw_host)
            host, is_ip = raw_host, True
        except ValueError:
            is_ip = False
            host = raw_host.encode("idna").decode("ascii").lower()
            if len(host) > 253 or "." not in host:
                raise ValueError("Hostname harus berupa domain lengkap atau alamat IP yang valid.")
            labels = host.split(".")
            if any(not x or len(x) > 63 or not _HOST_LABEL.fullmatch(x) or x[0] == "-" or x[-1] == "-" for x in labels):
                raise ValueError("Format hostname tidak valid.")
        domain, suffix, label, subdomain = _domain_parts(host) if not is_ip else (host, "ip", host, "")
        host_netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            host_netloc += f":{port}"
        if "@" in p.netloc:
            host_netloc = p.netloc.rsplit("@", 1)[0] + "@" + host_netloc
        normalized = urlunsplit((p.scheme.lower(), host_netloc, p.path, p.query, p.fragment))
        return ParsedURL(normalized, host, domain, suffix, label, subdomain,
                         p.path, p.query, p.fragment, p.username, port,
                         int(p.scheme.lower() == "https") if known else -1,
                         known, is_ip)
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"URL tidak dapat dianalisis: {exc}") from None


def entropy(text: str) -> float:
    n = len(text)
    return -sum((v/n) * math.log2(v/n) for v in Counter(text).values()) if n else 0.0


def _ratios(text: str):
    n = max(len(text), 1)
    return (sum(c.isdigit() for c in text)/n,
            sum(not c.isalnum() for c in text)/n)


def extract_features(value: str | ParsedURL) -> dict:
    p = value if isinstance(value, ParsedURL) else parse_url(value)
    # The corpus almost never supplies fragments for legitimate URLs. Exclude
    # fragment contents consistently in training and serving to avoid treating
    # this collection artifact as evidence. The parser retains the full input
    # for display. Client-side actions driven by location.hash are out of scope.
    p = replace(p, fragment="")
    # Empty root and '/' have the same HTTP request target. Canonicalize only
    # this root-path representation, not non-root path case or percent escapes.
    if p.path == "/":
        p = replace(p, path="")
    if (p.uses_https == 1 and p.port == 443) or (p.uses_https == 0 and p.port == 80):
        p = replace(p, port=None)
    # Representation normalization, never a change to the user-facing URL.
    host = p.hostname[4:] if p.hostname.startswith("www.") else p.hostname
    sub = p.subdomain[4:] if p.subdomain.startswith("www.") else ("" if p.subdomain == "www" else p.subdomain)
    authority = host
    if p.port is not None:
        authority += ":" + str(p.port)
    if p.username is not None:
        authority = urlsplit(p.normalized_url).netloc.rsplit("@", 1)[0] + "@" + authority
    text = authority + p.path + ("?" + p.query if p.query else "")
    h_digit, h_special = _ratios(host)
    pa_digit, pa_special = _ratios(p.path)
    q_digit, q_special = _ratios(p.query)
    u_digit, u_special = _ratios(text)
    words = _WORD.findall(text.lower())
    path_words = _WORD.findall(p.path.lower())
    domain_words = _WORD.findall(p.domain_label.lower())
    segments = [s for s in p.path.split("/") if s]
    host_labels = host.split(".")
    return {
        "url_length": len(text), "url_digit_ratio": u_digit,
        "url_special_ratio": u_special, "url_entropy": entropy(text),
        "hostname_length": len(host), "hostname_is_ip": int(p.is_ip),
        "hostname_digit_ratio": h_digit, "hostname_special_ratio": h_special,
        "hostname_entropy": entropy(host), "hostname_hyphens": host.count("-"),
        "hostname_dots": host.count("."), "hostname_underscores": host.count("_"),
        "hostname_longest_label": max(map(len,host_labels), default=0),
        "domain_length": len(p.domain_label), "domain_entropy": entropy(p.domain_label),
        "domain_digits": sum(c.isdigit() for c in p.domain_label),
        "domain_hyphens": p.domain_label.count("-"),
        "subdomain_count": len(sub.split(".")) if sub else 0,
        "subdomain_length": len(sub), "tld_length": len(p.tld),
        "tld": p.tld, "punycode": int("xn--" in p.hostname),
        "has_userinfo": int(p.username is not None), "explicit_port": int(p.port is not None),
        "nonstandard_port": int(p.port is not None and p.port not in (80,443)),
        "at_count": text.count("@"), "percent_count": text.count("%"),
        "path_length": len(p.path), "path_depth": len(segments),
        "path_digit_ratio": pa_digit, "path_special_ratio": pa_special,
        "path_entropy": entropy(p.path), "path_hyphens": p.path.count("-"),
        "path_dots": p.path.count("."), "path_underscores": p.path.count("_"),
        "path_longest_segment": max(map(len,segments), default=0),
        "path_longest_word": max(map(len,path_words), default=0),
        "query_length": len(p.query), "query_params": len(p.query.split("&")) if p.query else 0,
        "query_digit_ratio": q_digit, "query_special_ratio": q_special,
        "query_entropy": entropy(p.query), "query_equals": p.query.count("="),
        "query_percent": p.query.count("%"),
        "security_word_count": len(_SECURITY_WORDS.findall(text)),
        "embedded_url_count": len(_EMBEDDED_URL.findall(p.path + "?" + p.query)),
        "word_count": len(words), "longest_word": max(map(len,words), default=0),
        "domain_repeated": max(0,text.lower().count(p.registrable_domain.lower())-1) if not p.is_ip else 0,
        "script_extension": int(bool(re.search(r"\.(?:php|aspx?|html?|jsp)$",p.path,re.I))),
        "binary_extension": int(bool(re.search(r"\.(?:exe|dll|apk|msi|scr|zip|rar)$",p.path,re.I))),
        "path_uppercase_ratio": sum(c.isupper() for c in p.path)/max(len(p.path),1),
        "query_uppercase_ratio": sum(c.isupper() for c in p.query)/max(len(p.query),1),
        "hostname_vowel_ratio": sum(c in "aeiou" for c in host)/max(len(host),1),
    }


FEATURE_LABELS = {
    "url_length": "Panjang teks URL", "url_digit_ratio": "Proporsi angka pada URL",
    "url_special_ratio": "Proporsi simbol pada URL", "url_entropy": "Keragaman karakter URL",
    "hostname_length": "Panjang hostname", "hostname_is_ip": "Host berupa alamat IP",
    "hostname_digit_ratio": "Proporsi angka pada hostname", "hostname_entropy": "Keragaman karakter hostname",
    "hostname_hyphens": "Tanda hubung pada hostname", "hostname_dots": "Titik pada hostname",
    "hostname_special_ratio": "Proporsi simbol pada hostname", "hostname_underscores": "Garis bawah pada hostname",
    "hostname_longest_label": "Bagian hostname terpanjang", "domain_length": "Panjang nama domain",
    "domain_entropy": "Keragaman karakter domain", "domain_digits": "Angka pada nama domain",
    "domain_hyphens": "Tanda hubung pada nama domain", "subdomain_count": "Jumlah subdomain",
    "subdomain_length": "Panjang subdomain", "tld_length": "Panjang akhiran domain",
    "punycode": "Domain dengan representasi IDN", "has_userinfo": "Informasi pengguna sebelum @",
    "explicit_port": "Port tertulis dalam URL", "nonstandard_port": "Port selain 80 atau 443",
    "at_count": "Jumlah simbol @", "percent_count": "Jumlah simbol persen",
    "path_length": "Panjang path", "path_depth": "Jumlah bagian path",
    "path_digit_ratio": "Proporsi angka pada path", "path_special_ratio": "Proporsi simbol pada path",
    "path_entropy": "Keragaman karakter path", "path_hyphens": "Tanda hubung pada path",
    "path_dots": "Titik pada path", "path_underscores": "Garis bawah pada path",
    "path_longest_segment": "Bagian path terpanjang", "path_longest_word": "Kata terpanjang pada path",
    "query_length": "Panjang parameter URL", "query_params": "Jumlah parameter URL",
    "query_digit_ratio": "Proporsi angka pada parameter", "query_special_ratio": "Proporsi simbol pada parameter",
    "query_entropy": "Keragaman karakter parameter", "query_equals": "Tanda sama dengan pada parameter",
    "query_percent": "Encoding persen pada parameter",
    "security_word_count": "Kata terkait akses atau verifikasi", "embedded_url_count": "URL lain di dalam URL",
    "word_count": "Jumlah potongan kata", "longest_word": "Potongan kata terpanjang",
    "domain_repeated": "Pengulangan domain dalam URL", "script_extension": "Ekstensi halaman skrip",
    "binary_extension": "Ekstensi berkas unduhan", "path_uppercase_ratio": "Huruf kapital pada path",
    "query_uppercase_ratio": "Huruf kapital pada parameter", "hostname_vowel_ratio": "Proporsi vokal pada hostname",
}
