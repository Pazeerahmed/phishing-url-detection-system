"""URL-only analysis. No links are fetched."""
import ipaddress
import re
from urllib.parse import urlsplit

FEATURES = ("url_length", "hostname_length", "path_length", "digit_count",
            "subdomain_count", "hyphen_count", "at_count", "query_length",
            "uses_https", "ip_hostname", "punycode", "suspicious_terms")
TERMS = ("login", "verify", "secure", "update", "account", "password",
         "wallet", "confirm", "signin", "bank")

def normalize_url(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a URL.")
    value = value.strip()
    if len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid URL length or characters.")
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urlsplit(value)
        host = parts.hostname
        _ = parts.port
    except ValueError as exc:
        raise ValueError("Invalid URL or port.") from exc
    if parts.scheme.lower() not in {"http", "https"} or not host:
        raise ValueError("Only HTTP/HTTPS URLs are supported.")
    if "." not in host and host != "localhost":
        raise ValueError("Invalid hostname.")
    if any(c.isspace() for c in host) or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", host):
        raise ValueError("Invalid hostname.")
    return value

def extract_features(value):
    url = normalize_url(value)
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    values = (
        len(url), len(host), len(parts.path), sum(c.isdigit() for c in url),
        max(0, len(host.split(".")) - 2) if not is_ip else 0,
        url.count("-"), url.count("@"), len(parts.query),
        int(parts.scheme.lower() == "https"), is_ip, int("xn--" in host),
        sum(term in url.lower() for term in TERMS)
    )
    return dict(zip(FEATURES, values))
