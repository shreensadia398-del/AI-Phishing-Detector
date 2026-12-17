
import re
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "signin",
    "free", "bonus", "wallet", "support"
]


def extract_features(url):

    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    # Check whether domain is an IP address
    try:
        ipaddress.ip_address(domain)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # Count subdomains
    domain_parts = domain.split(".")
    subdomains = max(0, len(domain_parts) - 2)

    # Check suspicious keywords
    lower_url = url.lower()
    suspicious_count = sum(
        1 for word in SUSPICIOUS_KEYWORDS
        if word in lower_url
    )

    # Extract 22 numerical features in fixed order
    features = [
        len(url),
        url.count("."),
        url.count("-"),
        url.count("@"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),
        int(parsed.scheme == "https"),
        len(domain),
        sum(char.isdigit() for char in url),
        has_ip,
        subdomains,
        len(path),
        len(query),
        suspicious_count,
        url.count("/"),
        url.count(":"),
        url.count("_"),
        url.count("~"),
        int("//" in (path + "?" + query)),
        int("www." in domain.lower())
    ]

    return features
