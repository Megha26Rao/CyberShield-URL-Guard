"""
CyberShield - Heuristic URL Analysis Engine
Detects phishing indicators through pattern analysis without external APIs
"""

import re
from urllib.parse import urlparse, unquote
from collections import Counter

# Known safe domains (subset - extend as needed)
TRUSTED_DOMAINS = {
    "google.com", "google.co.uk", "google.de", "google.fr", "google.com.au",
    "youtube.com", "facebook.com", "amazon.com", "microsoft.com", "apple.com",
    "paypal.com", "netflix.com", "linkedin.com", "twitter.com", "x.com",
    "github.com", "stackoverflow.com", "wikipedia.org", "reddit.com",
    "instagram.com", "dropbox.com", "spotify.com", "cloudflare.com",
    "mozilla.org", "w3.org", "github.io", "medium.com", "wordpress.com",
}

# Typosquatting character substitutions
HOMOGLYPHS = {
    "a": ["а", "ɑ", "а", "ạ", "ǎ", "ă", "ȧ", "ą"],
    "b": ["d", "lb", "ib", "ʙ", "ḃ", "ḅ", "ḇ", "ƅ"],
    "c": ["ϲ", "с", "ƈ", "ċ", "ć", "ç", "č", "ĉ"],
    "d": ["b", "cl", "dl", "di", "ԁ", "ḋ", "ḍ", "ḏ", "ḑ", "ḓ"],
    "e": ["е", "ẹ", "é", "è", "ē", "ĕ", "ě", "ė", "ë", "ę"],
    "g": ["q", "ɢ", "ğ", "ɡ", "ġ", "ģ", "ǧ", "ǵ"],
    "h": ["lh", "ih", "һ", "ḣ", "ḥ", "ḧ", "ḩ", "ḫ", "ẖ"],
    "i": ["1", "l", "Ꭵ", "í", "ï", "ı", "ɩ", "ι", "ꙇ", "ǐ", "ĭ", "ị", "ỉ"],
    "j": ["ј", "ʝ", "ϳ", "ɉ"],
    "k": ["lk", "ik", "lc", "κ", "ⱪ", "ḳ", "ḵ", "ḷ", "ḹ", "ḻ"],
    "l": ["1", "i", "ɫ", "ł", "Ɩ", "ĺ", "ļ", "ḽ", "ḷ", "ḹ", "ḻ", "ḽ"],
    "m": ["n", "nn", "rn", "rr", "ṃ", "ᴍ", "ḿ", "ṁ", "ṃ"],
    "n": ["m", "r", "ń", "ṇ", "ṅ", "ń", "ñ", "ň", "ņ", "ṋ", "ṉ"],
    "o": ["0", "Ο", "ο", "О", "о", "Օ", "ȯ", "ọ", "ỏ", "ơ", "ó", "ö", "ӧ"],
    "p": ["ρ", "р", "ƿ", "Ϸ", "Þ", "ṗ", "ṕ", "ᵽ", "ṙ", "ᶉ", "ɼ", "ẛ"],
    "q": ["g", "զ", "ԛ", "գ", "ʠ", "ĸ", "ḳ", "ḵ"],
    "r": ["ʀ", "Г", "ᴚ", "ŕ", "ř", "ŗ", "ṙ", "ṛ", "ṝ", "ṟ"],
    "s": ["Ⴝ", "Ꮪ", "ʂ", "ś", "ṣ", "š", "ş", "ŝ", "ș"],
    "t": ["τ", "т", "ţ", "ŧ", "ṫ", "ṭ", "ṯ", "ṱ", "ẗ"],
    "u": ["μ", "υ", "Ս", "ն", "ú", "ù", "ü", "û", "ũ", "ū", "ų"],
    "v": ["ѵ", "ν", "ṿ", "ⱱ", "ᶌ"],
    "w": ["ω", "ԝ", "ẁ", "ẃ", "ẅ", "ẇ", "ẉ", "ẘ"],
    "x": ["х", "ҳ", "ẋ", "ẍ"],
    "y": ["ʏ", "γ", "ý", "ỳ", "ŷ", "ÿ", "ẏ", "ỵ", "ỷ", "ỹ", "ẙ"],
    "z": ["ʐ", "ż", "ž", "ẓ", "ẕ", "ⱬ"],
}

# Suspicious keywords in domains (phishing lure words)
PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "account", "secure", "update", "verify",
    "confirm", "banking", "bank", "paypal", "amazon", "microsoft", "apple",
    "support", "security", "password", "recover", "restore", "suspended",
    "locked", "unusual", "activity", "urgent", "immediate", "action",
]

# Legitimate brands - if domain pretends to be these but isn't, high risk
BRAND_DOMAINS = {
    "paypal", "amazon", "google", "microsoft", "apple", "netflix",
    "facebook", "instagram", "twitter", "linkedin", "dropbox",
}

# Suspicious TLDs often used in phishing
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work", ".click", ".link", ".pw"}


def _get_domain_parts(hostname):
    """Extract domain parts for analysis."""
    parts = hostname.lower().replace("www.", "").split(".")
    return parts


def _check_ip_address(hostname):
    """Detect if hostname is an IP address."""
    ipv4 = re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hostname)
    ipv6 = "[" in hostname and "]" in hostname
    return ipv4 or ipv6


def _check_excessive_subdomains(hostname):
    """Flag domains with many subdomains."""
    parts = hostname.split(".")
    return len(parts) > 4


def _check_suspicious_tld(hostname):
    """Check if TLD is commonly used in phishing."""
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            return True
    return False


def _check_homograph_similarity(domain, trusted):
    """Basic homograph/typosquatting check."""
    domain_clean = re.sub(r"[^\w.-]", "", domain.lower())
    trusted_clean = re.sub(r"[^\w.-]", "", trusted.lower())
    if len(domain_clean) != len(trusted_clean):
        return False
    diffs = sum(1 for a, b in zip(domain_clean, trusted_clean) if a != b)
    return diffs <= 2 and diffs > 0


def _check_brand_impersonation(hostname):
    """Detect if domain impersonates a known brand."""
    base = hostname.replace("www.", "").split(".")[0]
    for brand in BRAND_DOMAINS:
        if brand in base and base != brand:
            if not any(t in hostname for t in [f"{brand}.com", f"{brand}.org", f"{brand}.net"]):
                return brand


def _check_obfuscation(url):
    """Detect obfuscation techniques."""
    factors = []
    parsed = urlparse(url)

    # Long URL
    if len(url) > 200:
        factors.append("Unusually long URL can hide malicious redirects")

    # Many @ symbols or encoded characters
    if url.count("@") > 1 or "%00" in url or "&#" in url:
        factors.append("Obfuscation or encoding may hide true destination")

    # Hex encoding in path
    if re.search(r"%[0-9a-fA-F]{2}{3,}", url):
        factors.append("Heavily encoded URL is a common phishing tactic")

    return factors


def _check_credentials_in_url(url):
    """Warn if credentials might be in URL."""
    if "password=" in url.lower() or "passwd=" in url.lower():
        return True
    return False


def _check_suspicious_keywords(hostname):
    """Find phishing lure keywords in domain."""
    found = []
    lower = hostname.lower()
    for kw in PHISHING_KEYWORDS:
        if kw in lower:
            found.append(kw)
    return found


def _check_https_mismatch(url, page_url):
    """If page is HTTPS but link goes HTTP."""
    if not page_url:
        return False
    try:
        link_https = urlparse(url).scheme == "https"
        page_https = urlparse(page_url).scheme == "https"
        return page_https and not link_https
    except Exception:
        return False


def _check_similar_to_trusted(hostname):
    """Check for typosquatting against trusted domains."""
    for trusted in TRUSTED_DOMAINS:
        if _check_homograph_similarity(hostname, trusted):
            return trusted
    return None


def _compute_score(factors, level_weights):
    """Compute risk score 0-100."""
    base = 0
    for f in factors:
        base += level_weights.get(f, 10)
    return min(100, base)


def analyze_url_heuristic(url, page_url=""):
    """Run full heuristic analysis and return risk result."""
    factors = []
    level_weights = {}

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or parsed.netloc or ""
    except Exception:
        return {
            "url": url,
            "score": 80,
            "level": "danger",
            "factors": ["Invalid or unparseable URL"],
        }

    # IP address
    if _check_ip_address(hostname):
        factors.append("IP address used instead of domain name (common in phishing)")
        level_weights[factors[-1]] = 35

    # Excessive subdomains
    if _check_excessive_subdomains(hostname):
        factors.append("Excessive subdomains may indicate spoofing")
        level_weights[factors[-1]] = 15

    # Suspicious TLD
    if _check_suspicious_tld(hostname):
        factors.append("Domain uses TLD commonly associated with phishing")
        level_weights[factors[-1]] = 20

    # Brand impersonation
    brand = _check_brand_impersonation(hostname)
    if brand:
        factors.append(f"Domain may impersonate {brand}")
        level_weights[factors[-1]] = 40

    # Typosquatting
    similar = _check_similar_to_trusted(hostname)
    if similar:
        factors.append(f"Domain resembles trusted site ({similar})")
        level_weights[factors[-1]] = 45

    # Obfuscation
    obf = _check_obfuscation(url)
    factors.extend(obf)
    for o in obf:
        level_weights[o] = 15

    # Credentials in URL
    if _check_credentials_in_url(url):
        factors.append("Credentials may be exposed in URL")
        level_weights[factors[-1]] = 50

    # HTTPS downgrade
    if _check_https_mismatch(url, page_url):
        factors.append("Link uses HTTP on an HTTPS page (downgrade attack)")
        level_weights[factors[-1]] = 30

    # Phishing keywords
    keywords = _check_suspicious_keywords(hostname)
    if keywords:
        legit = hostname in TRUSTED_DOMAINS or any(
            t in hostname for t in ["paypal.com", "amazon.com", "google.com", "microsoft.com"]
        )
        if not legit:
            factors.append(f"Suspicious keywords in domain: {', '.join(keywords[:3])}")
            level_weights[factors[-1]] = 25

    # Known safe
    domain_key = hostname.replace("www.", "")
    if domain_key in TRUSTED_DOMAINS:
        factors = [f for f in factors if "resembles" not in f and "impersonate" not in f]
        if not factors:
            return {
                "url": url,
                "score": 5,
                "level": "safe",
                "factors": [],
            }

    score = _compute_score(factors, level_weights) if factors else 10

    if score >= 60:
        level = "danger"
    elif score >= 40:
        level = "warning"
    elif score >= 20:
        level = "caution"
    else:
        level = "safe"

    return {
        "url": url,
        "score": min(100, score),
        "level": level,
        "factors": factors,
    }
