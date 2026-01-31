"""
CyberShield - Awareness Mapping & Educational Content
Maps risk factors to user-friendly educational tooltips
"""

AWARENESS_MAP = {
    "IP address used instead of domain name (common in phishing)": (
        "Legitimate companies use domain names, not IP addresses. "
        "Phishers use IPs to avoid domain registration and make URLs harder to verify."
    ),
    "Excessive subdomains may indicate spoofing": (
        "Real sites rarely use many subdomains in their login URLs. "
        "Example: login.paypal.secure.check.now.example.com is suspicious."
    ),
    "Domain uses TLD commonly associated with phishing": (
        "Free TLDs like .tk, .xyz, .top are often used for scams. "
        "Always verify the full domain matches the official site."
    ),
    "Domain may impersonate": (
        "Scammers create lookalike domains (e.g., paypa1.com, amaz0n.net). "
        "Check the address bar carefully before entering any credentials."
    ),
    "Domain resembles trusted site": (
        "Typosquatting uses similar-looking characters or spellings. "
        "Type the URL manually or use bookmarks for important sites."
    ),
    "Unusually long URL can hide malicious redirects": (
        "Long URLs can hide the real destination in parameters. "
        "Hover to see the full link, or use a URL expander to check redirects."
    ),
    "Obfuscation or encoding may hide true destination": (
        "Encoded characters can disguise the real URL. "
        "Never trust a link that looks intentionally obfuscated."
    ),
    "Heavily encoded URL is a common phishing tactic": (
        "Phishers encode URLs to bypass filters and hide the destination. "
        "Decode before clicking, or avoid the link entirely."
    ),
    "Credentials may be exposed in URL": (
        "Passwords in URLs can be logged by browsers, proxies, and referrers. "
        "Never share links that contain credentials."
    ),
    "Link uses HTTP on an HTTPS page (downgrade attack)": (
        "HTTP is unencrypted. If a secure page links to HTTP, it could be a trap. "
        "Legitimate sites use HTTPS for all sensitive pages."
    ),
    "Suspicious keywords in domain": (
        "Words like 'login', 'secure', 'verify' in the domain are common phishing lures. "
        "Real brands don't typically put these in their main domain."
    ),
}

DEFAULT_EDUCATION = (
    "When unsure, verify the URL through official channels: search for the company, "
    "or type the domain yourself. Never enter credentials from an emailed or messaged link."
)


def get_educational_content(analysis_result):
    """Map risk factors to educational tooltips."""
    factors = analysis_result.get("factors", [])
    level = analysis_result.get("level", "caution")

    if level == "safe":
        return "This link appears low-risk. Still verify the destination before entering sensitive data."

    if not factors:
        return DEFAULT_EDUCATION

    # Match first factor to educational content
    for factor in factors:
        for key, education in AWARENESS_MAP.items():
            if key in factor or factor.startswith(key):
                return education
        if "impersonate" in factor.lower():
            return AWARENESS_MAP["Domain may impersonate"]
        if "resembles" in factor.lower():
            return AWARENESS_MAP["Domain resembles trusted site"]
        if "Suspicious keywords" in factor:
            return AWARENESS_MAP["Suspicious keywords in domain"]

    return DEFAULT_EDUCATION
