"""Secret-detection patterns, per-pattern severity, and entropy gating.

Ported from the v5.x monolith. The severity tiers and entropy gate exist to
keep the false-positive rate down: the old code marked almost everything
Critical, which flooded reports. Distinctive formats (AWS/Stripe/GitHub) are
Critical; FP-prone generic patterns are gated on Shannon entropy.
"""

from __future__ import annotations

from math import log2
from urllib.parse import urlparse

JS_SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r'aws.{0,20}secret.{0,20}["\'][0-9a-zA-Z/+]{40}["\']',
    "OpenAI Key": r"sk-[a-zA-Z0-9]{20,}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "JWT Token": r"ey[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}",
    "Bearer Token": r"[Bb]earer\s+[A-Za-z0-9\-_\.]{20,}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Stripe Key": r"sk_live_[0-9a-zA-Z]{24,}",
    "SendGrid Key": r"SG\.[A-Za-z0-9\-_]{22,}",
    "Mailgun API Key": r"key-[0-9a-zA-Z]{32}",
    "Shopify Token": r"shpat_[a-fA-F0-9]{32}",
    "Twilio SID": r"AC[a-z0-9]{32}",
    "Firebase URL": r"https://[a-z0-9\-]+\.firebaseio\.com",
    "Cloudinary URL": r"cloudinary://[0-9a-zA-Z]+:[A-Za-z0-9\-_]+@[a-zA-Z0-9]+",
    "Generic API Key": r'["\']api[_-]?key["\']\s*[:=]\s*["\'][A-Za-z0-9\-_]{16,}["\']',
    "Generic Secret": r'["\']secret["\']\s*[:=]\s*["\'][A-Za-z0-9\-_]{16,}["\']',
    "Password in URL": r'https?://[a-zA-Z0-9_\-\.%]+:[^@/?#\s"\'`<>{}]{3,}@[a-zA-Z0-9_\-\.]+(?::\d+)?(?:/[^"\'`\s<>{}]*)?',
    "Hardcoded Password": r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{6,}["\']',
    "GitHub Fine-grained PAT": r"github_pat_[0-9A-Za-z_]{22,}",
    "GitLab PAT": r"glpat-[0-9A-Za-z_\-]{20,}",
    "npm Token": r"npm_[A-Za-z0-9]{36}",
    "PyPI Token": r"pypi-[A-Za-z0-9_\-]{16,}",
    "Anthropic API Key": r"sk-ant-[A-Za-z0-9_\-]{20,}",
    "OpenAI Project Key": r"sk-proj-[A-Za-z0-9_\-]{20,}",
    "Telegram Bot Token": r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b",
    "Discord Bot Token": r"[MNO][A-Za-z0-9_\-]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}",
    "Discord Webhook": r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
    "DigitalOcean Token": r"dop_v1_[a-f0-9]{64}",
    "HashiCorp Vault Token": r"\bhvs\.[A-Za-z0-9_\-]{24,}",
    "Square Access Token": r"sq0atp-[0-9A-Za-z_\-]{22}",
    "Postman API Key": r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}",
    "New Relic Key": r"NRAK-[A-Z0-9]{27}",
    "Datadog API Key": r"\bdd[ap]i_[a-f0-9]{32,}",
    "Google OAuth Refresh": r"1//[0-9A-Za-z_\-]{30,}",
    "Private Key Block": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
}

SECRET_SEVERITY = {
    "AWS Access Key": "Critical", "AWS Secret Key": "Critical",
    "Stripe Key": "Critical", "Shopify Token": "Critical",
    "GitHub Token": "Critical", "Slack Token": "Critical",
    "Slack Webhook": "Critical", "SendGrid Key": "Critical",
    "Twilio Token": "High", "Mailgun API Key": "High",
    "Cloudinary URL": "High", "Password in URL": "High",
    "Hardcoded Password": "High",
    "OpenAI Key": "Medium", "Google API Key": "Low", "Twilio SID": "Low",
    "Generic API Key": "Medium", "Generic Secret": "Medium",
    "Bearer Token": "Low", "Firebase URL": "Info", "JWT Token": "Info",
    "GitHub Fine-grained PAT": "Critical", "GitLab PAT": "Critical",
    "npm Token": "Critical", "PyPI Token": "Critical",
    "Anthropic API Key": "Critical", "OpenAI Project Key": "Critical",
    "Telegram Bot Token": "High", "Discord Bot Token": "High",
    "Discord Webhook": "High", "DigitalOcean Token": "Critical",
    "HashiCorp Vault Token": "Critical", "Square Access Token": "High",
    "Postman API Key": "High", "New Relic Key": "High",
    "Datadog API Key": "High", "Google OAuth Refresh": "High",
    "Private Key Block": "Critical",
}

# Patterns whose captured token must clear an entropy threshold to count.
ENTROPY_GATED = {"OpenAI Key", "Generic API Key", "Generic Secret",
                 "Bearer Token", "Google API Key"}
ENTROPY_THRESHOLD = 3.2  # bits/char

DUMMY_PASSWORDS = {
    "pass", "password", "secret", "admin", "root", "test", "demo", "guest",
    "bar", "baz", "123456", "changeme", "dummy", "xxx", "token", "null",
    "undefined", "placeholder",
}
DUMMY_USERS = {
    "user", "username", "login", "name", "admin", "root", "test", "demo",
    "guest", "foo", "git", "john", "alice", "email", "null", "undefined",
    "account",
}
DUMMY_HOSTS = {
    "localhost", "127.0.0.1", "0.0.0.0", "::1", "example.com", "example.org",
    "example.net", "test.com", "test.local", "domain.com", "sample.com",
    "your-domain.com", "yourdomain.com", "api.example", "db.example",
}
_DUMMY_HOST_SUBSTRINGS = ("example", "placeholder", "yoursite", "yourdomain",
                          "localhost", "127.0.0", "acme.test", "demo.test")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    freq = {c: s.count(c) for c in set(s)}
    return -sum((c / n) * log2(c / n) for c in freq.values())


def is_valid_secret_url(matched_url: str) -> bool:
    """Reject credential-in-URL matches that are placeholders / examples."""
    try:
        p = urlparse(matched_url)
    except Exception:
        return False
    user = (p.username or "").lower()
    passwd = (p.password or "").lower()
    host = (p.hostname or "").lower()
    if not host or host in DUMMY_HOSTS:
        return False
    if any(host.endswith("." + d) for d in DUMMY_HOSTS):
        return False
    if any(sub in host for sub in _DUMMY_HOST_SUBSTRINGS):
        return False
    parts = host.split(".")
    if len(parts) < 2 or len(parts[-1]) < 2 or parts[-1].isdigit():
        return False
    if not passwd or len(passwd) < 6 or passwd in DUMMY_PASSWORDS:
        return False
    bad = ["${", "{{", "<%", "<", ">", "%s", "%d", "todo", "replace",
           "changeme", "xxx", "your_", "insert_", "put_your", "password"]
    if any(m in passwd for m in bad):
        return False
    if user in DUMMY_USERS:
        return False
    return True


def mask_secret(token: str) -> str:
    """Mask the middle of a token so reports never leak live credentials."""
    token = token.strip().strip("'\"")
    if len(token) <= 10:
        return token[:2] + "***"
    return f"{token[:6]}…{token[-4:]} ({len(token)} chars)"
