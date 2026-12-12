"""
CyberShield AI - Phishing URL Detector
Features genuine Scikit-learn ML model prediction + Deep heuristic rule-based feature extraction.
"""

import os
import re
import math
import joblib
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAVED_MODELS_DIR = os.path.join(BASE_DIR, 'saved_models')
MODEL_PATH = os.path.join(SAVED_MODELS_DIR, 'url_model.joblib')

SUSPICIOUS_TLDS = {
    'xyz', 'top', 'club', 'work', 'click', 'fit', 'live', 'buzz',
    'icu', 'tk', 'ml', 'ga', 'cf', 'gq', 'cc', 'site', 'online',
    'bid', 'stream', 'trade', 'loan', 'racing', 'download', 'win'
}

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'update', 'banking',
    'netbanking', 'security', 'secure', 'account', 'unblock', 'password',
    'credential', 'wallet', 'confirm', 'kyc', 'pan', 'aadhaar', 'auth',
    'billing', 'checkpoint', 'refund', 'recharge', 'urgent', 'airdrop'
]

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'buff.ly',
    'ow.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy'
}

def calculate_entropy(text):
    """Calculates Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(text)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)

def is_ip_address(hostname):
    """Checks whether the hostname is an IPv4 or IPv6 address."""
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    ipv6_pattern = r'^[0-9a-fA-F:]+$'
    if re.match(ipv4_pattern, hostname):
        parts = hostname.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    if ':' in hostname and re.match(ipv6_pattern, hostname):
        return True
    return False

def extract_features(raw_url):
    """
    Extracts 20 numerical features from a given URL for Scikit-learn classifier.
    Returns: list of 20 float/int feature values, and a dict of parsed metadata.
    """
    url = raw_url.strip()
    if not url.startswith(('http://', 'https://')):
        # For parsing safety
        url = 'http://' + url

    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse('http://invalid-url')

    hostname = (parsed.hostname or '').lower()
    path = parsed.path or ''
    query = parsed.query or ''
    full_url = raw_url.strip()

    # Feature 1: URL Length
    url_len = len(full_url)
    # Feature 2: Domain Length
    domain_len = len(hostname)
    # Feature 3: HTTPS usage
    is_https = 1 if parsed.scheme == 'https' else 0
    # Feature 4: IP Address in Hostname
    has_ip = 1 if is_ip_address(hostname) else 0
    # Feature 5: Dot count
    nb_dots = full_url.count('.')
    # Feature 6: Hyphen count
    nb_hyphens = full_url.count('-')
    # Feature 7: At symbol count (@)
    nb_at = full_url.count('@')
    # Feature 8: Question mark count (?)
    nb_qm = full_url.count('?')
    # Feature 9: Ampersand count (&)
    nb_and = full_url.count('&')
    # Feature 10: Equal sign count (=)
    nb_equal = full_url.count('=')
    # Feature 11: Slash count (/)
    nb_slash = full_url.count('/')
    # Feature 12: Percent sign count (%)
    nb_percent = full_url.count('%')
    # Feature 13: Digits count
    nb_digits = sum(c.isdigit() for c in full_url)
    # Feature 14: Subdomain count
    domain_parts = [p for p in hostname.split('.') if p]
    nb_subdomains = max(0, len(domain_parts) - 2) if len(domain_parts) > 2 else 0
    # Feature 15: Suspicious TLD
    tld = domain_parts[-1] if domain_parts else ''
    has_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    # Feature 16: Suspicious Keywords in domain or path
    url_lower = full_url.lower()
    has_suspicious_keyword = 1 if any(kw in url_lower for kw in SUSPICIOUS_KEYWORDS) else 0
    # Feature 17: Shortener service
    has_shortener = 1 if any(sh in hostname for sh in URL_SHORTENERS) else 0
    # Feature 18: Non-standard Port
    has_port = 1 if (parsed.port and parsed.port not in [80, 443]) else 0
    # Feature 19: Shannon Entropy
    entropy = calculate_entropy(full_url)
    # Feature 20: Punycode usage (Homograph attack indicator)
    has_punycode = 1 if 'xn--' in hostname else 0

    feature_vector = [
        url_len, domain_len, is_https, has_ip, nb_dots, nb_hyphens,
        nb_at, nb_qm, nb_and, nb_equal, nb_slash, nb_percent, nb_digits,
        nb_subdomains, has_suspicious_tld, has_suspicious_keyword,
        has_shortener, has_port, entropy, has_punycode
    ]

    meta = {
        'url': raw_url,
        'hostname': hostname,
        'scheme': parsed.scheme or 'http',
        'path': path,
        'tld': tld,
        'features': {
            'url_length': url_len,
            'domain_length': domain_len,
            'is_https': bool(is_https),
            'has_ip': bool(has_ip),
            'nb_dots': nb_dots,
            'nb_hyphens': nb_hyphens,
            'nb_at': nb_at,
            'nb_subdomains': nb_subdomains,
            'has_suspicious_tld': bool(has_suspicious_tld),
            'has_suspicious_keyword': bool(has_suspicious_keyword),
            'has_shortener': bool(has_shortener),
            'has_port': bool(has_port),
            'entropy': entropy,
            'has_punycode': bool(has_punycode)
        }
    }

    return feature_vector, meta

class URLPhishingClassifier:
    """Manages the trained Scikit-learn model and hybrid heuristic risk assessment."""

    def __init__(self):
        self.model = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception as e:
                print(f"[CyberShield AI] Warning: Could not load URL ML model: {e}")
                self.model = None

    def analyze(self, raw_url):
        """
        Performs hybrid AI & heuristic analysis on a target URL.
        Never executes or opens the URL.
        """
        if not raw_url or not raw_url.strip():
            return {
                'error': 'Please provide a valid URL string to analyze.'
            }

        features, meta = extract_features(raw_url)
        indicators = []
        rule_penalty = 0

        # Heuristic Rule Checks
        f = meta['features']
        if not f['is_https']:
            indicators.append({
                'type': 'warning',
                'title': 'Unsecured Web Connection (HTTP)',
                'description': 'This website does not use a secure connection (HTTPS). Any information you enter could be intercepted or seen by strangers.'
            })
            rule_penalty += 20

        if f['has_ip']:
            indicators.append({
                'type': 'danger',
                'title': 'Direct IP Address Hostname',
                'description': f"This link uses numbers ({meta['hostname']}) instead of a real website name. Scammers often use raw numbers to hide fake or dangerous websites."
            })
            rule_penalty += 45

        if f['has_suspicious_tld']:
            indicators.append({
                'type': 'danger',
                'title': f"High-Risk Website Ending (.{meta['tld']})",
                'description': f"This website ends with .{meta['tld']}, which is very cheap to buy and is frequently used by scammers to create fake websites."
            })
            rule_penalty += 35

        if f['nb_subdomains'] >= 2:
            indicators.append({
                'type': 'warning',
                'title': 'Confusing Extra Names in Link',
                'description': f"Found {f['nb_subdomains']} extra subdomains. Scammers often place real bank or company names at the front to trick people into trusting fake links."
            })
            rule_penalty += 25

        if f['has_shortener']:
            indicators.append({
                'type': 'warning',
                'title': 'Shortened Web Link',
                'description': 'This link uses a shortening service that hides the real destination website. You cannot see where it actually leads until clicked.'
            })
            rule_penalty += 25

        if f['has_suspicious_keyword']:
            indicators.append({
                'type': 'danger',
                'title': 'Sensitive Banking or Login Words Found',
                'description': 'The web address contains sensitive words such as login, verify, banking, or kyc, which are often used in fake phishing links.'
            })
            rule_penalty += 25

        if f['nb_at'] > 0:
            indicators.append({
                'type': 'danger',
                'title': 'Misleading @ Symbol in Link',
                'description': 'Contains the "@" symbol. Web browsers ignore everything before this symbol and take you to a completely different website.'
            })
            rule_penalty += 40

        if f['url_length'] > 75:
            indicators.append({
                'type': 'info',
                'title': 'Unusually Long Web Link',
                'description': f"The link is {f['url_length']} characters long. Scammers often make links very long so the fake website name is pushed off your screen."
            })
            rule_penalty += 15

        if f['has_port']:
            indicators.append({
                'type': 'warning',
                'title': 'Unusual Port Number in Link',
                'description': 'This link connects through an unusual computer port instead of normal, standard website ports.'
            })
            rule_penalty += 20

        if f['entropy'] > 4.2:
            indicators.append({
                'type': 'info',
                'title': 'Random Jumbled Text Pattern',
                'description': 'The web link contains random strings of letters and numbers, which is typical of temporary phishing and scam links.'
            })
            rule_penalty += 15

        # Scikit-learn Model Prediction
        ml_prob = 0.0
        ml_confidence_label = "Model not loaded"
        if self.model:
            try:
                # Predict probability of class 1 (phishing)
                prob_array = self.model.predict_proba([features])[0]
                ml_prob = float(prob_array[1])  # Phishing probability
                ml_confidence_label = f"{round(ml_prob * 100, 1)}% Phishing Probability"
            except Exception as e:
                print(f"ML Prediction error: {e}")
                ml_prob = min(rule_penalty / 100.0, 1.0)
        else:
            ml_prob = min(rule_penalty / 100.0, 1.0)

        # Combined Transparent Risk Scoring Engine (0 to 100)
        # Weighting: 55% ML Model probability + 45% Rule heuristic penalty (capped at 100)
        heuristic_score = min(rule_penalty, 100)
        ml_score = ml_prob * 100.0

        combined_score = round(0.55 * ml_score + 0.45 * heuristic_score)
        combined_score = max(0, min(100, combined_score))

        # Risk Category classification
        if combined_score >= 70:
            risk_category = 'HIGH'
            badge_color = 'danger'
        elif combined_score >= 40:
            risk_category = 'MEDIUM'
            badge_color = 'warning'
        else:
            risk_category = 'LOW'
            badge_color = 'success'

        # If zero indicators were found, provide safe confirmation
        if not indicators and combined_score < 40:
            indicators.append({
                'type': 'success',
                'title': 'Normal Website Address Structure',
                'description': 'The website uses secure HTTPS, standard domain naming, and does not show any common scam patterns.'
            })

        # Safety Recommendations
        recommendations = []
        if risk_category == 'HIGH':
            recommendations.extend([
                "DO NOT open this link or type any passwords, usernames, or OTPs.",
                "DO NOT download or install any file or application from this page.",
                "If you got this link in a text message or chat, block and report the sender immediately.",
                "If you already entered your bank details, call your bank right now to freeze your card and account."
            ])
        elif risk_category == 'MEDIUM':
            recommendations.extend([
                "Be very careful before clicking or trusting this website.",
                "Search for the company's official website directly instead of using this link.",
                "Make sure the spelling of the website address matches the real company name.",
                "Never share verification codes (OTPs) on unfamiliar web pages."
            ])
        else:
            recommendations.extend([
                "This link looks like a normal, legitimate website address.",
                "Always check for the lock icon in your browser before entering personal information.",
                "Make sure the website address matches the company you intended to visit."
            ])

        return {
            'url': raw_url,
            'hostname': meta['hostname'],
            'scheme': meta['scheme'],
            'risk_score': combined_score,
            'risk_category': risk_category,
            'badge_color': badge_color,
            'ml_probability': round(ml_prob * 100, 1),
            'ml_confidence_label': ml_confidence_label,
            'heuristic_score': heuristic_score,
            'indicators': indicators,
            'recommendations': recommendations,
            'features': meta['features']
        }

# Global singleton instance
url_classifier = URLPhishingClassifier()
