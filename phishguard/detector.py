"""Offline URL classification, with optional locally trained model."""
from pathlib import Path
from .features import FEATURES, extract_features, normalize_url

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishing_model.joblib"

def heuristic(f):
    """Uncalibrated educational score; not phishing probability."""
    score = (22 * f["ip_hostname"] + 16 * f["punycode"]
             + min(24, 8 * f["suspicious_terms"])
             + min(18, 6 * f["subdomain_count"])
             + min(12, 3 * f["hyphen_count"])
             + 14 * (not f["uses_https"])
             + (10 if f["url_length"] > 100 else 0)
             + (8 if f["at_count"] else 0))
    return min(100, int(score))

def analyze(url):
    url = normalize_url(url)
    f = extract_features(url)
    risk, method = heuristic(f), "heuristic"
    if MODEL_PATH.exists():
        import joblib
        try:
            model = joblib.load(MODEL_PATH)  # Only load trusted, locally trained models!
            probabilities = model.predict_proba([[f[k] for k in FEATURES]])[0]
            risk = round(float(probabilities[list(model.classes_).index(1)]) * 100)
            method = "machine_learning"
        except (OSError, ValueError, KeyError, IndexError, AttributeError):
            pass
    reasons = []
    if f["ip_hostname"]:
        reasons.append("IP address used instead of domain")
    if f["punycode"]:
        reasons.append("Punycode domain detected")
    if f["suspicious_terms"]:
        reasons.append("Contains terms often found in phishing URLs")
    if not f["uses_https"]:
        reasons.append("No HTTPS")
    if f["subdomain_count"] > 2:
        reasons.append("Many subdomains")
    if f["url_length"] > 100:
        reasons.append("Unusually long URL")
    return {
        "url": url, "risk_score": risk,
        "classification": "Suspicious" if risk >= 50 else "Lower risk",
        "method": method, "reasons": reasons,
        "disclaimer": "Educational URL-text estimate only. This cannot certify a website as safe."
    }
