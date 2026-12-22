import re
from pathlib import Path
from typing import Dict, Optional

from joblib import load
from sklearn.pipeline import Pipeline

MODEL_PATH = Path(__file__).parent / 'model' / 'threat_classifier.joblib'


def _load_pipeline() -> Optional[Pipeline]:
    if MODEL_PATH.exists():
        try:
            return load(MODEL_PATH)
        except Exception:
            return None
    return None


_PIPELINE = _load_pipeline()


def _score_for_category(category: str) -> Dict[str, object]:
    normalized = category.strip().lower()
    mapping = {
        'apt': ('Critical', 95),
        'malware': ('High', 90),
        'botnet': ('High', 85),
        'reconnaissance': ('High', 80),
        'phishing': ('Medium', 65),
        'suspicious': ('Medium', 55),
        'unknown': ('Low', 20),
    }
    return mapping.get(normalized, ('Low', 30))


def classify_threat(url: str, source: str, threat_text: str, enrichment: Optional[Dict[str, object]] = None) -> Dict[str, object]:
    url_text = (url or '').strip()
    source_text = (source or '').strip()
    description = (threat_text or '').strip()
    enrichment = enrichment or {}
    reputation_label = str(enrichment.get('reputation_label', '')).strip()
    combined = f"{source_text} {description} {url_text} {reputation_label}".strip()

    predicted_category = None
    if _PIPELINE and combined:
        try:
            predicted_category = _PIPELINE.predict([combined])[0]
        except Exception:
            predicted_category = None

    if not predicted_category:
        if 'urlhaus' in source_text.lower() or 'malware' in description.lower() or 'trojan' in description.lower():
            predicted_category = 'Malware'
        elif 'phishtank' in source_text.lower() or 'phish' in description.lower() or 'login' in url_text.lower():
            predicted_category = 'Phishing'
        elif 'abuseipdb' in source_text.lower() or 'shodan' in source_text.lower() or re.match(r'\d+\.\d+\.\d+\.\d+', url_text):
            predicted_category = 'Reconnaissance'
        elif 'virustotal' in source_text.lower() or 'greynoise' in source_text.lower():
            predicted_category = 'Suspicious'
        elif 'botnet' in description.lower() or 'c2' in description.lower():
            predicted_category = 'Botnet'
        elif 'apt' in description.lower() or 'ransomware' in description.lower():
            predicted_category = 'APT'
        else:
            predicted_category = 'Unknown'

    risk, risk_score = _score_for_category(predicted_category)
    reputation_score = enrichment.get('reputation_score')
    if isinstance(reputation_score, int) and reputation_score >= 75:
        risk, risk_score = 'Critical', max(int(risk_score), 95)
    analysis_text = f'{description} {url_text}'.lower()
    false_positive_terms = (
        'false positive', 'benign', 'harmless', 'test indicator',
        'internal test', 'simulation', 'educational example',
    )
    false_positive = any(term in analysis_text for term in false_positive_terms)
    if false_positive:
        analysis_status = 'False positive'
        forecast = 'No action required'
        analysis_reason = 'Indicator text contains an explicit benign or test marker.'
    elif int(risk_score) >= 90:
        analysis_status = 'Upcoming'
        forecast = 'Likely to escalate'
        analysis_reason = 'Critical score and high-impact threat category require priority review.'
    elif int(risk_score) >= 80:
        analysis_status = 'Upcoming'
        forecast = 'Monitor closely'
        analysis_reason = 'High-risk indicator may develop into an active attack.'
    else:
        analysis_status = 'Active'
        forecast = 'Routine monitoring'
        analysis_reason = 'Indicator is classified for monitoring with the current evidence.'

    return {
        'category': predicted_category,
        'threat': description or predicted_category,
        'risk': risk,
        'risk_score': int(risk_score),
        'false_positive': int(false_positive),
        'analysis_status': analysis_status,
        'forecast': forecast,
        'analysis_reason': analysis_reason,
    }
