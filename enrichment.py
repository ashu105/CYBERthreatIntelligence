import ipaddress
import os
import socket
from functools import lru_cache
from typing import Dict
from urllib.parse import urlparse

import requests


@lru_cache(maxsize=512)
def _resolve_host(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, OSError):
        return ''


def _extract_host(value: str) -> str:
    parsed = urlparse(value if '://' in value else f'http://{value}')
    return (parsed.hostname or '').lower()


def _extract_ip(value: str) -> str:
    host = _extract_host(value)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return ''


def _geolocate(ip: str) -> Dict[str, str]:
    if not ip:
        return {'country': 'Unavailable', 'city': 'Unavailable', 'region': 'Unavailable', 'asn': 'Unavailable'}
    try:
        response = requests.get(
            f'https://ip-api.com/json/{ip}?fields=status,country,city,regionName,as,query',
            timeout=4,
        )
        response.raise_for_status()
        data = response.json()
        if data.get('status') != 'success':
            raise ValueError('geolocation lookup failed')
        return {
            'country': data.get('country') or 'Unknown',
            'city': data.get('city') or 'Unknown',
            'region': data.get('regionName') or 'Unknown',
            'asn': data.get('as') or 'Unknown',
        }
    except (requests.RequestException, ValueError, TypeError):
        return {'country': 'Unavailable', 'city': 'Unavailable', 'region': 'Unavailable', 'asn': 'Unavailable'}


def _abuseipdb(ip: str) -> Dict[str, object]:
    api_key = os.getenv('ABUSEIPDB_API_KEY', '').strip()
    if not ip or not api_key:
        return {'score': None, 'label': 'Unavailable', 'reports': 0}
    try:
        response = requests.get(
            'https://api.abuseipdb.com/api/v2/check',
            headers={'Accept': 'application/json', 'Key': api_key},
            params={'ipAddress': ip, 'maxAgeInDays': 90},
            timeout=6,
        )
        response.raise_for_status()
        data = response.json().get('data', {})
        score = int(data.get('abuseConfidenceScore', 0))
        if score >= 75:
            label = 'Malicious'
        elif score >= 25:
            label = 'Suspicious'
        else:
            label = 'Low risk'
        return {'score': score, 'label': label, 'reports': int(data.get('totalReports', 0))}
    except (requests.RequestException, ValueError, TypeError, KeyError):
        return {'score': None, 'label': 'Unavailable', 'reports': 0}


def _whois(host: str) -> Dict[str, str]:
    if not host:
        return {'organization': 'Unavailable', 'registrar': 'Unavailable', 'expiration': 'Unavailable'}
    try:
        import whois
        record = whois.whois(host)
        organization = record.org or record.name or 'Unknown'
        registrar = record.registrar or 'Unknown'
        expiration = record.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0] if expiration else None
        return {
            'organization': str(organization),
            'registrar': str(registrar),
            'expiration': expiration.isoformat() if hasattr(expiration, 'isoformat') else str(expiration or 'Unknown'),
        }
    except (ImportError, socket.error, OSError, ValueError, AttributeError):
        return {'organization': 'Unavailable', 'registrar': 'Unavailable', 'expiration': 'Unavailable'}


def enrich_indicator(value: str) -> Dict[str, object]:
    host = _extract_host(value)
    ip = _extract_ip(value) or (_resolve_host(host) if host else '')
    geo = _geolocate(ip)
    reputation = _abuseipdb(ip)
    whois_data = _whois(host)
    return {
        'resolved_ip': ip or 'Unavailable',
        'reputation_score': reputation['score'],
        'reputation_label': reputation['label'],
        'reputation_reports': reputation['reports'],
        'country': geo['country'],
        'city': geo['city'],
        'region': geo['region'],
        'asn': geo['asn'],
        'whois_organization': whois_data['organization'],
        'whois_registrar': whois_data['registrar'],
        'whois_expiration': whois_data['expiration'],
    }
