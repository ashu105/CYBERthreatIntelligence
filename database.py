import sqlite3
from pathlib import Path
from typing import Iterable, List, Optional, Tuple


def create_database(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            date TEXT,
            source TEXT,
            category TEXT,
            threat TEXT,
            risk TEXT,
            risk_score INTEGER,
            indicator_type TEXT,
            tags TEXT,
            reporter TEXT,
            confidence INTEGER,
            last_seen TEXT,
            false_positive INTEGER DEFAULT 0,
            analysis_status TEXT,
            forecast TEXT,
            analysis_reason TEXT,
            duplicate_count INTEGER DEFAULT 0,
            resolved_ip TEXT,
            reputation_score INTEGER,
            reputation_label TEXT,
            reputation_reports INTEGER DEFAULT 0,
            country TEXT,
            city TEXT,
            region TEXT,
            asn TEXT,
            whois_organization TEXT,
            whois_registrar TEXT,
            whois_expiration TEXT
        )
        '''
    )
    existing_columns = {row[1] for row in cursor.execute('PRAGMA table_info(threats)')}
    new_columns = {
        'indicator_type': 'TEXT',
        'tags': 'TEXT',
        'reporter': 'TEXT',
        'confidence': 'INTEGER',
        'last_seen': 'TEXT',
        'false_positive': 'INTEGER DEFAULT 0',
        'analysis_status': 'TEXT',
        'forecast': 'TEXT',
        'analysis_reason': 'TEXT',
        'duplicate_count': 'INTEGER DEFAULT 0',
        'resolved_ip': 'TEXT',
        'reputation_score': 'INTEGER',
        'reputation_label': 'TEXT',
        'reputation_reports': 'INTEGER DEFAULT 0',
        'country': 'TEXT',
        'city': 'TEXT',
        'region': 'TEXT',
        'asn': 'TEXT',
        'whois_organization': 'TEXT',
        'whois_registrar': 'TEXT',
        'whois_expiration': 'TEXT',
    }
    for column, column_type in new_columns.items():
        if column not in existing_columns:
            cursor.execute(f'ALTER TABLE threats ADD COLUMN {column} {column_type}')
    cursor.execute(
        '''
        CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_url_source
        ON threats(url, source)
        '''
    )
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threat_id INTEGER NOT NULL UNIQUE,
            url TEXT NOT NULL,
            category TEXT,
            severity TEXT NOT NULL,
            priority_score INTEGER NOT NULL,
            reason TEXT,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (threat_id) REFERENCES threats(id)
        )
        '''
    )
    conn.commit()
    conn.close()


def sync_alerts(db_path: Path) -> int:
    """Create or update open alerts for high-risk, non-benign indicators."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute(
        '''
        SELECT id, url, category, risk, risk_score, confidence, duplicate_count,
               reputation_score, analysis_reason
        FROM threats
        WHERE risk_score >= 80 AND false_positive = 0
        '''
    )
    threats = cursor.fetchall()
    for threat in threats:
        threat_id, url, category, risk, risk_score, confidence, duplicates, reputation, reason = threat
        priority = min(
            100,
            int(risk_score or 0)
            + (5 if int(confidence or 0) >= 80 else 0)
            + (5 if int(reputation or 0) >= 75 else 0)
            + min(int(duplicates or 0), 5),
        )
        if priority >= 95:
            severity = 'Critical'
        elif priority >= 85:
            severity = 'High'
        else:
            severity = 'Medium'
        timestamp = __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(timespec='seconds')
        alert_reason = reason or f'{category} indicator scored {risk_score} with {risk or "high"} risk.'
        cursor.execute(
            '''
            INSERT INTO alerts
                (threat_id, url, category, severity, priority_score, reason, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(threat_id) DO UPDATE SET
                category = excluded.category,
                severity = excluded.severity,
                priority_score = excluded.priority_score,
                reason = excluded.reason,
                updated_at = excluded.updated_at
            ''',
            (threat_id, url, category, severity, priority, alert_reason, timestamp, timestamp),
        )
    conn.commit()
    count = cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'Open'").fetchone()[0]
    conn.close()
    return count


def query_alerts(db_path: Path, limit: int = 20) -> List[dict]:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute(
        '''
        SELECT id, url, category, severity, priority_score, reason, status, updated_at
        FROM alerts
        WHERE status = 'Open'
        ORDER BY priority_score DESC, updated_at DESC
        LIMIT ?
        ''',
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            'id': row[0],
            'url': row[1],
            'category': row[2] or '',
            'severity': row[3] or '',
            'priority_score': row[4] or 0,
            'reason': row[5] or '',
            'status': row[6] or '',
            'updated_at': row[7] or '',
        }
        for row in rows
    ]


def insert_threat_records(db_path: Path, rows: Iterable[Tuple]) -> None:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.executemany(
        '''
        INSERT INTO threats
        (url, date, source, category, threat, risk, risk_score,
         indicator_type, tags, reporter, confidence, last_seen,
         false_positive, analysis_status, forecast, analysis_reason, duplicate_count,
         resolved_ip, reputation_score, reputation_label, reputation_reports,
         country, city, region, asn, whois_organization, whois_registrar, whois_expiration)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(url, source) DO UPDATE SET
            date = excluded.date,
            category = excluded.category,
            threat = excluded.threat,
            risk = excluded.risk,
            risk_score = excluded.risk_score,
            indicator_type = excluded.indicator_type,
            tags = excluded.tags,
            reporter = excluded.reporter,
            confidence = excluded.confidence,
            last_seen = excluded.last_seen,
            false_positive = excluded.false_positive,
            analysis_status = CASE
                WHEN excluded.false_positive = 1 THEN 'False positive'
                ELSE 'Known duplicate'
            END,
            forecast = excluded.forecast,
            analysis_reason = excluded.analysis_reason,
            duplicate_count = threats.duplicate_count + 1
            ,resolved_ip = excluded.resolved_ip,
            reputation_score = excluded.reputation_score,
            reputation_label = excluded.reputation_label,
            reputation_reports = excluded.reputation_reports,
            country = excluded.country,
            city = excluded.city,
            region = excluded.region,
            asn = excluded.asn,
            whois_organization = excluded.whois_organization,
            whois_registrar = excluded.whois_registrar,
            whois_expiration = excluded.whois_expiration
        ''',
        rows,
    )
    conn.commit()
    conn.close()


def query_threats(db_path: Path, search: Optional[str] = None, limit: int = 200) -> List[dict]:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    if search:
        pattern = f'%{search.lower()}%'
        cursor.execute(
            '''
                 SELECT id, url, date, source, category, threat, risk, risk_score,
                     indicator_type, tags, reporter, confidence, last_seen,
                     false_positive, analysis_status, forecast, analysis_reason, duplicate_count,
                     resolved_ip, reputation_score, reputation_label, reputation_reports,
                     country, city, region, asn, whois_organization, whois_registrar, whois_expiration
            FROM threats
                WHERE lower(url) LIKE ? OR lower(source) LIKE ? OR lower(category) LIKE ?
                    OR lower(threat) LIKE ? OR lower(analysis_status) LIKE ? OR lower(forecast) LIKE ?
            ORDER BY id DESC
            LIMIT ?
            ''',
            (pattern, pattern, pattern, pattern, pattern, pattern, limit),
        )
    else:
        cursor.execute(
            '''
                 SELECT id, url, date, source, category, threat, risk, risk_score,
                     indicator_type, tags, reporter, confidence, last_seen,
                     false_positive, analysis_status, forecast, analysis_reason, duplicate_count,
                     resolved_ip, reputation_score, reputation_label, reputation_reports,
                     country, city, region, asn, whois_organization, whois_registrar, whois_expiration
            FROM threats
            ORDER BY id DESC
            LIMIT ?
            ''',
            (limit,),
        )

    rows = cursor.fetchall()
    conn.close()
    return [
        {
            'id': display_id,
            'database_id': row[0],
            'url': row[1],
            'date': row[2] or '',
            'source': row[3] or '',
            'category': row[4] or '',
            'threat': row[5] or '',
            'risk': row[6] or '',
            'risk_score': row[7] or 0,
            'indicator_type': row[8] or '',
            'tags': row[9] or '',
            'reporter': row[10] or '',
            'confidence': row[11] or 0,
            'last_seen': row[12] or '',
            'false_positive': bool(row[13]),
            'analysis_status': row[14] or '',
            'forecast': row[15] or '',
            'analysis_reason': row[16] or '',
            'duplicate_count': row[17] or 0,
            'resolved_ip': row[18] or '',
            'reputation_score': row[19],
            'reputation_label': row[20] or '',
            'reputation_reports': row[21] or 0,
            'country': row[22] or '',
            'city': row[23] or '',
            'region': row[24] or '',
            'asn': row[25] or '',
            'whois_organization': row[26] or '',
            'whois_registrar': row[27] or '',
            'whois_expiration': row[28] or '',
        }
        for display_id, row in enumerate(rows, start=1)
    ]


if __name__ == '__main__':
    create_database(Path('threat.db'))
