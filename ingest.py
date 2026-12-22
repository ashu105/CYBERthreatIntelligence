import pandas as pd
from pathlib import Path

from database import create_database, insert_threat_records
from detector import classify_threat
from enrichment import enrich_indicator


def ingest(clean_path: Path, db_path: Path) -> None:
    create_database(db_path)
    df = pd.read_csv(clean_path)

    rows = []
    for _, row in df.iterrows():
        url = str(row.get('url', '')).strip()
        source = str(row.get('source', 'unknown')).strip()
        threat_text = str(row.get('threat', '')).strip()
        date = str(row.get('date', '')).strip()

        enrichment = enrich_indicator(url)
        classification = classify_threat(url, source, threat_text, enrichment)

        rows.append(
            (
                url,
                date,
                source,
                classification['category'],
                classification['threat'],
                classification['risk'],
                int(classification['risk_score']),
                str(row.get('indicator_type', 'unknown')).strip(),
                str(row.get('tags', '')).strip(),
                str(row.get('reporter', '')).strip(),
                int(row.get('confidence', 0) or 0),
                str(row.get('last_seen', date)).strip(),
                int(classification['false_positive']),
                classification['analysis_status'],
                classification['forecast'],
                classification['analysis_reason'],
                0,
                enrichment['resolved_ip'],
                enrichment['reputation_score'],
                enrichment['reputation_label'],
                enrichment['reputation_reports'],
                enrichment['country'],
                enrichment['city'],
                enrichment['region'],
                enrichment['asn'],
                enrichment['whois_organization'],
                enrichment['whois_registrar'],
                enrichment['whois_expiration'],
            )
        )

    insert_threat_records(db_path, rows)
    print(f"Inserted {len(rows)} threat records into {db_path}")


if __name__ == '__main__':
    ingest(Path('data/clean_data.csv'), Path('threat.db'))
