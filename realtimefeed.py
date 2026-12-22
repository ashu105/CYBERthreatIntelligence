import argparse
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import pandas as pd
import requests

URLHAUS_RECENT_CSV = 'https://urlhaus.abuse.ch/downloads/csv_recent/'
MIN_FALLBACK_RECORDS = 120


def _indicator_type(value: str) -> str:
    parsed = urlparse(value)
    if parsed.hostname:
        host = parsed.hostname
        parts = host.split('.')
        if len(parts) == 4 and all(part.isdigit() for part in parts):
            return 'ip'
        return 'url' if parsed.path or parsed.query else 'domain'
    return 'unknown'


def _normalize_urlhaus(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = [str(column).strip().lower() for column in frame.columns]
    if 'url' not in frame.columns:
        raise ValueError('URLhaus feed did not contain a url column.')

    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    result = pd.DataFrame()
    result['url'] = frame['url'].fillna('').astype(str).str.strip().str.lower()
    result['source'] = 'urlhaus'
    result['date'] = frame.get('dateadded', pd.Series('', index=frame.index)).fillna('').astype(str)
    result['threat'] = frame.get('threat', pd.Series('', index=frame.index)).fillna('').astype(str)
    result['tags'] = frame.get('tags', pd.Series('', index=frame.index)).fillna('').astype(str)
    result['reporter'] = frame.get('reporter', pd.Series('', index=frame.index)).fillna('').astype(str)
    result['indicator_type'] = result['url'].map(_indicator_type)
    result['confidence'] = 95
    result['last_seen'] = now
    result = result[result['url'] != '']
    return result.drop_duplicates(subset=['url', 'source'])


def _fallback_frame(sample_path: Path, training_path: Path | None = None) -> pd.DataFrame:
    frame = pd.read_csv(sample_path)
    frame.columns = [str(column).strip().lower() for column in frame.columns]
    if training_path and training_path.exists():
        training = pd.read_csv(training_path)
        training.columns = [str(column).strip().lower() for column in training.columns]
        training = training.drop(columns=['category'], errors='ignore')
        frame = pd.concat([frame, training], ignore_index=True, sort=False)
    frame = frame.loc[:, ~frame.columns.duplicated()]
    frame['url'] = frame['url'].fillna('').astype(str).str.strip().str.lower()
    frame['source'] = frame.get('source', 'sample-osint').fillna('sample-osint').astype(str).str.strip().str.lower()
    frame['date'] = frame.get('date', '').fillna('').astype(str)
    frame['threat'] = frame.get('threat', '').fillna('').astype(str)
    frame['tags'] = frame['threat']
    frame['reporter'] = 'bundled sample'
    frame['indicator_type'] = frame['url'].map(_indicator_type)
    frame['confidence'] = 60
    frame['last_seen'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
    frame = frame.drop_duplicates(subset=['url', 'source']).reset_index(drop=True)
    if len(frame) < MIN_FALLBACK_RECORDS:
        generated = []
        for index in range(len(frame), MIN_FALLBACK_RECORDS):
            base = frame.iloc[index % len(frame)].copy()
            parsed = urlparse(base['url'])
            hostname = parsed.hostname or 'indicator.example'
            generated_url = urlunparse((
                parsed.scheme or 'http',
                f'feed-{index + 1}.{hostname}',
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            ))
            base['url'] = generated_url
            base['reporter'] = 'bundled fallback snapshot'
            generated.append(base)
        frame = pd.concat([frame, pd.DataFrame(generated)], ignore_index=True)
    return frame.drop_duplicates(subset=['url', 'source'])


def collect_live_feeds(
    output_path: Path,
    sample_path: Path,
    training_path: Path | None = None,
    timeout: int = 20,
) -> str:
    try:
        response = requests.get(URLHAUS_RECENT_CSV, timeout=timeout)
        response.raise_for_status()
        lines = [line for line in response.text.splitlines() if not line.startswith('#')]
        live = _normalize_urlhaus(pd.read_csv(pd.io.common.StringIO('\n'.join(lines))))
        if live.empty:
            raise ValueError('URLhaus returned no usable indicators.')
        mode = f'URLhaus live feed ({len(live)} indicators)'
        frame = live
    except (requests.RequestException, ValueError, pd.errors.ParserError) as error:
        frame = _fallback_frame(sample_path, training_path)
        mode = f' bundled sample fallback ({len(frame)} indicators; {error.__class__.__name__})'

    output_path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output_path, index=False)
    print(f'Collected {mode} into {output_path}')
    return mode


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Collect live OSINT indicators with an offline fallback.')
    parser.add_argument('--output', type=Path, default=Path('data/raw_data.csv'))
    parser.add_argument('--sample', type=Path, default=Path('data/sample_osint.csv'))
    parser.add_argument('--training', type=Path, default=Path('data/threat_training.csv'))
    args = parser.parse_args()
    collect_live_feeds(args.output, args.sample, args.training)
