import argparse
from pathlib import Path

import pandas as pd


def collect_osint_data(input_path: Path, output_path: Path) -> None:
    """Read a generic OSINT CSV and normalize it into raw_data.csv."""
    df = pd.read_csv(input_path, low_memory=False)
    df.columns = [c.strip().lower() for c in df.columns]

    if 'url' not in df.columns:
        raise ValueError("Input file must contain a 'url' column.")

    normalized = pd.DataFrame()
    normalized['url'] = df['url']
    normalized['source'] = df.get('source', pd.Series(['unknown'] * len(df))).fillna('unknown')
    normalized['date'] = df.get('date', df.get('dateadded', df.get('firstseen', pd.Series([None] * len(df))))).fillna('')
    normalized['threat'] = df.get('threat', df.get('description', df.get('tags', pd.Series([''] * len(df))))).fillna('')

    normalized.to_csv(output_path, index=False)
    print(f"Saved raw OSINT feed to {output_path}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Collect generic OSINT feed data into raw_data.csv')
    parser.add_argument('--input', type=Path, default=Path('data/sample_osint.csv'), help='Path to the source OSINT CSV file')
    parser.add_argument('--output', type=Path, default=Path('data/raw_data.csv'), help='Path to write raw_data.csv')
    args = parser.parse_args()

    collect_osint_data(args.input, args.output)
