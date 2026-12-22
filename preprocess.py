import pandas as pd
from pathlib import Path


def clean_data(raw_path: Path, clean_path: Path) -> None:
    """Load raw_data.csv, clean it, and save clean_data.csv."""
    df = pd.read_csv(raw_path)

    if 'url' not in df.columns:
        raise ValueError("raw_data.csv must contain a 'url' column.")

    df = df.drop_duplicates(subset=['url', 'source'])
    df = df.dropna(subset=['url'])
    df['url'] = df['url'].astype(str).str.strip().str.lower()
    df['source'] = df.get('source', pd.Series(['unknown'] * len(df))).fillna('unknown').astype(str).str.strip().str.lower()
    df['threat'] = df.get('threat', pd.Series([''] * len(df))).fillna('').astype(str).str.strip()
    df['date'] = df.get('date', pd.Series([''] * len(df))).fillna('').astype(str).str.strip()
    df = df[df['url'] != '']

    df.to_csv(clean_path, index=False)
    print(f"Saved cleaned data to {clean_path}")


if __name__ == '__main__':
    raw_path = Path('data/raw_data.csv')
    clean_path = Path('data/clean_data.csv')
    clean_data(raw_path, clean_path)
