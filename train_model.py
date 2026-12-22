import pandas as pd
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from joblib import dump

BASE_DIR = Path(__file__).parent
DATA_PATH = BASE_DIR / 'data' / 'threat_training.csv'
MODEL_DIR = BASE_DIR / 'model'
MODEL_PATH = MODEL_DIR / 'threat_classifier.joblib'


def build_text_features(df: pd.DataFrame) -> pd.Series:
    return (
        df['source'].fillna('')
        + ' '
        + df['threat'].fillna('')
        + ' '
        + df['url'].fillna('')
    ).str.strip()


def train_model() -> None:
    df = pd.read_csv(DATA_PATH)
    if df.empty:
        raise ValueError('Training data is empty. Add rows to data/threat_training.csv')

    df = df.dropna(subset=['threat', 'category'])
    X = build_text_features(df)
    y = df['category'].astype(str)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y,
    )

    pipeline = Pipeline(
        [
            ('tfidf', TfidfVectorizer(ngram_range=(1, 2), stop_words='english', max_features=3000)),
            ('clf', LogisticRegression(max_iter=1000, solver='lbfgs')),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    print('Training results:')
    print(classification_report(y_test, y_pred, zero_division=0))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    dump(pipeline, MODEL_PATH)
    print(f'Saved trained model to {MODEL_PATH}')


if __name__ == '__main__':
    train_model()
