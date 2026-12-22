from statistics import mean

from flask import Flask, redirect, render_template, request, url_for
from pathlib import Path
from sklearn.cluster import KMeans
from sklearn.metrics import silhouette_score

from database import create_database, query_alerts, query_threats, sync_alerts
from ingest import ingest
from preprocess import clean_data
from realtime_feed import collect_live_feeds

app = Flask(__name__)
BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / 'threat.db'
RAW_PATH = BASE_DIR / 'data' / 'raw_data.csv'
CLEAN_PATH = BASE_DIR / 'data' / 'clean_data.csv'
SAMPLE_PATH = BASE_DIR / 'data' / 'sample_osint.csv'
TRAINING_PATH = BASE_DIR / 'data' / 'threat_training.csv'


def aggregate_threat_clusters(threats):
    """Cluster threats by risk score and confidence to summarize related indicators."""
    if not threats:
        return {'clusters': [], 'cluster_count': 0, 'dominant_category': 'N/A', 'silhouette_score': 0.0}

    vectors = []
    for item in threats:
        risk_score = int(item.get('risk_score', 0) or 0)
        confidence = int(item.get('confidence', 0) or 0)
        duplicate_count = int(item.get('duplicate_count', 0) or 0)
        vectors.append([risk_score, confidence, duplicate_count])

    if len(vectors) < 2:
        dominant = max(
            ((item.get('category') or 'Unknown') for item in threats),
            key=lambda value: 1,
            default='Unknown',
        )
        return {
            'clusters': [{
                'cluster_id': 1,
                'threat_count': 1,
                'avg_risk_score': int(vectors[0][0]),
                'avg_confidence': int(vectors[0][1]),
                'dominant_category': dominant,
            }],
            'cluster_count': 1,
            'dominant_category': dominant,
            'silhouette_score': 0.0,
        }

    X = [[float(point[0]), float(point[1])] for point in vectors]
    cluster_count = min(3, len(threats))
    kmeans = KMeans(n_clusters=cluster_count, random_state=42, n_init=10)
    labels = kmeans.fit_predict(X)

    cluster_map = {}
    for idx, label in enumerate(labels):
        cluster_map.setdefault(int(label), []).append(threats[idx])

    clusters = []
    for cluster_id in sorted(cluster_map):
        members = cluster_map[cluster_id]
        risk_values = [int(item.get('risk_score', 0) or 0) for item in members]
        confidence_values = [int(item.get('confidence', 0) or 0) for item in members]
        categories = [str(item.get('category') or 'Unknown') for item in members]
        dominant_category = max(set(categories), key=categories.count)
        clusters.append({
            'cluster_id': cluster_id + 1,
            'threat_count': len(members),
            'avg_risk_score': round(mean(risk_values), 1),
            'avg_confidence': round(mean(confidence_values), 1),
            'dominant_category': dominant_category,
            'samples': members[:3],
        })

    if len(set(labels)) > 1 and len(threats) > 2:
        silhouette = silhouette_score(X, labels)
    else:
        silhouette = 0.0

    dominant_category = max(
        ((item.get('category') or 'Unknown') for item in threats),
        key=lambda value: sum(1 for threat in threats if (threat.get('category') or 'Unknown') == value),
        default='Unknown',
    )

    return {
        'clusters': clusters,
        'cluster_count': len(clusters),
        'dominant_category': dominant_category,
        'silhouette_score': round(float(silhouette), 3),
    }


def build_evaluation_metrics(threats):
    """Calculate front-end evaluation metrics from current threat observations."""
    if not threats:
        return {
            'precision': 0.0,
            'recall': 0.0,
            'f1_score': 0.0,
            'accuracy': 0.0,
            'false_positive_rate': 0.0,
            'high_risk_share': 0.0,
        }

    tp = 0
    fp = 0
    tn = 0
    fn = 0
    for item in threats:
        risk_score = int(item.get('risk_score', 0) or 0)
        false_positive = int(item.get('false_positive', 0) or 0)
        is_flagged = risk_score >= 80
        if is_flagged and not false_positive:
            tp += 1
        elif is_flagged and false_positive:
            fp += 1
        elif not is_flagged and false_positive:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(threats) if threats else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    high_risk_share = sum(1 for item in threats if int(item.get('risk_score', 0) or 0) >= 80) / len(threats)

    return {
        'precision': round(float(precision), 3),
        'recall': round(float(recall), 3),
        'f1_score': round(float(f1), 3),
        'accuracy': round(float(accuracy), 3),
        'false_positive_rate': round(float(fpr), 3),
        'high_risk_share': round(float(high_risk_share), 3),
    }


def init_app():
    create_database(DB_PATH)
    sync_alerts(DB_PATH)


def refresh_data():
    collect_live_feeds(RAW_PATH, SAMPLE_PATH, TRAINING_PATH, timeout=8)
    clean_data(RAW_PATH, CLEAN_PATH)
    ingest(CLEAN_PATH, DB_PATH)
    sync_alerts(DB_PATH)


@app.route('/')
def index():
    results = query_threats(DB_PATH)
    alerts = query_alerts(DB_PATH)
    cluster_summary = aggregate_threat_clusters(results)
    metrics = build_evaluation_metrics(results)
    return render_template(
        'index.html',
        results=results,
        alerts=alerts,
        cluster_summary=cluster_summary,
        metrics=metrics,
        last_refresh=results[0]['last_seen'] if results else '',
    )


@app.route('/search')
def search():
    query = request.args.get('q', '').strip()
    results = query_threats(DB_PATH, search=query)
    return render_template(
        'index.html',
        results=results,
        alerts=query_alerts(DB_PATH),
        cluster_summary=aggregate_threat_clusters(results),
        metrics=build_evaluation_metrics(results),
        query=query,
    )


@app.route('/refresh', methods=['GET', 'POST'])
def refresh():
    refresh_data()
    return redirect(url_for('index'))


if __name__ == '__main__':
    init_app()
    app.run(debug=True)
