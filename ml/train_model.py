"""
CyberShield AI - ML Model Training Pipeline
Trains genuine Scikit-learn classifiers for:
1. URL Phishing Detection (Random Forest on 20-feature engineered vectors)
2. Suspicious Message / Scam Detection (TF-IDF Vectorizer + Complement Naive Bayes)

Computes genuine evaluation metrics: Accuracy, Precision, Recall, F1-Score, Confusion Matrix,
and persists models and metrics for dashboard verification.
"""

import os
import json
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import ComplementNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

from phishing_detector import extract_features

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, 'dataset')
SAVED_MODELS_DIR = os.path.join(BASE_DIR, 'saved_models')

os.makedirs(SAVED_MODELS_DIR, exist_ok=True)

def train_url_model():
    """Trains and evaluates the Phishing URL Classifier."""
    print("=" * 60)
    print("1. TRAINING URL PHISHING CLASSIFIER")
    print("=" * 60)

    dataset_path = os.path.join(DATASET_DIR, 'phishing_urls.csv')
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Dataset not found at {dataset_path}")

    df = pd.read_csv(dataset_path)
    print(f"Loaded {len(df)} URLs from {dataset_path}")
    print(f"Class distribution: Legitimate (0): {sum(df['label'] == 0)}, Phishing (1): {sum(df['label'] == 1)}")

    # Extract 20 features for each URL
    print("Extracting 20 numerical features per URL...")
    X = []
    y = df['label'].values

    for raw_url in df['url']:
        vec, _ = extract_features(str(raw_url))
        X.append(vec)

    X = np.array(X)

    # Train / Test Split (80% train, 20% test, stratified)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"Training set: {X_train.shape[0]} samples, Testing set: {X_test.shape[0]} samples")

    # Train Random Forest Classifier
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1
    )
    rf_model.fit(X_train, y_train)

    # Predictions & Genuine Metrics
    y_pred = rf_model.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    cm = confusion_matrix(y_test, y_pred).tolist()

    print("\n--- URL Classifier Genuine Test Evaluation ---")
    print(f"Accuracy : {acc * 100:.2f}%")
    print(f"Precision: {prec * 100:.2f}%")
    print(f"Recall   : {rec * 100:.2f}%")
    print(f"F1-Score : {f1 * 100:.2f}%")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:", cm)

    # Feature importances
    feature_names = [
        "url_length", "domain_length", "is_https", "has_ip", "nb_dots",
        "nb_hyphens", "nb_at", "nb_qm", "nb_and", "nb_equal", "nb_slash",
        "nb_percent", "nb_digits", "nb_subdomains", "has_suspicious_tld",
        "has_suspicious_keyword", "has_shortener", "has_port", "entropy", "has_punycode"
    ]
    importances = [float(x) for x in rf_model.feature_importances_]
    top_features = sorted(zip(feature_names, importances), key=lambda x: x[1], reverse=True)[:5]

    # Save model
    model_save_path = os.path.join(SAVED_MODELS_DIR, 'url_model.joblib')
    joblib.dump(rf_model, model_save_path)
    print(f"Saved trained URL model to {model_save_path}")

    # Save metrics JSON for web inspection
    metrics_data = {
        'model_name': 'Random Forest Classifier',
        'dataset_size': len(df),
        'test_size': len(y_test),
        'accuracy': round(acc * 100, 2),
        'precision': round(prec * 100, 2),
        'recall': round(rec * 100, 2),
        'f1_score': round(f1 * 100, 2),
        'confusion_matrix': {
            'true_negatives': cm[0][0],
            'false_positives': cm[0][1],
            'false_negatives': cm[1][0],
            'true_positives': cm[1][1]
        },
        'top_features': [{'name': f[0], 'importance': round(f[1] * 100, 2)} for f in top_features]
    }

    metrics_path = os.path.join(SAVED_MODELS_DIR, 'url_metrics.json')
    with open(metrics_path, 'w', encoding='utf-8') as f:
        json.dump(metrics_data, f, indent=4)
    print(f"Saved URL model metrics to {metrics_path}\n")

    return metrics_data


def train_message_model():
    """Train message classifier using UCI + existing expanded dataset."""

    print("=" * 60)
    print("TRAINING UPDATED MESSAGE CLASSIFIER")
    print("=" * 60)

    uci_path = os.path.join(DATASET_DIR, 'SMSSpamCollection')
    existing_path = os.path.join(
        DATASET_DIR, 'suspicious_messages_expanded.csv'
    )

    if not os.path.exists(uci_path):
        raise FileNotFoundError(f"UCI dataset not found: {uci_path}")

    if not os.path.exists(existing_path):
        raise FileNotFoundError(f"Existing dataset not found: {existing_path}")

    # Load UCI SMS Spam Collection dataset
    uci_df = pd.read_csv(
        uci_path,
        sep='\t',
        header=None,
        names=['category', 'message'],
        encoding='utf-8'
    )

    uci_df['label'] = uci_df['category'].map({
        'ham': 0,
        'spam': 1
    })

    uci_df = uci_df[['message', 'label']]

    # Load existing expanded dataset
    existing_df = pd.read_csv(existing_path)

    existing_df = existing_df[['message', 'label']]

    # Combine both datasets
    df = pd.concat(
        [uci_df, existing_df],
        ignore_index=True
    )

    # Clean data
    df['message'] = df['message'].fillna('').astype(str)
    df['label'] = pd.to_numeric(df['label'], errors='coerce')

    df = df.dropna(subset=['label'])
    df = df[df['label'].isin([0, 1])]
    df = df[df['message'].str.strip() != '']

    # Normalize messages for duplicate detection
    df['normalized'] = (
        df['message']
        .str.lower()
        .str.replace(r'\s+', ' ', regex=True)
        .str.strip()
    )

    # Remove messages having conflicting labels
    conflicting = df.groupby('normalized')['label'].nunique()
    conflicting_messages = conflicting[conflicting > 1].index

    df = df[
        ~df['normalized'].isin(conflicting_messages)
    ]

    # Remove duplicate messages
    df = df.drop_duplicates(
        subset='normalized',
        keep='first'
    )

    df = df[['message', 'label']]
    df['label'] = df['label'].astype(int)

    print(f"Combined dataset size: {len(df)}")
    print("\nClass distribution:")
    print(df['label'].value_counts())

    # Training and testing split
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        df['message'].values,
        df['label'].values,
        test_size=0.20,
        random_state=42,
        stratify=df['label'].values
    )

    # TF-IDF feature extraction
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=10000,
        sublinear_tf=True,
        stop_words=None
    )

    X_train_vec = vectorizer.fit_transform(X_train_raw)
    X_test_vec = vectorizer.transform(X_test_raw)

    # Train Complement Naive Bayes
    nb_model = ComplementNB(alpha=0.5)
    nb_model.fit(X_train_vec, y_train)

    # Predictions
    y_pred = nb_model.predict(X_test_vec)

    # Evaluation metrics
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)

    cm = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    ).tolist()

    print("\n--- UPDATED MESSAGE MODEL RESULTS ---")
    print(f"Accuracy : {acc * 100:.2f}%")
    print(f"Precision: {prec * 100:.2f}%")
    print(f"Recall   : {rec * 100:.2f}%")
    print(f"F1-Score : {f1 * 100:.2f}%")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:", cm)

    # Save trained model
    joblib.dump(
        nb_model,
        os.path.join(SAVED_MODELS_DIR, 'message_model.joblib')
    )

    # Save TF-IDF vectorizer
    joblib.dump(
        vectorizer,
        os.path.join(SAVED_MODELS_DIR, 'message_vectorizer.joblib')
    )

    # Save evaluation metrics
    metrics_data = {
        'model_name': 'TF-IDF + Complement Naive Bayes',
        'dataset_size': len(df),
        'test_size': len(y_test),
        'accuracy': round(float(acc) * 100, 2),
        'precision': round(float(prec) * 100, 2),
        'recall': round(float(rec) * 100, 2),
        'f1_score': round(float(f1) * 100, 2),
        'confusion_matrix': {
            'true_negatives': cm[0][0],
            'false_positives': cm[0][1],
            'false_negatives': cm[1][0],
            'true_positives': cm[1][1]
        }
    }

    metrics_path = os.path.join(
        SAVED_MODELS_DIR,
        'message_metrics.json'
    )

    with open(metrics_path, 'w', encoding='utf-8') as f:
        json.dump(metrics_data, f, indent=4)

    print("\nUpdated message model saved successfully!")
    print(f"Dataset size: {len(df)}")
    print(f"Testing samples: {len(y_test)}")

    return metrics_data

if __name__ == '__main__':
    train_url_model()
    train_message_model()
    print("All models successfully trained and serialized!")
