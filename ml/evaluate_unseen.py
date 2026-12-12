import os
import joblib
import pandas as pd

from phishing_detector import extract_features

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_DIR = os.path.join(BASE_DIR, "saved_models")


def evaluate_model(name, y_true, y_pred):

    print("\n" + "=" * 55)
    print(name)
    print("=" * 55)

    print("Testing samples:", len(y_true))

    print("Accuracy :",
          round(accuracy_score(y_true, y_pred) * 100, 2), "%")

    print("Precision:",
          round(precision_score(y_true, y_pred, zero_division=0) * 100, 2), "%")

    print("Recall   :",
          round(recall_score(y_true, y_pred, zero_division=0) * 100, 2), "%")

    print("F1-Score :",
          round(f1_score(y_true, y_pred, zero_division=0) * 100, 2), "%")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_true, y_pred, labels=[0, 1]))

    print("\nClassification Report:")
    print(classification_report(
        y_true,
        y_pred,
        labels=[0, 1],
        target_names=["Legitimate", "Phishing/Scam"],
        zero_division=0
    ))


def load_independent_data(filename, text_column, training_filename):

    test_path = os.path.join(DATASET_DIR, filename)
    train_path = os.path.join(DATASET_DIR, training_filename)

    if not os.path.exists(test_path):
        raise FileNotFoundError(
            f"Create this independent test file first: {test_path}"
        )

    test_df = pd.read_csv(test_path)
    train_df = pd.read_csv(train_path)

    required = {text_column, "label"}

    if not required.issubset(test_df.columns):
        raise ValueError(
            f"{filename} must contain columns: {text_column}, label"
        )

    test_df = test_df.dropna(subset=[text_column, "label"]).copy()

    test_df[text_column] = test_df[text_column].astype(str).str.strip()
    test_df["label"] = pd.to_numeric(test_df["label"], errors="coerce")

    test_df = test_df.dropna(subset=["label"])
    test_df["label"] = test_df["label"].astype(int)

    if not set(test_df["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 or 1.")

    test_df = test_df.drop_duplicates(subset=[text_column])

    training_values = set(
        train_df[text_column].astype(str).str.strip().str.lower()
    )

    test_values = test_df[text_column].str.lower()

    overlap = test_values.isin(training_values)

    print(f"\n{filename}")
    print("Duplicate test examples removed.")
    print("Training examples found in test data:", int(overlap.sum()))

    test_df = test_df.loc[~overlap].copy()

    if len(test_df) == 0:
        raise ValueError("No independent test examples remain.")

    if set(test_df["label"].unique()) != {0, 1}:
        raise ValueError(
            "Independent test data must contain both labels: 0 and 1."
        )

    return test_df


def test_url_model():

    print("\nLOADING SAVED URL MODEL...")

    model = joblib.load(
        os.path.join(MODEL_DIR, "url_model.joblib")
    )

    df = load_independent_data(
        "independent_test_urls.csv",
        "url",
        "phishing_urls.csv"
    )

    X = [
        extract_features(url)[0]
        for url in df["url"]
    ]

    predictions = model.predict(X)

    evaluate_model(
        "INDEPENDENT URL MODEL EVALUATION",
        df["label"].values,
        predictions
    )


def test_message_model():


    print("\nLOADING SAVED MESSAGE MODEL...")

    model = joblib.load(
        os.path.join(MODEL_DIR, "message_model.joblib")
    )

    vectorizer = joblib.load(
        os.path.join(MODEL_DIR, "message_vectorizer.joblib")
    )

    df = load_independent_data(
        "independent_test_messages.csv",
        "message",
        "suspicious_messages_expanded.csv"
    )

    X = vectorizer.transform(df["message"])

    predictions = model.predict(X)

    # DISPLAY INCORRECTLY CLASSIFIED MESSAGES

    print("\n" + "=" * 55)
    print("MESSAGE MODEL - INCORRECT PREDICTIONS")
    print("=" * 55)

    incorrect_count = 0

    for message, actual, predicted in zip(
        df["message"],
        df["label"],
        predictions
    ):

        if actual != predicted:

            incorrect_count += 1

            print("\nMISCLASSIFIED MESSAGE:")
            print("Message:", message)

            print(
                "Actual Label:",
                "Scam" if actual == 1 else "Legitimate"
            )

            print(
                "Predicted Label:",
                "Scam" if predicted == 1 else "Legitimate"
            )

    if incorrect_count == 0:
        print("\nAll messages were classified correctly!")

    print("\nTotal Incorrect Predictions:", incorrect_count)

    evaluate_model(
        "INDEPENDENT MESSAGE MODEL EVALUATION",
        df["label"].values,
        predictions
    )

if __name__ == "__main__":

    print("\nCYBERSHIELD AI - INDEPENDENT ML EVALUATION")

    test_url_model()

    test_message_model()

    print("\nINDEPENDENT EVALUATION COMPLETED!")