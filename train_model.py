"""Train from independent labels. CSV columns: url,label (1 phishing; 0 legitimate)."""
import argparse
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from phishguard.features import FEATURES, extract_features

def train(data_path, output_path):
    data = pd.read_csv(data_path)
    if not {"url", "label"}.issubset(data.columns):
        raise ValueError("CSV requires url,label columns.")
    data = data.dropna(subset=["url", "label"])
    if not set(data["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 or 1.")
    features, labels = [], []
    for url, label in zip(data["url"], data["label"]):
        try:
            item = extract_features(str(url))
        except ValueError:
            continue
        features.append([item[k] for k in FEATURES])
        labels.append(int(label))
    if len(labels) < 20 or min(labels.count(0), labels.count(1)) < 5:
        raise ValueError("Need at least 20 valid rows and 5 examples of each class.")
    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=.25, stratify=labels, random_state=42)
    model = RandomForestClassifier(n_estimators=150, random_state=42,
                                   class_weight="balanced")
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    print(classification_report(y_test, pred, zero_division=0))
    print("Confusion matrix:\n", confusion_matrix(y_test, pred))
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output)
    print("Saved model to", output)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="models/phishing_model.joblib")
    args = parser.parse_args()
    train(args.data, args.output)
