import os
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

def train_and_save():
    """
    Creates a small SYNTHETIC teaching dataset.
    It demonstrates the ML workflow; it is not a validated real-world detector.
    Features: packets/sec, bytes/sec, flow duration, unique source count, SYN ratio.
    """
    rng = np.random.default_rng(42)
    n = 1600
    normal = np.column_stack([
        rng.uniform(5, 900, n),
        rng.uniform(500, 900000, n),
        rng.uniform(1, 120, n),
        rng.integers(1, 30, n),
        rng.uniform(0.0, 0.45, n)
    ])
    suspicious = np.column_stack([
        rng.uniform(1000, 12000, n),
        rng.uniform(900000, 12000000, n),
        rng.uniform(0.1, 25, n),
        rng.integers(25, 500, n),
        rng.uniform(0.5, 1.0, n)
    ])
    X = np.vstack([normal, suspicious])
    y = np.array([0] * n + [1] * n)
    indices = rng.permutation(len(y))
    X, y = X[indices], y[indices]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    model = RandomForestClassifier(n_estimators=120, random_state=42, class_weight="balanced")
    model.fit(X_train, y_train)
    accuracy = accuracy_score(y_test, model.predict(X_test))
    os.makedirs("models", exist_ok=True)
    joblib.dump(model, "models/ddos_model.pkl")
    print(f"Demo model trained. Synthetic test accuracy: {accuracy * 100:.1f}%")
    print("Note: this score is from synthetic data, not real network traffic.")
    return model

if __name__ == "__main__":
    train_and_save()
