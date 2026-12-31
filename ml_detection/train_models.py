import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

# 1. Sample dataset matching your EXACT 5 live features from traffic_features.py
# Label: 0 = Normal traffic, 1 = Malicious (e.g., DoS/Port Scan burst)
data = [
    # Normal browsing / DNS / light traffic (label 0)
    [2, 120, 0.5, 4.0, 240.0, 0],
    [5, 800, 1.2, 4.1, 666.7, 0],
    [10, 4500, 2.5, 4.0, 1800.0, 0],
    [12, 6200, 3.0, 4.0, 2066.7, 0],
    [8, 1200, 1.8, 4.4, 666.7, 0],
    [4, 300, 0.8, 5.0, 375.0, 0],
    [15, 9000, 4.0, 3.75, 2250.0, 0],
    [6, 1500, 1.5, 4.0, 1000.0, 0],
    [3, 198, 0.11, 26.7, 1767.2, 0],
    [1, 55, 0.0, 0.0, 0.0, 0],

    # Suspicious high-rate bursts / flood-like traffic (label 1)
    [500, 35000, 1.0, 500.0, 35000.0, 1],
    [800, 64000, 1.2, 666.7, 53333.3, 1],
    [1200, 120000, 2.0, 600.0, 60000.0, 1],
    [350, 21000, 0.5, 700.0, 42000.0, 1],
    [950, 76000, 1.5, 633.3, 50666.7, 1],
    [600, 42000, 0.8, 750.0, 52500.0, 1],
    [1500, 180000, 2.5, 600.0, 72000.0, 1],
    [450, 27000, 0.6, 750.0, 45000.0, 1],
    [700, 49000, 1.1, 636.4, 44545.5, 1],
    [1100, 99000, 1.8, 611.1, 55000.0, 1],
]

columns = [
    "packet_count",
    "total_bytes",
    "duration_seconds",
    "packet_per_second",
    "bytes_per_second",
    "label",
]

df = pd.DataFrame(data, columns=columns)

# 2. Separate features (X) and target label (y)
feature_cols = columns[:-1]
X = df[feature_cols]
y = df["label"]

# 3. Split into training (70%) and testing (30%) sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

# 4. Define the 4 candidate models
models = {
    "Random Forest": RandomForestClassifier(random_state=42),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "HistGradientBoosting": HistGradientBoostingClassifier(random_state=42),
    "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression()),
}

best_model_name = None
best_model = None
best_f1 = -1.0

print("=== NetSentry ML Model Comparison ===")
for name, model in models.items():
    model.fit(X_train, y_train)
    preds = model.predict(X_test)

    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, zero_division=0)
    rec = recall_score(y_test, preds, zero_division=0)
    f1 = f1_score(y_test, preds, zero_division=0)

    print(f"\nModel: {name}")
    print(f"  Accuracy : {acc:.2f}")
    print(f"  Precision: {prec:.2f}")
    print(f"  Recall   : {rec:.2f}")
    print(f"  F1-Score : {f1:.2f}")

    if f1 > best_f1:
        best_f1 = f1
        best_model_name = name
        best_model = model

# 5. Save the best model so live capture can load it
model_path = "ml_detection/netsentry_model.joblib"
joblib.dump(best_model, model_path)
print(f"\nSaved best model ({best_model_name}) to: {model_path}")