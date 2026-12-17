
import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report

from feature_extraction import extract_features


# Dataset path
DATASET_PATH = "dataset/phishing_urls.csv"

# Load dataset
df = pd.read_csv(DATASET_PATH)

# Check required columns
if "url" not in df.columns:
    raise ValueError("Dataset must contain a 'url' column.")

# Support either label or type column
label_column = (
    "label" if "label" in df.columns
    else "type" if "type" in df.columns
    else None
)

if label_column is None:
    raise ValueError("Dataset must contain 'label' or 'type' column.")

# Convert labels into 0 and 1
def convert_label(value):

    value = str(value).strip().lower()

    if value in ["1", "phishing", "malicious", "bad"]:
        return 1

    if value in ["0", "legitimate", "benign", "good", "safe"]:
        return 0

    raise ValueError(f"Unknown dataset label: {value}")


df["target"] = df[label_column].apply(convert_label)

# Remove missing values
df = df.dropna(subset=["url", "target"])

# Extract URL features
X = [
    extract_features(url)
    for url in df["url"]
]

y = df["target"]

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Scale features
scaler = StandardScaler()

X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# Train model
model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced",
    random_state=42
)

model.fit(X_train_scaled, y_train)

# Evaluate model
predictions = model.predict(X_test_scaled)

accuracy = accuracy_score(y_test, predictions)

print("\nModel Training Completed!")
print(f"Accuracy: {accuracy * 100:.2f}%")
print("\nClassification Report:")
print(classification_report(y_test, predictions))

# Save model files
joblib.dump(model, "phishing_model.pkl")
joblib.dump(scaler, "scaler.pkl")

print("\nModel saved successfully!")
print("Created: phishing_model.pkl")
print("Created: scaler.pkl")
