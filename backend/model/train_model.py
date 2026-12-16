import pandas as pd
import numpy as np
import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report

# UCI dataset columns → your backend feature names
COLUMN_MAP = {
    'having_IP_Address':          'has_ip',
    'URL_Length':                  'url_length',
    'having_At_Symbol':            'count_at',
    'Prefix_Suffix':               'count_dash',
    'having_Sub_Domain':           'count_dot',
    'SSLfinal_State':              'has_ssl',
    'Domain_registeration_length': 'domain_age_days',
    'Iframe':                      'has_hidden_iframe',
    'SFH':                         'suspicious_form_action',
    'RightClick':                  'has_right_click_disabled',
    'Redirect':                    'has_suspicious_redirect',
    'Result':                      'is_phishing',
}

# Only these features are used by your backend
FEATURES = [
    'has_ip', 'url_length', 'count_at', 'count_dash', 'count_dot',
    'has_ssl', 'domain_age_days', 'has_hidden_iframe',
    'suspicious_form_action', 'has_right_click_disabled',
    'has_suspicious_redirect',
]

# Features your backend extracts but UCI doesn't have
# These will be filled with 0 (neutral/unknown)
MISSING_FEATURES = [
    'hostname_length', 'count_dir', 'entropy',
    'is_https', 'has_password_field',
    'has_obfuscated_js',
]

ALL_FEATURES = FEATURES + MISSING_FEATURES


def train_and_save_model():
    dataset_path = os.path.join(os.path.dirname(__file__), 'datasets', 'phishing_data.csv')

    if not os.path.exists(dataset_path):
        print("❌ phishing_data.csv not found. Run preprocess.py first.")
        return

    print("Loading existing dataset...")
    df = pd.read_csv(dataset_path)
    print(f"   Raw shape: {df.shape}")

    # 1. Rename UCI columns to your backend feature names
    df.rename(columns=COLUMN_MAP, inplace=True)

    # 2. Keep only mapped columns + label
    available = [c for c in FEATURES if c in df.columns]
    df = df[available + ['is_phishing']].copy()

    # 3. Add missing features as 0 (model needs all 17 slots)
    for col in MISSING_FEATURES:
        df[col] = 0

    # 4. Fix label — UCI uses 1=legitimate, -1=phishing → convert to 1=phishing, 0=safe
    df['is_phishing'] = df['is_phishing'].apply(lambda x: 1 if x == -1 else 0)

    # 5. Drop rows with nulls
    df.dropna(inplace=True)
    print(f"   Clean shape: {df.shape}")
    print(f"   Phishing samples: {df['is_phishing'].sum()}")
    print(f"   Safe samples:     {(df['is_phishing'] == 0).sum()}")

    X = df[ALL_FEATURES]
    y = df['is_phishing']

    # 6. Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    # 7. Train Random Forest
    print("\nTraining Random Forest Classifier on real data...")
    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    # 8. Evaluate
    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)
    print(f"\n✅ Accuracy: {accuracy * 100:.2f}%")
    print("\nDetailed Report:")
    print(classification_report(y_test, predictions, target_names=['Safe', 'Phishing']))

    # 9. Save model
    model_path = os.path.join(os.path.dirname(__file__), 'phishing_model.pkl')
    joblib.dump(model, model_path)
    print(f"\n💾 Model saved to: {model_path}")


if __name__ == '__main__':
    train_and_save_model()