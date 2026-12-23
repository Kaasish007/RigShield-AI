
import joblib
from pathlib import Path
from sklearn.preprocessing import StandardScaler

from detection.telemetry_dataset import prepare_datasets

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

SCALER_FILE = MODEL_DIR / "telemetry_scaler.pkl"


def preprocess_telemetry():

    # Get prepared datasets
    normal_train, normal_validation, attack_data = (
        prepare_datasets()
    )

    # Create scaler
    scaler = StandardScaler()

    # Fit only on normal training data
    X_train_scaled = scaler.fit_transform(normal_train)

    # Transform validation and attack data
    X_validation_scaled = scaler.transform(normal_validation)
    X_attack_scaled = scaler.transform(attack_data)

    # Save scaler
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, SCALER_FILE)

    print("\nRIGSHIELD AI - TELEMETRY PREPROCESSING")
    print("=" * 50)

    print("Training shape:", X_train_scaled.shape)
    print("Validation shape:", X_validation_scaled.shape)
    print("Attack testing shape:", X_attack_scaled.shape)

    print("\nTraining feature means:")
    print(X_train_scaled.mean(axis=0))

    print("\nScaler saved at:", SCALER_FILE)

    return (
        X_train_scaled,
        X_validation_scaled,
        X_attack_scaled,
        scaler
    )


if __name__ == "__main__":
    preprocess_telemetry()
