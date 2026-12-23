
import joblib
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier

from detection.preprocess import preprocess_data


# Model storage directory
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "intrusion_model.pkl"


def train_model():

    # Get preprocessed training and testing data
    X_train, X_test, y_train, y_test, imputer = preprocess_data()

    # Create Random Forest model
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        class_weight="balanced",
        random_state=42
    )

    # Train the model
    print("\nTraining Random Forest model...")

    model.fit(X_train, y_train)

    # Save model and preprocessing object together
    model_data = {
        "model": model,
        "imputer": imputer
    }

    joblib.dump(model_data, MODEL_FILE)

    print("\nTraining completed successfully!")
    print("Model saved at:", MODEL_FILE)

    return model, X_test, y_test


if __name__ == "__main__":

    train_model()
