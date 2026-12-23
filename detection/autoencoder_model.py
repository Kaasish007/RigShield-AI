
import joblib
from pathlib import Path

from sklearn.neural_network import MLPRegressor

from detection.telemetary_preprocess import preprocess_telemetry


# Project paths
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_FILE = MODEL_DIR / "process_autoencoder.pkl"


def train_autoencoder():

    # Step 1: Prepare all three datasets
    (
        X_train,
        X_validation,
        X_attack,
        scaler
    ) = preprocess_telemetry()

    # Step 2: Create Autoencoder model
    model = MLPRegressor(
        hidden_layer_sizes=(2,),
        activation="tanh",
        solver="adam",
        learning_rate_init=0.001,
        max_iter=2000,
        random_state=42,
        early_stopping=False
    )

    print("\nRIGSHIELD AI - AUTOENCODER TRAINING")
    print("=" * 50)

    # Step 3: Train using NORMAL data only
    print("\nTraining using normal telemetry...")

    model.fit(X_train, X_train)

    # Step 4: Save model and scaler
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    model_data = {
        "model": model,
        "scaler": scaler
    }

    joblib.dump(model_data, MODEL_FILE)

    # Step 5: Display training information
    print("\nAutoencoder training completed!")

    print("\nDataset information:")
    print("Training records:", len(X_train))
    print("Validation records:", len(X_validation))
    print("Attack testing records:", len(X_attack))

    print("\nModel information:")
    print("Training iterations:", model.n_iter_)
    print("Training loss:", model.loss_)

    print("\nModel saved at:", MODEL_FILE)

    return model, X_validation, X_attack, scaler


if __name__ == "__main__":
    train_autoencoder()
