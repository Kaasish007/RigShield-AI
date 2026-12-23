
import joblib
from pathlib import Path

from sklearn.neural_network import MLPRegressor

from detection.telemetary_preprocess import preprocess_telemetry


BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_FILE = MODEL_DIR / "process_autoencoder.pkl"


def train_autoencoder():

    # Prepare normal training, validation and attack datasets
    (
        X_train,
        X_validation,
        X_attack,
        scaler
    ) = preprocess_telemetry()

    # Create Autoencoder model
    model = MLPRegressor(
        hidden_layer_sizes=(2,),
        activation="tanh",
        solver="adam",
        learning_rate_init=0.001,
        max_iter=2000,
        random_state=42
    )

    print("\nTraining RigShield Process Autoencoder...")

    # Train using normal data only
    model.fit(X_train, X_train)

    # Save trained model
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    model_data = {
        "model": model,
        "scaler": scaler
    }

    joblib.dump(model_data, MODEL_FILE)

    print("\nAutoencoder training completed!")

    print("Training records:", len(X_train))
    print("Validation records:", len(X_validation))
    print("Attack testing records:", len(X_attack))

    print("Training iterations:", model.n_iter_)
    print("Training loss:", model.loss_)

    print("\nModel saved at:", MODEL_FILE)

    return model, X_validation, X_attack


if __name__ == "__main__":
    train_autoencoder()
