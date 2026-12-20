
import joblib
import pandas as pd

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
MODEL_FILE = BASE_DIR / "models" / "intrusion_model.pkl"


def load_model():

    if not MODEL_FILE.exists():
        raise FileNotFoundError(
            "Trained model not found. Run train_model.py first."
        )

    model_data = joblib.load(MODEL_FILE)

    return model_data["model"], model_data["imputer"]


def predict_event(event):

    model, imputer = load_model()

    # Convert raw event into model features
    source_ip = event.get("source_ip", "")

    features = {
        "request_count": event.get("request_count"),
        "register_address": event.get("register_address"),
        "is_write": int(
            event.get("operation", "").upper() == "WRITE"
        ),
        "source_is_authorized": int(
            source_ip == "192.0.2.20"
        ),
        "has_request_count": int(
            event.get("request_count") is not None
        ),
        "has_register_address": int(
            event.get("register_address") is not None
        )
    }

    feature_order = [
        "request_count",
        "register_address",
        "is_write",
        "source_is_authorized",
        "has_request_count",
        "has_register_address"
    ]

    input_data = pd.DataFrame(
        [features],
        columns=feature_order
    )

    # Apply the same imputation learned during training
    input_data = imputer.transform(input_data)

    prediction = model.predict(input_data)[0]
    probability = model.predict_proba(input_data)[0]

    result = {
        "prediction": (
            "Suspicious" if prediction == 1 else "Normal"
        ),
        "confidence": round(float(max(probability)) * 100, 2)
    }

    return result


if __name__ == "__main__":

    sample_event = {
        "source_ip": "192.0.2.50",
        "request_count": 150,
        "operation": "WRITE",
        "register_address": 0
    }

    result = predict_event(sample_event)

    print("\nRIGSHIELD AI - INTRUSION PREDICTION")
    print("Prediction:", result["prediction"])
    print("Confidence:", result["confidence"], "%")
