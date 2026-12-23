
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

from detection.train_model import train_model


def evaluate_model():

    # Train the model and obtain unseen test records
    model, X_test, y_test = train_model()

    # Predict test labels
    predictions = model.predict(X_test)

    # Calculate evaluation metrics
    accuracy = accuracy_score(y_test, predictions)

    print("\nRIGSHIELD AI - MODEL EVALUATION")

    print("\nAccuracy:")
    print(f"{accuracy * 100:.2f}%")

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Normal", "Suspicious"],
            zero_division=0
        )
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))


if __name__ == "__main__":
    evaluate_model()

