
from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer

from detection.dataset_loader import load_dataset
from detection.feature_engineering import engineer_features


def preprocess_data():

    # Load and engineer the dataset
    dataset = load_dataset()
    engineered_data = engineer_features(dataset)

    if engineered_data.empty:
        raise ValueError("Dataset is empty.")

    # Separate features and target
    X = engineered_data.drop(columns=["label"])
    y = engineered_data["label"]

    # Check whether both classes are available
    if y.nunique() < 2:
        raise ValueError(
            "Both normal and suspicious records are required."
        )

    # Split data into training and testing sets
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    # Handle missing numeric values
    imputer = SimpleImputer(strategy="median")

    X_train = imputer.fit_transform(X_train)
    X_test = imputer.transform(X_test)

    print("\nRIGSHIELD AI - PREPROCESSING")

    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))

    print("\nTraining label distribution:")
    print(y_train.value_counts())

    print("\nTesting label distribution:")
    print(y_test.value_counts())

    print("\nPreprocessing completed.")

    return X_train, X_test, y_train, y_test, imputer


if __name__ == "__main__":

    preprocess_data()
