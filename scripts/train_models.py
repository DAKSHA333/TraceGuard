from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_FILE = PROJECT_ROOT / "data" / "traceguard_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "models"
TARGET_COLUMN = "decision"
RANDOM_STATE = 42


def main() -> None:
    dataset = load_dataset(DATASET_FILE)
    feature_columns = numeric_feature_columns(dataset)

    if not feature_columns:
        raise ValueError("No numeric feature columns found in dataset.")

    x = dataset[feature_columns].copy()
    y, label_encoder = encode_labels(dataset[TARGET_COLUMN])

    x_train, x_test, y_train, y_test = split_dataset(x, y)

    models = {
        "Logistic Regression": build_logistic_regression(feature_columns),
        "Random Forest": build_random_forest(feature_columns),
    }

    trained_models = {}

    for model_name, model in models.items():
        print_section(model_name)
        model.fit(x_train, y_train)
        evaluate_model(model, x_test, y_test, label_encoder)
        trained_models[model_name] = model

        if model_name == "Random Forest":
            print_feature_importance(model, feature_columns)

    save_model(
        MODELS_DIR / "logistic_regression.pkl",
        trained_models["Logistic Regression"],
        label_encoder,
        feature_columns,
    )
    save_model(
        MODELS_DIR / "random_forest.pkl",
        trained_models["Random Forest"],
        label_encoder,
        feature_columns,
    )


def load_dataset(dataset_file: Path) -> pd.DataFrame:
    if not dataset_file.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_file}. Run python scripts/export_dataset.py first."
        )

    dataset = pd.read_csv(dataset_file)

    if TARGET_COLUMN not in dataset.columns:
        raise ValueError(f'Dataset is missing required target column "{TARGET_COLUMN}".')

    dataset = dataset.dropna(subset=[TARGET_COLUMN])
    dataset[TARGET_COLUMN] = dataset[TARGET_COLUMN].astype(str)

    if dataset.empty:
        raise ValueError("Dataset is empty after removing rows without labels.")

    return dataset


def numeric_feature_columns(dataset: pd.DataFrame) -> list[str]:
    numeric_dataset = dataset.drop(columns=[TARGET_COLUMN]).apply(
        pd.to_numeric,
        errors="coerce",
    )

    for column in numeric_dataset.columns:
        dataset[column] = numeric_dataset[column]

    return list(numeric_dataset.columns)


def encode_labels(labels: pd.Series) -> tuple[pd.Series, LabelEncoder]:
    label_encoder = LabelEncoder()
    encoded_labels = label_encoder.fit_transform(labels)
    return pd.Series(encoded_labels), label_encoder


def split_dataset(
    features: pd.DataFrame,
    labels: pd.Series,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    stratify = labels if labels.value_counts().min() >= 2 else None

    return train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=stratify,
    )


def build_logistic_regression(feature_columns: list[str]) -> Pipeline:
    # Impute and scale numeric features before fitting the linear classifier.
    preprocessing = ColumnTransformer(
        transformers=[
            (
                "numeric",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scaler", StandardScaler()),
                    ]
                ),
                feature_columns,
            )
        ]
    )

    return Pipeline(
        steps=[
            ("preprocessing", preprocessing),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )


def build_random_forest(feature_columns: list[str]) -> Pipeline:
    # Random Forest does not need scaling, but missing values are still handled.
    preprocessing = ColumnTransformer(
        transformers=[
            (
                "numeric",
                SimpleImputer(strategy="median"),
                feature_columns,
            )
        ]
    )

    return Pipeline(
        steps=[
            ("preprocessing", preprocessing),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=200,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )


def evaluate_model(
    model: Pipeline,
    x_test: pd.DataFrame,
    y_test: pd.Series,
    label_encoder: LabelEncoder,
) -> None:
    predictions = model.predict(x_test)
    labels = list(range(len(label_encoder.classes_)))

    print(f"Accuracy: {accuracy_score(y_test, predictions):.4f}")
    print(f"Precision: {precision_score(y_test, predictions, average='weighted', zero_division=0):.4f}")
    print(f"Recall: {recall_score(y_test, predictions, average='weighted', zero_division=0):.4f}")
    print(f"F1 score: {f1_score(y_test, predictions, average='weighted', zero_division=0):.4f}")
    print("\nClassification report:")
    print(
        classification_report(
            y_test,
            predictions,
            labels=labels,
            target_names=label_encoder.classes_,
            zero_division=0,
        )
    )
    print("Confusion matrix:")
    print(pd.DataFrame(
        confusion_matrix(y_test, predictions, labels=labels),
        index=[f"actual_{label}" for label in label_encoder.classes_],
        columns=[f"pred_{label}" for label in label_encoder.classes_],
    ))


def print_feature_importance(model: Pipeline, feature_columns: list[str]) -> None:
    classifier = model.named_steps["classifier"]
    importances = classifier.feature_importances_
    ranked_features = sorted(
        zip(feature_columns, importances, strict=True),
        key=lambda item: item[1],
        reverse=True,
    )

    print("\nRandom Forest feature importance:")
    for feature_name, importance in ranked_features:
        print(f"  {feature_name}: {importance:.4f}")


def save_model(
    output_file: Path,
    model: Pipeline,
    label_encoder: LabelEncoder,
    feature_columns: list[str],
) -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "label_encoder": label_encoder,
            "feature_columns": feature_columns,
            "project": "TraceGuard",
        },
        output_file,
    )
    print(f"\nSaved model: {output_file}")


def print_section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


if __name__ == "__main__":
    main()
