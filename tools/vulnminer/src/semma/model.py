"""Entrenamiento, ajuste reproducible y selección del clasificador SEMMA."""

from __future__ import annotations

import hashlib
import json
import os
import time

import joblib
import pandas as pd
import sklearn
from scipy.sparse import vstack
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import GridSearchCV, PredefinedSplit
from sklearn.preprocessing import LabelEncoder
from sklearn.svm import LinearSVC

from src.semma.modify import build_preprocessing_pipeline

RANDOM_SEED = 42
SCORING = "f1_macro"
MIN_VALIDATION_F1_GAIN = 0.02


def _dataset_hash(dataset: pd.DataFrame) -> str:
    values = "".join(dataset["content_hash"].astype(str).sort_values())
    return hashlib.sha256(values.encode("utf-8")).hexdigest()


def _candidates() -> dict[str, tuple[object, dict[str, list[object]]]]:
    return {
        "Random_Forest": (
            RandomForestClassifier(class_weight="balanced", random_state=RANDOM_SEED, n_jobs=-1),
            {"n_estimators": [100, 150], "max_depth": [None, 25], "min_samples_split": [2, 4]},
        ),
        "Support_Vector_Machine": (
            CalibratedClassifierCV(LinearSVC(class_weight="balanced", random_state=RANDOM_SEED, max_iter=5000)),
            {"estimator__C": [0.5, 1.0, 2.0]},
        ),
        "Logistic_Regression": (
            LogisticRegression(class_weight="balanced", random_state=RANDOM_SEED, max_iter=2000),
            {"C": [0.5, 1.0, 2.0]},
        ),
    }


def run_model_phase() -> None:
    """Selecciona el modelo con mejor Macro F1 sobre el conjunto de validación."""
    train_df = pd.read_csv("data/processed/train.csv")
    validation_df = pd.read_csv("data/processed/val.csv")
    pipeline = build_preprocessing_pipeline()
    encoder = LabelEncoder()

    train_labels = encoder.fit_transform(train_df["category"])
    validation_labels = encoder.transform(validation_df["category"])
    train_features = pipeline.fit_transform(train_df["code_snippet"])
    validation_features = pipeline.transform(validation_df["code_snippet"])

    search_features = vstack([train_features, validation_features])
    search_labels = list(train_labels) + list(validation_labels)
    validation_fold = [-1] * len(train_df) + [0] * len(validation_df)
    validation_split = PredefinedSplit(validation_fold)
    results = []
    tuned_models = {}

    for name, (model, parameters) in _candidates().items():
        started_at = time.perf_counter()
        search = GridSearchCV(
            estimator=model,
            param_grid=parameters,
            scoring=SCORING,
            cv=validation_split,
            n_jobs=-1,
            refit=False,
        )
        search.fit(search_features, search_labels)
        tuned = clone(model).set_params(**search.best_params_)
        tuned.fit(train_features, train_labels)
        predictions = tuned.predict(validation_features)
        result = {
            "model_name": name,
            "best_params": search.best_params_,
            "train_time_sec": round(time.perf_counter() - started_at, 4),
            "val_accuracy": round(accuracy_score(validation_labels, predictions), 4),
            "val_macro_f1": round(f1_score(validation_labels, predictions, average="macro"), 4),
            "val_weighted_f1": round(f1_score(validation_labels, predictions, average="weighted"), 4),
        }
        results.append(result)
        tuned_models[name] = tuned

    champion = max(results, key=lambda result: result["val_macro_f1"])
    metadata_path = "models/model_metadata.json"
    if os.path.exists(metadata_path):
        with open(metadata_path, "r", encoding="utf-8") as file:
            incumbent_metadata = json.load(file)
        incumbent_name = incumbent_metadata.get("champion_model")
        incumbent_result = next(
            (
                result
                for result in incumbent_metadata.get("comparison_results", [])
                if result.get("model_name") == incumbent_name
            ),
            None,
        )
        if incumbent_result:
            results.append(incumbent_result)
            minimum_candidate_score = incumbent_result["val_macro_f1"] + MIN_VALIDATION_F1_GAIN
            if champion["val_macro_f1"] < minimum_candidate_score:
                os.makedirs("reports", exist_ok=True)
                with open("reports/model_comparison.json", "w", encoding="utf-8") as file:
                    json.dump({"selection_metric": SCORING, "results": results}, file, indent=2)
                print(
                    "No se adopta el modelo candidato: no supera el Macro F1 de validación "
                    f"vigente por al menos {MIN_VALIDATION_F1_GAIN:.2f} "
                    f"({champion['val_macro_f1']:.4f} < {minimum_candidate_score:.4f})."
                )
                return

    champion_name = champion["model_name"]
    combined_df = pd.concat([train_df, validation_df], ignore_index=True)
    final_pipeline = build_preprocessing_pipeline()
    combined_features = final_pipeline.fit_transform(combined_df["code_snippet"])
    final_encoder = LabelEncoder().fit(combined_df["category"])
    final_labels = final_encoder.transform(combined_df["category"])
    final_model = clone(tuned_models[champion_name]).fit(combined_features, final_labels)

    os.makedirs("models", exist_ok=True)
    joblib.dump(final_pipeline, "models/feature_pipeline.joblib")
    joblib.dump(final_encoder, "models/label_encoder.joblib")
    joblib.dump(final_model, "models/vulnerability_classifier.joblib")
    for name, model in tuned_models.items():
        joblib.dump(model, f"models/{name.lower()}_model.joblib")

    metadata = {
        "champion_model": champion_name,
        "selection_metric": "validation_macro_f1",
        "random_seed": RANDOM_SEED,
        "dataset_hash": _dataset_hash(combined_df),
        "split_strategy": "grouped_base_split_plus_train_only_multilanguage",
        "scikit_learn_version": sklearn.__version__,
        "training_records": len(combined_df),
        "training_languages": sorted(combined_df["language"].unique().tolist()),
        "additional_multilanguage_training_records": int(
            (combined_df["source"] == "Controlled_Multilanguage_Lab").sum()
        ),
        "test_set_used_for_selection": False,
        "comparison_results": results,
        "total_classes": len(final_encoder.classes_),
        "classes": list(final_encoder.classes_),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open("models/model_metadata.json", "w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=2, ensure_ascii=False)
    os.makedirs("reports", exist_ok=True)
    with open("reports/model_comparison.json", "w", encoding="utf-8") as file:
        json.dump({"selection_metric": SCORING, "results": results}, file, indent=2, ensure_ascii=False)
    print(f"Modelo seleccionado: {champion_name} ({champion['val_macro_f1']:.4f} Macro F1)")


if __name__ == "__main__":
    run_model_phase()
