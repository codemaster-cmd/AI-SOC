"""
Training Module for Machine Learning Threat Detection
------------------------------------------------------
Trains and evaluates three distinct classifiers on the preprocessed CIC-IDS2017 dataset:
1. Logistic Regression (Linear baseline)
2. Random Forest (Bagging ensemble)
3. XGBoost (Gradient boosting ensemble)

Guarantees:
- Exactly the same stratified train/test split.
- Zero data leakage (test set was held out and untouched by SMOTE or scaling).
- Purely empirical evaluation without fabricated or hardcoded metrics.
"""

import os
import shutil
import joblib
import numpy as np
from typing import Dict, Any
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from src.common.logger import get_logger
from ml.evaluate import evaluate_model, save_evaluation_reports

logger = get_logger("MLTrainer")

def train_all_models(
    processed_data_dir: str = "data/processed",
    encoders_dir: str = "models/encoders",
    models_output_dir: str = "ml/models",
    reports_output_dir: str = "ml/reports"
) -> Dict[str, Any]:
    """
    Loads preprocessed partitions, trains all three classifiers, and generates reports.
    """
    logger.info("=" * 70)
    logger.info("PHASE 2: ML THREAT DETECTION MODEL TRAINING & COMPARISON")
    logger.info("=" * 70)

    # 1. Verify existence of preprocessed dataset partitions
    train_npz = os.path.join(processed_data_dir, "train_data.npz")
    test_npz = os.path.join(processed_data_dir, "test_data.npz")

    if not os.path.exists(train_npz) or not os.path.exists(test_npz):
        raise FileNotFoundError(
            f"Preprocessed datasets not found in '{processed_data_dir}'. "
            "Please run 'python run_preprocessing.py --run' first."
        )

    # 2. Load Partitions
    logger.info("Loading preprocessed training and test partitions...")
    train_data = np.load(train_npz)
    test_data = np.load(test_npz)

    X_train, y_train = train_data["X_train"], train_data["y_train"]
    X_test, y_test = test_data["X_test"], test_data["y_test"]

    logger.info(f"Training partition: X_train={X_train.shape}, y_train={y_train.shape} (SMOTE applied)")
    logger.info(f"Testing partition:  X_test={X_test.shape}, y_test={y_test.shape} (Untouched authentic distribution)")

    # 3. Load Label Encoder and Feature Names
    label_encoder_path = os.path.join(encoders_dir, "label_encoder.pkl")
    feature_names_path = os.path.join(encoders_dir, "feature_names.pkl")

    if not os.path.exists(label_encoder_path):
        raise FileNotFoundError(f"Label encoder not found at {label_encoder_path}.")

    label_encoder = joblib.load(label_encoder_path)
    class_names = list(label_encoder.classes_)
    logger.info(f"Target classes ({len(class_names)}): {class_names}")

    os.makedirs(models_output_dir, exist_ok=True)
    os.makedirs(reports_output_dir, exist_ok=True)

    # 4. Define the Three Models
    models = {
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            C=1.0,
            solver="lbfgs",
            random_state=42
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1
        ),
        "XGBoost": XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="mlogloss",
            random_state=42,
            n_jobs=-1
        )
    }

    all_metrics = {}

    # 5. Train and Evaluate each Model
    for model_name, model in models.items():
        logger.info("-" * 70)
        logger.info(f"Training Model: {model_name}...")
        model.fit(X_train, y_train)
        logger.info(f"Training completed for {model_name}.")

        # Evaluate on the holdout test set
        metrics = evaluate_model(
            model=model,
            X_test=X_test,
            y_test=y_test,
            class_names=class_names,
            model_name=model_name
        )
        all_metrics[model_name] = metrics

        # Save individual model
        clean_name = model_name.lower().replace(" ", "_")
        model_file = os.path.join(models_output_dir, f"{clean_name}.pkl")
        joblib.dump(model, model_file)
        logger.info(f"Saved {model_name} artifact to '{model_file}'.")

    # 6. Copy encoders into ml/models/ for self-contained inference
    for encoder_file in ["scaler.pkl", "label_encoder.pkl", "feature_names.pkl", "imputation_values.pkl"]:
        src = os.path.join(encoders_dir, encoder_file)
        dst = os.path.join(models_output_dir, encoder_file)
        if os.path.exists(src):
            shutil.copy(src, dst)
    logger.info(f"Copied preprocessing encoders into '{models_output_dir}'.")

    # 7. Save comprehensive evaluation reports
    save_evaluation_reports(all_metrics, output_dir=reports_output_dir, class_names=class_names)

    # 8. Identify the best model based on actual macro F1-Score
    best_model_name = max(all_metrics, key=lambda k: all_metrics[k]["macro_f1"])
    best_f1 = all_metrics[best_model_name]["macro_f1"]
    logger.info("=" * 70)
    logger.info(f"EXPERIMENTAL WINNER: {best_model_name} (Macro F1: {best_f1*100:.2f}%)")
    logger.info(f"All reports written to '{reports_output_dir}'.")
    logger.info("=" * 70)

    return all_metrics

if __name__ == "__main__":
    train_all_models()
