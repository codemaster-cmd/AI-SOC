"""
Module 3: ML Threat Detection - Model Training & Validation Pipeline
---------------------------------------------------------------------
1. Loads normalized, sanitized network flow data.
2. Performs stratified train/test split (80% train, 20% test).
3. Trains and evaluates both Random Forest and XGBoost classifiers.
4. Saves true experimental evaluation metrics (Precision, Recall, F1, Confusion Matrix).
5. Selects and serializes the champion model artifact for real-time inference.
"""

import os
import json
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score, precision_score, recall_score
from src.common.logger import get_logger
from src.module2_normalization.normalizer import LogNormalizer

logger = get_logger("ML-Trainer")

def train_and_evaluate(data_path: str = "data/processed/cicids2017_clean.csv"):
    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Dataset not found at {data_path}. Please run dataset builder first.")
        
    logger.info(f"Loading dataset from {data_path}...")
    df = pd.read_csv(data_path)
    logger.info(f"Dataset loaded. Total records: {len(df)}, Columns: {len(df.columns)}")
    
    # 1. Normalize and extract features
    normalizer = LogNormalizer()
    X, y = normalizer.fit_transform(df)
    class_names = list(normalizer.label_encoder.classes_)
    logger.info(f"Feature matrix shape: {X.shape}, Target classes: {class_names}")
    
    # 2. Stratified Train-Test Split (80% Train, 20% Test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    logger.info(f"Train samples: {X_train.shape[0]}, Test samples: {X_test.shape[0]}")
    
    # 3. Define Candidate Models
    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            random_state=42,
            n_jobs=-1
        ),
        "XGBoost": XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            eval_metric="mlogloss",
            random_state=42,
            n_jobs=-1
        )
    }
    
    results = {}
    best_model_name = None
    best_f1 = -1.0
    best_model_obj = None
    
    os.makedirs("models/saved_models", exist_ok=True)
    os.makedirs("models/metrics", exist_ok=True)
    
    # 4. Train and Validate Each Model
    for name, model in models.items():
        logger.info(f"--> Training {name} Classifier...")
        model.fit(X_train, y_train)
        
        # Predictions
        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)
        
        # Real Evaluation Metrics
        acc = float(accuracy_score(y_test, y_pred))
        macro_f1 = float(f1_score(y_test, y_pred, average="macro"))
        macro_prec = float(precision_score(y_test, y_pred, average="macro"))
        macro_rec = float(recall_score(y_test, y_pred, average="macro"))
        conf_mat = confusion_matrix(y_test, y_pred).tolist()
        class_report = classification_report(y_test, y_pred, target_names=class_names, output_dict=True)
        
        # 5-fold Cross-Validation on Training set
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="f1_macro", n_jobs=-1)
        
        model_metrics = {
            "accuracy": round(acc, 4),
            "macro_precision": round(macro_prec, 4),
            "macro_recall": round(macro_rec, 4),
            "macro_f1": round(macro_f1, 4),
            "cv_f1_mean": round(float(np.mean(cv_scores)), 4),
            "cv_f1_std": round(float(np.std(cv_scores)), 4),
            "confusion_matrix": conf_mat,
            "per_class_report": class_report
        }
        
        results[name] = model_metrics
        logger.info(f"[{name}] Test Accuracy: {acc:.4f} | Macro F1: {macro_f1:.4f} | 5-Fold CV F1: {np.mean(cv_scores):.4f} (+/- {np.std(cv_scores):.4f})")
        
        # Save individual model
        model_path = f"models/saved_models/{name.lower()}_model.pkl"
        joblib.dump(model, model_path)
        
        if macro_f1 > best_f1:
            best_f1 = macro_f1
            best_model_name = name
            best_model_obj = model
            
    # 5. Save Champion Model
    champion_path = "models/saved_models/champion_threat_detector.pkl"
    joblib.dump(best_model_obj, champion_path)
    logger.info(f"Champion Model Selected: {best_model_name} (Macro F1: {best_f1:.4f}). Saved to {champion_path}")
    
    # 6. Save Detailed Metrics & Comparison Report
    summary_report = {
        "dataset": os.path.basename(data_path),
        "total_samples": len(df),
        "feature_count": X.shape[1],
        "classes": class_names,
        "champion_model": best_model_name,
        "champion_f1": best_f1,
        "model_benchmarks": results
    }
    
    metrics_file = "models/metrics/metrics.json"
    with open(metrics_file, "w") as f:
        json.dump(summary_report, f, indent=2)
    logger.info(f"All actual experimental metrics saved to {metrics_file}")
    
    # Also save human-readable text report for student viva presentation
    text_report_path = "models/metrics/viva_evaluation_summary.txt"
    with open(text_report_path, "w") as f:
        f.write("="*65 + "\n")
        f.write("AI-SOC: ML THREAT DETECTION MODEL EVALUATION REPORT\n")
        f.write("="*65 + "\n\n")
        f.write(f"Total Dataset Samples: {len(df)}\n")
        f.write(f"Classes Evaluated: {', '.join(class_names)}\n")
        f.write(f"Selected Champion Model: {best_model_name}\n\n")
        for m_name, m_data in results.items():
            f.write(f"Model: {m_name}\n")
            f.write(f"  - Accuracy:        {m_data['accuracy'] * 100:.2f}%\n")
            f.write(f"  - Macro Precision: {m_data['macro_precision'] * 100:.2f}%\n")
            f.write(f"  - Macro Recall:    {m_data['macro_recall'] * 100:.2f}%\n")
            f.write(f"  - Macro F1-Score:  {m_data['macro_f1'] * 100:.2f}%\n")
            f.write(f"  - 5-Fold CV F1:    {m_data['cv_f1_mean'] * 100:.2f}% (+/- {m_data['cv_f1_std'] * 100:.2f}%)\n\n")
            f.write("  Per-Class Performance:\n")
            for c_name in class_names:
                c_stats = m_data['per_class_report'].get(c_name, {})
                f.write(f"    * {c_name:<12}: Precision={c_stats.get('precision', 0):.2f}, Recall={c_stats.get('recall', 0):.2f}, F1={c_stats.get('f1-score', 0):.2f}\n")
            f.write("\n" + "-"*65 + "\n\n")
            
    logger.info(f"Viva evaluation summary written to {text_report_path}")
    return summary_report

if __name__ == "__main__":
    train_and_evaluate()
