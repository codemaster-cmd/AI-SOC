"""
Evaluation Module for Machine Learning Threat Detection Models
--------------------------------------------------------------
Calculates actual empirical metrics on the untouched test set:
- Accuracy
- Macro & Weighted Precision
- Macro & Weighted Recall
- Macro & Weighted F1-Score
- Multi-class ROC-AUC (One-vs-Rest)
- Matthews Correlation Coefficient (MCC)
- Confusion Matrices (saved as CSV and readable text)
"""

import os
import json
import numpy as np
import pandas as pd
from typing import Dict, Any, List
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    matthews_corrcoef,
    confusion_matrix,
    classification_report
)
from src.common.logger import get_logger

logger = get_logger("MLEvaluator")

def evaluate_model(
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: List[str],
    model_name: str
) -> Dict[str, Any]:
    """
    Evaluates a trained classifier on the holdout test set without fabricating metrics.
    """
    logger.info(f"Evaluating {model_name} on untouched test set ({len(y_test):,} samples)...")
    
    # Generate predictions
    y_pred = model.predict(X_test)
    
    # Probabilities for ROC-AUC
    y_prob = None
    if hasattr(model, "predict_proba"):
        try:
            y_prob = model.predict_proba(X_test)
        except Exception as e:
            logger.warning(f"Could not compute predict_proba for {model_name}: {e}")

    # 1. Accuracy
    acc = float(accuracy_score(y_test, y_pred))

    # 2. Precision
    macro_prec = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
    weighted_prec = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))

    # 3. Recall
    macro_rec = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
    weighted_rec = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))

    # 4. F1 Score
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

    # 5. Matthews Correlation Coefficient (MCC)
    mcc = float(matthews_corrcoef(y_test, y_pred))

    # 6. ROC-AUC (Multi-class One-vs-Rest)
    roc_auc = None
    if y_prob is not None:
        try:
            roc_auc = float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="macro"))
        except Exception as e:
            logger.warning(f"ROC-AUC computation skipped for {model_name}: {e}")

    # 7. Confusion Matrix
    cm = confusion_matrix(y_test, y_pred)
    cm_dict = {
        "classes": class_names,
        "matrix": cm.tolist()
    }

    # 8. Detailed Classification Report
    report_dict = classification_report(
        y_test, y_pred, target_names=class_names, output_dict=True, zero_division=0
    )

    metrics = {
        "model_name": model_name,
        "test_samples": int(len(y_test)),
        "accuracy": round(acc, 4),
        "macro_precision": round(macro_prec, 4),
        "weighted_precision": round(weighted_prec, 4),
        "macro_recall": round(macro_rec, 4),
        "weighted_recall": round(weighted_rec, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "matthews_corrcoef": round(mcc, 4),
        "roc_auc_ovr_macro": round(roc_auc, 4) if roc_auc is not None else "N/A",
        "confusion_matrix": cm_dict,
        "per_class_metrics": report_dict
    }

    logger.info(f"[{model_name}] Accuracy: {acc*100:.2f}% | Macro F1: {macro_f1*100:.2f}% | MCC: {mcc:.4f} | ROC-AUC: {roc_auc if roc_auc else 'N/A'}")
    return metrics

def save_evaluation_reports(
    all_metrics: Dict[str, Dict[str, Any]],
    output_dir: str = "ml/reports",
    class_names: List[str] = None
):
    """
    Saves JSON and formatted text reports for external viva defense review.
    """
    os.makedirs(output_dir, exist_ok=True)
    
    # 1. Save machine-readable JSON
    json_path = os.path.join(output_dir, "evaluation_metrics.json")
    with open(json_path, "w") as f:
        json.dump(all_metrics, f, indent=2)
    logger.info(f"Saved evaluation metrics to '{json_path}'.")

    # 2. Save individual confusion matrix CSVs
    for m_name, m_data in all_metrics.items():
        cm = np.array(m_data["confusion_matrix"]["matrix"])
        classes = m_data["confusion_matrix"]["classes"]
        df_cm = pd.DataFrame(cm, index=[f"True_{c}" for c in classes], columns=[f"Pred_{c}" for c in classes])
        cm_csv_path = os.path.join(output_dir, f"confusion_matrix_{m_name.lower().replace(' ', '_')}.csv")
        df_cm.to_csv(cm_csv_path)

    # 3. Save comprehensive readable summary report for student viva defense
    txt_path = os.path.join(output_dir, "model_comparison_report.txt")
    with open(txt_path, "w") as f:
        f.write("=" * 80 + "\n")
        f.write("AI-SOC: MACHINE LEARNING THREAT DETECTION - MODEL COMPARISON REPORT\n")
        f.write("=" * 80 + "\n\n")
        f.write("Evaluation Protocol:\n")
        f.write("  - Dataset: CIC-IDS2017 Preprocessed\n")
        f.write("  - Same Stratified Train/Test Split (80% Train / 20% Test)\n")
        f.write("  - SMOTE applied ONLY on Training Data; Test set is authentic and untouched.\n\n")

        # Summary Table Header
        f.write(f"{'Model':<22} | {'Accuracy':<9} | {'Macro F1':<9} | {'Macro Prec':<10} | {'Macro Rec':<9} | {'MCC':<8} | {'ROC-AUC':<8}\n")
        f.write("-" * 88 + "\n")
        for m_name, d in all_metrics.items():
            f.write(f"{m_name:<22} | {d['accuracy']*100:>8.2f}% | {d['macro_f1']*100:>8.2f}% | {d['macro_precision']*100:>9.2f}% | {d['macro_recall']*100:>8.2f}% | {d['matthews_corrcoef']:>8.4f} | {str(d['roc_auc_ovr_macro']):>8}\n")
        f.write("-" * 88 + "\n\n")

        # Detailed breakdown per model
        for m_name, d in all_metrics.items():
            f.write(f"MODEL: {m_name}\n")
            f.write("~" * 60 + "\n")
            f.write(f"  - Accuracy:                        {d['accuracy']*100:.2f}%\n")
            f.write(f"  - Macro F1-Score:                  {d['macro_f1']*100:.2f}%\n")
            f.write(f"  - Weighted F1-Score:               {d['weighted_f1']*100:.2f}%\n")
            f.write(f"  - Matthews Correlation Coeff (MCC):{d['matthews_corrcoef']:.4f}\n")
            f.write(f"  - ROC-AUC (One-vs-Rest Macro):     {d['roc_auc_ovr_macro']}\n\n")
            
            f.write("  Per-Class Performance:\n")
            for c_name in d["confusion_matrix"]["classes"]:
                stats = d["per_class_metrics"].get(c_name, {})
                f.write(f"    * {c_name:<16}: Precision={stats.get('precision', 0.0):.4f}, Recall={stats.get('recall', 0.0):.4f}, F1={stats.get('f1-score', 0.0):.4f}, Support={stats.get('support', 0):,}\n")
            
            f.write("\n  Confusion Matrix (Rows = Actual, Columns = Predicted):\n")
            classes = d["confusion_matrix"]["classes"]
            header_str = "    " + "".join([f"{c[:10]:>12}" for c in classes])
            f.write(header_str + "\n")
            for i, row in enumerate(d["confusion_matrix"]["matrix"]):
                row_str = f"    {classes[i][:10]:<10}: " + "".join([f"{val:>10,}" for val in row])
                f.write(row_str + "\n")
            f.write("\n" + "=" * 80 + "\n\n")

    logger.info(f"Saved human-readable viva report to '{txt_path}'.")
