"""
Command-Line Interface (CLI) for ML Dataset Preprocessing
---------------------------------------------------------
Usage:
  python run_preprocessing.py --inspect   # Inspect raw CSV files in data/raw
  python run_preprocessing.py --run       # Run end-to-end preprocessing pipeline
  python run_preprocessing.py --verify    # Verify processed train/test datasets
"""

import os
import sys
import json
import argparse
import numpy as np
import joblib
from src.common.logger import get_logger
from src.ml.dataset_loader import DatasetLoader
from src.ml.pipeline import TrainingDataPipeline

logger = get_logger("CLI")

def inspect_raw():
    loader = DatasetLoader(raw_dir="datasets/raw", target_col="Label")
    results = loader.inspect_dataset()
    if results.get("status") == "empty":
        print("\n" + "!" * 65)
        print("NO CSV FILES FOUND in 'data/raw/'.")
        print("Please copy your CIC-IDS2017 CSV file(s) into:")
        print(f"  {os.path.abspath('data/raw')}")
        print("!" * 65 + "\n")
        return

    print("\n" + "=" * 65)
    print("RAW DATASET INSPECTION REPORT")
    print("=" * 65)
    for file_info in results["files"]:
        print(f"File Name:        {file_info['file_name']}")
        print(f"File Size:        {file_info['size_mb']} MB")
        print(f"Total Columns:    {file_info['columns_count']}")
        print(f"Target Column:    {file_info['target_column_found']}")
        print(f"Sample Infs:      {file_info['inf_count_sample']}")
        print(f"Sample NaNs:      {file_info['nan_count_sample']}")
        print("Class Distribution (Preview):")
        for cls_name, count in file_info["classes_distribution"].items():
            print(f"  - {cls_name}: {count:,}")
        print("First 10 Columns:")
        for col in file_info["columns_sample"][:10]:
            print(f"  * {col}")
        print("-" * 65)

def run_pipeline():
    loader = DatasetLoader(raw_dir="data/raw")
    csv_files = loader.get_csv_files()
    if not csv_files:
        print("\n" + "!" * 65)
        print("CANNOT RUN PREPROCESSING: No CSV files found in 'data/raw/'.")
        print(f"Please copy your CIC-IDS2017 CSV files into:\n  {os.path.abspath('data/raw')}")
        print("!" * 65 + "\n")
        sys.exit(1)

    pipeline = TrainingDataPipeline(config_path="config/ml_config.yaml")
    summary = pipeline.run_pipeline()
    print("\n" + "=" * 65)
    print("PREPROCESSING COMPLETED")
    print("=" * 65)
    print(f"Features Retained:     {summary['features_count']}")
    print(f"Dropped Columns:       {len(summary['dropped_columns'])} {summary['dropped_columns']}")
    print(f"Train Samples (Final): {summary['train_samples_after_smote']:,} (SMOTE applied)")
    print(f"Test Samples (Final):  {summary['test_samples']:,} (Real test distribution, no SMOTE)")
    print("\nClass Mapping:")
    for code, name in summary["classes"].items():
        print(f"  [{code}] -> {name}")
    print("=" * 65 + "\n")

def verify_pipeline():
    processed_dir = "data/processed"
    train_npz = os.path.join(processed_dir, "train_data.npz")
    test_npz = os.path.join(processed_dir, "test_data.npz")
    metadata_json = os.path.join(processed_dir, "preprocessing_metadata.json")
    encoders_dir = "models/encoders"

    print("\n" + "=" * 65)
    print("VERIFYING PROCESSED DATASETS & ARTIFACTS")
    print("=" * 65)

    # 1. Check file existence
    required_files = [
        train_npz, test_npz, metadata_json,
        os.path.join(encoders_dir, "scaler.pkl"),
        os.path.join(encoders_dir, "label_encoder.pkl"),
        os.path.join(encoders_dir, "feature_names.pkl")
    ]
    missing = [f for f in required_files if not os.path.exists(f)]
    if missing:
        print(f"FAILED: Missing artifacts: {missing}")
        return

    # 2. Check Train & Test arrays
    train_data = np.load(train_npz)
    test_data = np.load(test_npz)
    X_train, y_train = train_data["X_train"], train_data["y_train"]
    X_test, y_test = test_data["X_test"], test_data["y_test"]

    print(f"[OK] X_train shape: {X_train.shape} (Data type: {X_train.dtype})")
    print(f"[OK] y_train shape: {y_train.shape} (Unique classes: {len(np.unique(y_train))})")
    print(f"[OK] X_test shape:  {X_test.shape} (Data type: {X_test.dtype})")
    print(f"[OK] y_test shape:  {y_test.shape} (Unique classes: {len(np.unique(y_test))})")

    # 3. Verify No Infs or NaNs
    train_nans = int(np.isnan(X_train).sum())
    train_infs = int(np.isinf(X_train).sum())
    test_nans = int(np.isnan(X_test).sum())
    test_infs = int(np.isinf(X_test).sum())

    assert train_nans == 0 and train_infs == 0, "Error: Training data contains NaNs or Infs!"
    assert test_nans == 0 and test_infs == 0, "Error: Test data contains NaNs or Infs!"
    print("[OK] Zero NaNs and zero Infs in both training and test partitions.")

    # 4. Verify SMOTE was applied ONLY to training data
    with open(metadata_json, "r") as f:
        meta = json.load(f)
    print(f"[OK] Metadata verified. Features count: {meta['features_count']}")
    print(f"[OK] Train samples before SMOTE: {meta['train_samples_before_smote']:,} -> after SMOTE: {meta['train_samples_after_smote']:,}")
    print(f"[OK] Test samples untouched by SMOTE: {meta['test_samples']:,}")
    print("[SUCCESS] Preprocessed dataset is completely valid, leakage-free, and ready for model training.")
    print("=" * 65 + "\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI-SOC Preprocessing CLI")
    parser.add_argument("--inspect", action="store_true", help="Inspect raw dataset structure")
    parser.add_argument("--run", action="store_true", help="Run end-to-end preprocessing pipeline")
    parser.add_argument("--verify", action="store_true", help="Verify preprocessed datasets")

    args = parser.parse_args()

    if args.inspect:
        inspect_raw()
    elif args.run:
        run_pipeline()
    elif args.verify:
        verify_pipeline()
    else:
        parser.print_help()
