"""
Training Data Preparation Pipeline Module
------------------------------------------
Responsible for:
1. Orchestrating dataset loading and preprocessing.
2. Stratified train/test split to maintain authentic attack class ratios.
3. Preventing data leakage by fitting Scaler & Encoders ONLY on the training split.
4. Applying SMOTE (Synthetic Minority Over-sampling) ONLY to X_train, y_train.
5. Saving processed train/test partitions, scalers, and metadata for future model training.
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any, Optional
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, RobustScaler, MinMaxScaler, LabelEncoder
from imblearn.over_sampling import SMOTE
from src.common.logger import get_logger
from src.ml.dataset_loader import DatasetLoader
from src.ml.preprocessor import Preprocessor

logger = get_logger("MLPipeline")

class TrainingDataPipeline:
    def __init__(self, config_path: str = "config/ml_config.yaml"):
        self.config_path = config_path
        self.config = self._load_config()
        
        # Instantiate Loader and Preprocessor
        self.loader = DatasetLoader(
            raw_dir=self.config["paths"]["raw_data_dir"],
            target_col=self.config["dataset"]["target_column"]
        )
        self.preprocessor = Preprocessor(
            irrelevant_columns=self.config["dataset"]["irrelevant_columns"],
            target_column=self.config["dataset"]["target_column"],
            impute_strategy=self.config["preprocessing"]["nan_impute_strategy"]
        )
        
        self.scaler = None
        self.label_encoder = None
        self.feature_names = []

    def _load_config(self) -> Dict[str, Any]:
        """Load YAML configuration or fall back to sensible defaults."""
        import yaml
        if os.path.exists(self.config_path):
            with open(self.config_path, "r", encoding="utf-8-sig") as f:
                return yaml.safe_load(f)
        logger.warning(f"Config file not found at {self.config_path}. Using internal defaults.")
        return {
            "paths": {
                "raw_data_dir": "data/raw",
                "processed_data_dir": "data/processed",
                "encoders_dir": "models/encoders"
            },
            "dataset": {
                "target_column": "Label",
                "irrelevant_columns": ["Flow ID", "Source IP", "Destination IP", "Timestamp"]
            },
            "preprocessing": {
                "remove_duplicates": True,
                "handle_inf_nan": True,
                "nan_impute_strategy": "median",
                "test_size": 0.2,
                "random_state": 42,
                "feature_scaling": True,
                "scaler_type": "standard",
                "apply_smote": True,
                "smote_k_neighbors": 5,
                "max_rows_per_file": None
            }
        }

    def _get_scaler(self, scaler_type: str):
        if scaler_type == "robust":
            return RobustScaler()
        elif scaler_type == "minmax":
            return MinMaxScaler()
        return StandardScaler()

    def run_pipeline(self) -> Dict[str, Any]:
        """
        Execute end-to-end dataset preprocessing pipeline:
        1. Load & Combine CSVs
        2. Clean & Deduplicate
        3. Drop Irrelevant Socket Features
        4. Split into Train & Test (Stratified)
        5. Impute & Scale (Fit on Train ONLY)
        6. Apply SMOTE to Train ONLY
        7. Save Artifacts
        """
        logger.info("=" * 65)
        logger.info("STARTING DATASET PREPROCESSING & PREPARATION PIPELINE")
        logger.info("=" * 65)

        # Step 1: Load raw dataset
        max_rows = self.config["preprocessing"].get("max_rows_per_file")
        df_raw = self.loader.load_dataset(max_rows_per_file=max_rows)
        
        # Step 2: Clean column names
        df_clean = self.preprocessor.clean_column_names(df_raw)
        
        # Step 3: Remove duplicates
        if self.config["preprocessing"].get("remove_duplicates", True):
            df_clean = self.preprocessor.remove_duplicates(df_clean)

        # Step 4: Remove non-predictive / socket / constant columns
        df_clean = self.preprocessor.remove_irrelevant_columns(df_clean)

        # Step 5: Separate features and labels
        X, y = self.preprocessor.separate_features_and_target(df_clean)
        self.feature_names = list(X.columns)

        # Step 6: Encode Target Labels
        logger.info("Encoding target classes...")
        self.label_encoder = LabelEncoder()
        y_encoded = self.label_encoder.fit_transform(y)
        class_mapping = {int(idx): str(cls_name) for idx, cls_name in enumerate(self.label_encoder.classes_)}
        logger.info(f"Target classes identified ({len(class_mapping)}): {class_mapping}")

        # Step 7: Stratified Train/Test Split (Preserves class distribution)
        test_size = self.config["preprocessing"].get("test_size", 0.2)
        random_state = self.config["preprocessing"].get("random_state", 42)
        
        logger.info(f"Splitting data into Train ({int((1-test_size)*100)}%) and Test ({int(test_size*100)}%) with stratification...")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_encoded, test_size=test_size, random_state=random_state, stratify=y_encoded
        )
        logger.info(f"  Train set: {X_train.shape[0]:,} samples | Test set: {X_test.shape[0]:,} samples")

        # Step 8: Handle Inf & NaN (Fit on Train, Transform Test to avoid leakage)
        logger.info("Handling missing and infinite values...")
        X_train = self.preprocessor.handle_missing_and_inf(X_train, is_train=True)
        X_test = self.preprocessor.handle_missing_and_inf(X_test, is_train=False)

        # Step 9: Feature Scaling (Fit on Train ONLY)
        scaler_type = self.config["preprocessing"].get("scaler_type", "standard")
        logger.info(f"Fitting {scaler_type.capitalize()}Scaler on training data ONLY (preventing leakage)...")
        self.scaler = self._get_scaler(scaler_type)
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # Record class distributions before SMOTE
        dist_train_before = pd.Series(y_train).value_counts().to_dict()
        dist_test = pd.Series(y_test).value_counts().to_dict()

        # Step 10: Apply SMOTE to Training Split ONLY
        apply_smote = self.config["preprocessing"].get("apply_smote", True)
        if apply_smote:
            logger.info("Applying SMOTE over-sampling to training data ONLY...")
            # Check smallest class count in train set to configure k_neighbors
            min_class_count = min(dist_train_before.values())
            k_neighbors = min(self.config["preprocessing"].get("smote_k_neighbors", 5), max(1, min_class_count - 1))
            
            if min_class_count > 1:
                smote = SMOTE(k_neighbors=k_neighbors, random_state=random_state)
                X_train_final, y_train_final = smote.fit_resample(X_train_scaled, y_train)
                logger.info(f"SMOTE applied successfully (k_neighbors={k_neighbors}). Train samples increased: {len(X_train):,} -> {len(X_train_final):,}")
            else:
                logger.warning(f"Smallest class has only {min_class_count} sample(s). Skipping SMOTE to avoid interpolation error.")
                X_train_final, y_train_final = X_train_scaled, y_train
        else:
            logger.info("SMOTE is disabled in configuration. Skipping over-sampling.")
            X_train_final, y_train_final = X_train_scaled, y_train

        dist_train_after = pd.Series(y_train_final).value_counts().to_dict()

        # Step 11: Save Processed Training and Test Partitions
        processed_dir = self.config["paths"]["processed_data_dir"]
        encoders_dir = self.config["paths"]["encoders_dir"]
        os.makedirs(processed_dir, exist_ok=True)
        os.makedirs(encoders_dir, exist_ok=True)

        logger.info(f"Saving processed data arrays to '{processed_dir}'...")
        
        # Save compressed numpy archives for fast, compact loading in model training
        np.savez_compressed(
            os.path.join(processed_dir, "train_data.npz"),
            X_train=X_train_final,
            y_train=y_train_final
        )
        np.savez_compressed(
            os.path.join(processed_dir, "test_data.npz"),
            X_test=X_test_scaled,
            y_test=y_test
        )

        # Also save CSV headers / feature sample for transparency
        pd.DataFrame(X_train_final[:5], columns=self.feature_names).to_csv(
            os.path.join(processed_dir, "sample_processed_features.csv"), index=False
        )

        # Save Scaler, Label Encoder, and Feature Names
        joblib.dump(self.scaler, os.path.join(encoders_dir, "scaler.pkl"))
        joblib.dump(self.label_encoder, os.path.join(encoders_dir, "label_encoder.pkl"))
        joblib.dump(self.feature_names, os.path.join(encoders_dir, "feature_names.pkl"))
        joblib.dump(self.preprocessor.feature_imputation_values, os.path.join(encoders_dir, "imputation_values.pkl"))

        # Save metadata summary
        summary = {
            "features_count": len(self.feature_names),
            "feature_names": self.feature_names,
            "dropped_columns": self.preprocessor.dropped_columns,
            "classes": class_mapping,
            "train_samples_before_smote": len(X_train),
            "train_samples_after_smote": len(X_train_final),
            "test_samples": len(X_test),
            "train_class_distribution_before_smote": {class_mapping[k]: v for k, v in dist_train_before.items()},
            "train_class_distribution_after_smote": {class_mapping[k]: v for k, v in dist_train_after.items()},
            "test_class_distribution": {class_mapping[k]: v for k, v in dist_test.items()}
        }

        metadata_path = os.path.join(processed_dir, "preprocessing_metadata.json")
        with open(metadata_path, "w") as f:
            json.dump(summary, f, indent=2)

        logger.info("=" * 65)
        logger.info("DATASET PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY")
        logger.info(f"Artifacts saved to '{processed_dir}' and '{encoders_dir}'.")
        logger.info("=" * 65)

        return summary
