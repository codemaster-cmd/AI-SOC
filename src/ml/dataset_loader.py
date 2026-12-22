"""
Dataset Loading Module
----------------------
Responsible for:
1. Discovering raw CSV files in data/raw.
2. Inspecting actual dataset structure (columns, data types, missing/inf values, class counts).
3. Safely loading and combining multiple CSV files without inventing column names.
"""

import os
import glob
import pandas as pd
import numpy as np
from typing import List, Dict, Any, Optional
from src.common.logger import get_logger

logger = get_logger("DatasetLoader")

class DatasetLoader:
    def __init__(self, raw_dir: str = "datasets/raw", target_col: str = "Label"):
        self.raw_dir = raw_dir
        self.target_col = target_col

    def get_csv_files(self) -> List[str]:
        """Find all CSV files in the raw dataset directory."""
        if not os.path.exists(self.raw_dir):
            os.makedirs(self.raw_dir, exist_ok=True)
        csv_files = glob.glob(os.path.join(self.raw_dir, "*.csv"))
        return sorted(csv_files)

    def inspect_dataset(self) -> Dict[str, Any]:
        """
        Inspect the actual structure of the dataset files without modifying data.
        Returns detailed summary of columns, nulls, infs, and class distributions.
        """
        csv_files = self.get_csv_files()
        if not csv_files:
            logger.warning(f"No CSV files found in '{self.raw_dir}'. Please place your CIC-IDS2017 CSV file(s) here.")
            return {"status": "empty", "message": f"No CSV files found in {self.raw_dir}"}

        logger.info(f"Found {len(csv_files)} CSV file(s) in {self.raw_dir}.")
        inspection_results = {"files": [], "total_rows": 0}

        for file_path in csv_files:
            file_name = os.path.basename(file_path)
            file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
            logger.info(f"Inspecting file: {file_name} ({file_size_mb:.2f} MB)...")

            # Read top 5000 rows for quick inspection
            df_preview = pd.read_csv(file_path, nrows=5000, low_memory=False)
            df_preview.columns = [col.strip() for col in df_preview.columns]

            # Detect target column case-insensitively
            target_match = next((col for col in df_preview.columns if col.lower() == self.target_col.lower()), None)
            
            classes = df_preview[target_match].value_counts().to_dict() if target_match else {}
            
            # Count infinite and NaN values
            numeric_cols = df_preview.select_dtypes(include=[np.number]).columns
            inf_count = int(np.isinf(df_preview[numeric_cols].to_numpy()).sum()) if len(numeric_cols) > 0 else 0
            nan_count = int(df_preview.isna().sum().sum())

            file_summary = {
                "file_name": file_name,
                "size_mb": round(file_size_mb, 2),
                "columns_count": len(df_preview.columns),
                "columns_sample": list(df_preview.columns)[:15],
                "sample_rows_inspected": len(df_preview),
                "target_column_found": target_match,
                "classes_distribution": classes,
                "nan_count_sample": nan_count,
                "inf_count_sample": inf_count
            }
            inspection_results["files"].append(file_summary)
            inspection_results["total_rows"] += len(df_preview)

        return inspection_results

    def load_dataset(self, max_rows_per_file: Optional[int] = None) -> pd.DataFrame:
        """
        Load and combine all CSV files into a unified DataFrame.
        Strips leading/trailing whitespaces from column headers.
        """
        csv_files = self.get_csv_files()
        if not csv_files:
            raise FileNotFoundError(
                f"No CSV files found in '{self.raw_dir}'. Please place your CIC-IDS2017 dataset CSV file(s) into '{self.raw_dir}'."
            )

        dfs = []
        for file_path in csv_files:
            file_name = os.path.basename(file_path)
            logger.info(f"Loading '{file_name}'...")
            try:
                if max_rows_per_file:
                    df = pd.read_csv(file_path, nrows=max_rows_per_file, low_memory=False)
                else:
                    df = pd.read_csv(file_path, low_memory=False)

                # Strip whitespace from columns
                df.columns = [col.strip() for col in df.columns]
                logger.info(f"  Loaded {len(df):,} rows from '{file_name}'.")
                dfs.append(df)
            except Exception as e:
                logger.error(f"Error reading '{file_name}': {e}")
                raise

        if len(dfs) == 1:
            combined_df = dfs[0]
        else:
            logger.info(f"Combining {len(dfs)} datasets...")
            combined_df = pd.concat(dfs, axis=0, ignore_index=True)

        logger.info(f"Successfully loaded combined dataset. Total rows: {len(combined_df):,}, Total columns: {len(combined_df.columns)}")
        return combined_df
