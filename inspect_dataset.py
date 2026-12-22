"""
Dataset Inspector Script
-------------------------
Inspects the authentic raw CIC-IDS2017 files placed inside `datasets/raw/`.
Prints:
- Exact file names and disk sizes
- Total rows and columns
- Complete list of raw column headers (preserving original casing and spacing)
- Data types and non-null counts
- Infinite and NaN value counts
- Authentic class labels and their distribution
"""

import os
import glob
import pandas as pd
import numpy as np

DATASETS_RAW_DIR = os.path.abspath("datasets/raw")

def inspect():
    print("\n" + "=" * 75)
    print("CIC-IDS2017 RAW DATASET INSPECTOR")
    print("=" * 75)
    print(f"Target Directory: {DATASETS_RAW_DIR}")

    if not os.path.exists(DATASETS_RAW_DIR):
        os.makedirs(DATASETS_RAW_DIR, exist_ok=True)

    csv_files = sorted(glob.glob(os.path.join(DATASETS_RAW_DIR, "*.csv")))

    if not csv_files:
        print("\n[STATUS]: Directory is currently EMPTY (0 CSV files found).")
        print("\nPlease place your CIC-IDS2017 CSV file(s) into:")
        print(f"  --> {DATASETS_RAW_DIR}")
        print("\nSupported examples:")
        print("  - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
        print("  - Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv")
        print("  - Wednesday-workingHours.pcap_ISCX.csv")
        print("  - Tuesday-WorkingHours.pcap_ISCX.csv")
        print("=" * 75 + "\n")
        return

    print(f"\n[FOUND]: {len(csv_files)} CSV file(s) detected.\n")

    for idx, file_path in enumerate(csv_files, 1):
        file_name = os.path.basename(file_path)
        file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
        print(f"[{idx}/{len(csv_files)}] Inspecting: {file_name} ({file_size_mb:.2f} MB)")
        
        # Read a preview sample (first 10,000 rows) for rapid structural analysis
        df_preview = pd.read_csv(file_path, nrows=10000, low_memory=False)
        
        raw_columns = list(df_preview.columns)
        print(f"  * Total Columns: {len(raw_columns)}")
        print(f"  * Sample Rows Inspected: {len(df_preview):,}")
        
        # Check target column
        label_col = next((c for c in raw_columns if c.strip().lower() == "label"), None)
        if label_col:
            print(f"  * Target Label Column Found: '{label_col}' (Raw header)")
            print("  * Class Distribution in Preview:")
            for lbl, count in df_preview[label_col].value_counts().items():
                print(f"      - {str(lbl).strip():<25}: {count:,}")
        else:
            print("  * [WARNING]: No 'Label' column found in first 10,000 rows!")

        # Check numeric infs and NaNs
        numeric_cols = df_preview.select_dtypes(include=[np.number]).columns
        nan_count = int(df_preview.isna().sum().sum())
        inf_count = int(np.isinf(df_preview[numeric_cols].to_numpy()).sum()) if len(numeric_cols) > 0 else 0
        
        print(f"  * Missing Values (NaN): {nan_count}")
        print(f"  * Infinite Values (Inf): {inf_count}")

        # Check for socket/identity columns
        socket_candidates = [c for c in raw_columns if any(k in c.strip().lower() for k in ["ip", "timestamp", "flow id", "port"])]
        print(f"  * Socket / Identifier Columns Detected: {socket_candidates}")

        # Print all columns
        print("\n  * Complete Column List:")
        for c_idx, col in enumerate(raw_columns, 1):
            dtype_str = str(df_preview[col].dtype)
            has_leading_space = col.startswith(" ")
            marker = " [leading space]" if has_leading_space else ""
            print(f"      {c_idx:2d}. '{col}' ({dtype_str}){marker}")
            
        print("-" * 75)

if __name__ == "__main__":
    inspect()
