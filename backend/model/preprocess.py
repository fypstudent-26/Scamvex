import pandas as pd
import numpy as np
import os

def clean_dataset(input_filename, output_filename):
    """
    Takes a raw, messy dataset, cleans it (handles missing values, 
    removes duplicates), and saves it as a training-ready CSV.
    """
    print(f"🧹 Starting data preprocessing for: {input_filename}...")
    
    # Define file paths
    base_dir = os.path.dirname(__file__)
    input_path = os.path.join(base_dir, 'datasets', input_filename)
    output_path = os.path.join(base_dir, 'datasets', output_filename)
    
    # 1. Load the raw data
    try:
        df = pd.read_csv(input_path)
        print(f"📊 Raw dataset loaded. Rows: {df.shape[0]}, Columns: {df.shape[1]}")
    except FileNotFoundError:
        print(f"❌ Error: Could not find {input_path}. Please place your CSV in the datasets folder.")
        return False

    # 2. Remove exact duplicates
    initial_rows = len(df)
    df.drop_duplicates(inplace=True)
    duplicates_removed = initial_rows - len(df)
    if duplicates_removed > 0:
        print(f"✂️ Removed {duplicates_removed} duplicate rows.")

    # 3. Handle Missing Values (NaN)
    # For numerical columns, fill missing data with 0 or the column mean
    missing_data = df.isnull().sum().sum()
    if missing_data > 0:
        print(f"🩹 Found {missing_data} missing values. Fixing them now...")
        # Fill missing numbers with 0 (Standard for our boolean 0/1 features)
        df.fillna(0, inplace=True)

    # 4. Ensure labels are integers (0 for Safe, 1 for Phishing)
    # Assuming your target column is named 'is_phishing'
    if 'is_phishing' in df.columns:
        df['is_phishing'] = df['is_phishing'].astype(int)

    # 5. Save the clean dataset
    df.to_csv(output_path, index=False)
    print(f"✅ Data cleaning complete! Saved ready-to-train data to: {output_filename}")
    return True

if __name__ == "__main__":
    # If you run this script directly, it will look for 'raw_data.csv' 
    # and create a clean 'training_data.csv'
    
    # Create datasets folder if it doesn't exist
    os.makedirs(os.path.join(os.path.dirname(__file__), 'datasets'), exist_ok=True)
    
    # Example usage:
    # clean_dataset('raw_data.csv', 'training_data.csv')
    print("Preprocess module ready. Import 'clean_dataset' to use.")