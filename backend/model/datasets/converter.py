from scipy.io import arff
import pandas as pd

print("⏳ Converting ARFF to CSV...")

# 1. Load the ARFF file (which is in the same folder)
data = arff.loadarff('Training Dataset.arff')
df = pd.DataFrame(data[0])

# 2. Clean up ARFF byte strings (a common ARFF quirk)
for col in df.columns:
    if pd.api.types.is_object_dtype(df[col]):
        try:
            df[col] = df[col].str.decode('utf-8')
        except AttributeError:
            pass

# 3. Save it right here in the datasets folder!
df.to_csv('raw_data.csv', index=False)
print("✅ Success! Your raw_data.csv is ready.")