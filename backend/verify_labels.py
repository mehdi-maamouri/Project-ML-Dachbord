import joblib

bundle = joblib.load("final_models.joblib")

print("\n========== SAVED MODEL METADATA ==========")

print("\nInput columns:")
for i, col in enumerate(bundle["columns"]):
    print(f"{i+1:02d}. {col}")

print("\nSaved family order:")
for i, family in enumerate(bundle["families"]):
    print(f"Class {i}: {family}")

print("\nBinary classifier classes:")
print(bundle["binary"].named_steps["clf"].classes_)

print("\nMulticlass classifier classes:")
print(bundle["multiclass"].named_steps["clf"].classes_)

print("\nBinary prediction probability order:")
print("Class order:", bundle["binary"].named_steps["clf"].classes_)
