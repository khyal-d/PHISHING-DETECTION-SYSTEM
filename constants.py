# ================================================================
# constants.py — Central configuration for dataset and model paths
# ================================================================
# To switch between steps, change ACTIVE_DATASET and ACTIVE_ARTIFACTS.
# All other files import from here — no other changes needed.
# ================================================================

# Dataset versions
DATASET_BASELINE = "filtered_features.csv"
DATASET_STEP1    = "filtered_features_step1.csv"
DATASET_STEP2    = "filtered_features_step2.csv"
DATASET_STEP3    = "filtered_features_step3.csv"

# Model artifact versions
ARTIFACTS_BASELINE = "phish_artifacts.pkl"
ARTIFACTS_STEP1    = "phish_artifacts_step1.pkl"
ARTIFACTS_STEP2    = "phish_artifacts_step2.pkl"
ARTIFACTS_STEP3    = "phish_artifacts_step3.pkl"

# ----------------------------------------------------------------
# ACTIVE versions — change these lines to switch between steps
# ----------------------------------------------------------------
# Switch to DATASET_STEP2 after running: python regenerate_csv.py
ACTIVE_DATASET    = DATASET_STEP1
ACTIVE_ARTIFACTS  = ARTIFACTS_STEP1
