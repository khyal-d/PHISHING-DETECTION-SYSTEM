from .packages import *
from .config import *


def predict_url_features(feature_dict_or_series, artifacts_path="phish_artifacts.pkl"):
    bundle = joblib.load(artifacts_path)
    selected_cols = bundle["selected_cols"]
    scaler       = bundle["scaler"]
    best_model   = bundle["best_model"]
    best_scaled  = bundle["best_scaled"]
    name         = bundle["best_model_name"]
 
    X_new = pd.DataFrame([dict(feature_dict_or_series)])

    X_new = X_new.reindex(columns=selected_cols, fill_value=0)

    if best_scaled:
        X_input = scaler.transform(X_new)
    else:
        X_input = X_new  # keep as DataFrame so tree/LGBM models get feature names

    y_pred = best_model.predict(X_input)[0]

    try:
        y_proba = best_model.predict_proba(X_input)[:, 1][0]
    except Exception:
        y_proba = (best_model.decision_function(X_input)[0]
                   if hasattr(best_model, "decision_function") else np.nan)

    return {
        "model": name,
        "label": y_pred,
        "phishing_probability": float(y_proba) if np.isscalar(y_proba) else np.nan
    }
 