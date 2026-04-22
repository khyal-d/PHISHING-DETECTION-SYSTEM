"""
Error Analysis — find patterns in misclassified URLs
Loads data first, then imports heavy ML libraries to avoid memory issues.
Skips MI feature selection to reduce memory usage.
"""
import sys
sys.stdout.reconfigure(encoding='utf-8')

# ── Load data BEFORE importing heavy ML libraries ────────────────
import pandas as pd
import numpy as np
import re
from urllib.parse import urlparse

print("Loading dataset...")
df = pd.read_csv('filtered_features_step1.csv', low_memory=False)
print(f"Loaded {len(df)} rows")

HANNOUSSE_56 = [
    'length_url','length_hostname','ip','nb_dots','nb_hyphens','nb_at','nb_qm',
    'nb_and','nb_or','nb_eq','nb_underscore','nb_tilde','nb_percent','nb_slash',
    'nb_star','nb_colon','nb_comma','nb_semicolumn','nb_dollar','nb_space',
    'nb_www','nb_com','nb_dslash','http_in_path','https_token','ratio_digits_url',
    'ratio_digits_host','punycode','port','tld_in_path','tld_in_subdomain',
    'abnormal_subdomain','nb_subdomains','prefix_suffix','random_domain',
    'shortening_service','path_extension','nb_redirection','nb_external_redirection',
    'length_words_raw','char_repeat','shortest_words_raw','shortest_word_host',
    'shortest_word_path','longest_words_raw','longest_word_host','longest_word_path',
    'avg_words_raw','avg_word_host','avg_word_path','phish_hints','domain_in_brand',
    'brand_in_subdomain','brand_in_path','suspecious_tld','statistical_report'
]

X = df[HANNOUSSE_56].values.astype('float32')  # float32 halves memory
y_bin = (df['status'] == 'phishing').astype(int).values

# ── Now import ML libraries ───────────────────────────────────────
print("Importing ML libraries...")
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
import tldextract

indices = np.arange(len(df))
X_tr, X_te, y_tr, y_te, idx_tr, idx_te = train_test_split(
    X, y_bin, indices, test_size=0.2, random_state=42, stratify=y_bin
)

# Train on all 56 features (skip MI to save memory)
print("Training XGBoost on all 56 features...")
xgb = XGBClassifier(
    n_estimators=300, learning_rate=0.05, max_depth=6,
    subsample=0.8, colsample_bytree=0.8,
    eval_metric='logloss', random_state=42, n_jobs=-1
)
xgb.fit(X_tr, y_tr)

y_proba = xgb.predict_proba(X_te)[:, 1]
y_pred  = (y_proba >= 0.50).astype(int)

# Tag misclassified URLs using original df index positions
test_urls   = df['url'].values[idx_te]
test_status = df['status'].values[idx_te]
test_feats  = df[HANNOUSSE_56].values[idx_te]

mask_fn = (y_te == 1) & (y_pred == 0)  # missed phishing
mask_fp = (y_te == 0) & (y_pred == 1)  # false alarms

fn_urls   = test_urls[mask_fn].tolist()
fp_urls   = test_urls[mask_fp].tolist()
fn_feats  = test_feats[mask_fn]
fp_feats  = test_feats[mask_fp]
tp_feats  = test_feats[(y_te == 1) & (y_pred == 1)]  # caught phishing

print(f"\nTotal test samples : {len(idx_te)}")
print(f"False Negatives    : {len(fn_urls)}  (phishing missed)")
print(f"False Positives    : {len(fp_urls)}  (legitimate flagged)")

# ── Analyse False Negatives ──────────────────────────────────────
print("\n" + "="*60)
print("FALSE NEGATIVES -- phishing URLs the model missed")
print("="*60)
for u in fn_urls[:40]:
    print(f"  {u}")

print("\n--- FN Pattern Analysis ---")

# 1. TLD distribution
fn_tlds = [tldextract.extract(u).suffix for u in fn_urls]
print("\nTop TLDs in missed phishing:")
print(pd.Series(fn_tlds).value_counts().head(10).to_string())

# 2. URL length
fn_lengths = [len(u) for u in fn_urls]
all_phish_lengths = [len(u) for u in test_urls[y_te == 1]]
print(f"\nURL length -- missed mean: {np.mean(fn_lengths):.1f}, all phishing mean: {np.mean(all_phish_lengths):.1f}")

# 3. HTTPS usage
fn_https = sum(1 for u in fn_urls if u.startswith('https'))
print(f"\nHTTPS in missed phishing: {fn_https}/{len(fn_urls)} ({100*fn_https/max(len(fn_urls),1):.1f}%)")

# 4. Subdomain patterns
fn_subs = [tldextract.extract(u).subdomain for u in fn_urls]
print(f"\nHas subdomain: {sum(1 for s in fn_subs if s)}/{len(fn_urls)}")
print("Common subdomains:")
print(pd.Series(fn_subs).value_counts().head(8).to_string())

# 5. Domain patterns
fn_domains = [tldextract.extract(u).domain for u in fn_urls]
print(f"\nDomain length -- mean: {np.mean([len(d) for d in fn_domains]):.1f}")
print("Sample domains:", fn_domains[:20])

# 6. Path patterns
fn_paths = [urlparse(u).path for u in fn_urls]
print(f"\nHas non-trivial path: {sum(1 for p in fn_paths if len(p) > 1)}/{len(fn_urls)}")

# 7. Feature value comparison: FN vs caught phishing
print("\n--- Feature value comparison: missed vs caught phishing ---")
compare_feats = ['length_url','nb_dots','nb_subdomains','https_token',
                 'ratio_digits_url','phish_hints','brand_in_path',
                 'nb_hyphens','random_domain','nb_redirection']
for feat in compare_feats:
    if feat in HANNOUSSE_56:
        fi = HANNOUSSE_56.index(feat)
        fn_m  = fn_feats[:, fi].mean()  if len(fn_feats)  else 0
        tp_m  = tp_feats[:, fi].mean()  if len(tp_feats)  else 0
        print(f"  {feat:30s}  missed={fn_m:.3f}  caught={tp_m:.3f}  diff={fn_m-tp_m:+.3f}")

# ── Analyse False Positives ──────────────────────────────────────
print("\n" + "="*60)
print("FALSE POSITIVES -- legitimate URLs flagged as phishing")
print("="*60)
for u in fp_urls[:20]:
    print(f"  {u}")

print("\n--- FP Pattern Analysis ---")
fp_tlds = [tldextract.extract(u).suffix for u in fp_urls]
print("\nTop TLDs in false positives:")
print(pd.Series(fp_tlds).value_counts().head(10).to_string())

fp_domains = [tldextract.extract(u).domain for u in fp_urls]
print(f"\nDomain length -- mean: {np.mean([len(d) for d in fp_domains]):.1f}")
fp_https = sum(1 for u in fp_urls if u.startswith('https'))
print(f"HTTPS in false positives: {fp_https}/{len(fp_urls)} ({100*fp_https/max(len(fp_urls),1):.1f}%)")

# Feature comparison: FP vs correctly classified legitimate
tn_feats = test_feats[(y_te == 0) & (y_pred == 0)]
print("\n--- Feature value comparison: false positives vs correctly classified legit ---")
for feat in compare_feats:
    if feat in HANNOUSSE_56:
        fi = HANNOUSSE_56.index(feat)
        fp_m  = fp_feats[:, fi].mean() if len(fp_feats) else 0
        tn_m  = tn_feats[:, fi].mean() if len(tn_feats) else 0
        print(f"  {feat:30s}  FP={fp_m:.3f}  TN={tn_m:.3f}  diff={fp_m-tn_m:+.3f}")

print("\nDone.")