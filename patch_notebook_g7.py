"""Patch benchmark_comparison.ipynb to add Group 7 features and E6 experiment."""
import json

with open('benchmark_comparison.ipynb', 'r', encoding='utf-8') as f:
    nb = json.load(f)

cells = nb['cells']

# ── 1. Update Cell 2 to append Group 7 definitions ─────────────────────────
cell2_addition = r"""

# ================================================================
# Group 7 Feature Definitions (Brand-Path Mismatch)
# ================================================================

_FINANCIAL_BRANDS = [
    'paypal', 'chase', 'wellsfargo', 'barclays', 'absa', 'citibank',
    'bankofamerica', 'natwest', 'lloyds', 'santander', 'halifax',
    'westpac', 'commbank', 'capitec', 'standardbank', 'nedbank', 'fnb',
    'dhl', 'fedex', 'usps', 'ups', 'irs', 'hmrc', 'sars',
]
_TECH_BRANDS = [
    'adobe', 'microsoft', 'apple', 'google', 'dropbox', 'netflix',
    'amazon', 'facebook', 'instagram', 'twitter', 'linkedin', 'yahoo',
    'outlook', 'onedrive', 'sharepoint', 'icloud', 'docusign', 'zoom',
    'slack', 'github', 'wordpress', 'office365', 'godaddy',
]

GROUP7_FEATURES = ['path_financial_brand', 'path_tech_brand', 'brand_domain_mismatch']


def _path_financial_brand(url):
    try:
        parsed = urlparse(url)
        path_q = (parsed.path + parsed.query).lower()
        return sum(1 for b in _FINANCIAL_BRANDS if b in path_q)
    except Exception:
        return 0


def _path_tech_brand(url):
    try:
        parsed = urlparse(url)
        path_q = (parsed.path + parsed.query).lower()
        return sum(1 for b in _TECH_BRANDS if b in path_q)
    except Exception:
        return 0


def _brand_domain_mismatch(url):
    try:
        domain_lower = tldextract.extract(url).domain.lower()
        parsed = urlparse(url)
        path_q = (parsed.path + parsed.query).lower()
        all_brands = _FINANCIAL_BRANDS + _TECH_BRANDS
        return int(any(b in path_q and b not in domain_lower for b in all_brands))
    except Exception:
        return 0


def compute_group7(df):
    out = df.copy()
    urls = df['url']
    print('  path_financial_brand...')
    out['path_financial_brand']  = urls.apply(_path_financial_brand)
    print('  path_tech_brand...')
    out['path_tech_brand']       = urls.apply(_path_tech_brand)
    print('  brand_domain_mismatch...')
    out['brand_domain_mismatch'] = urls.apply(_brand_domain_mismatch)
    print('Done.')
    return out


print('Group 7 feature functions defined.')
print('Features:', GROUP7_FEATURES)
"""

# Append Group 7 to Cell 2 source
cells[2]['source'] = ''.join(cells[2]['source']) + cell2_addition

# ── 2. Insert new Cell 7b after Cell 7 (index 7) ───────────────────────────
cell_7b_source = """# ================================================================
# Cell 7b — Compute Group 7 Features (fast, < 30 seconds)
# ================================================================
print("Computing Group 7 brand-path mismatch features...")
print("-" * 50)

df_g7 = compute_group7(df_g6)

ALL_65 = HANNOUSSE_56 + GROUP6_FEATURES + GROUP7_FEATURES
print(f"\\nTotal features for E6: {len(ALL_65)}")
print("Group 7 feature distributions:")
display(df_g7[GROUP7_FEATURES].describe())
print("\\nPhishing vs Legitimate means:")
display(df_g7.groupby('status')[GROUP7_FEATURES].mean().round(4))
"""

new_cell_7b = {
    "cell_type": "code",
    "execution_count": None,
    "metadata": {},
    "outputs": [],
    "source": cell_7b_source
}

# Insert after cell index 7 (0-based), so at position 8
cells.insert(8, new_cell_7b)

# ── 3. Insert E6 cell after current E5 (now at index 10 after insertion) ──
# After insert, old cell 9 (E5) is now at index 9... wait let me recalculate
# Original: 0,1,2,...,9(E5),10(table),11,12
# After insert at pos 8: 0,1,2,...,7(compute g6),8(NEW 7b),9(E5),10(table),11,12
# So E5 is now at index 9, table is at index 10

cell_e6_source = """# ================================================================
# Cell E6 — E6: XGBoost + MI + 65 features (Group 7 added)
# Adds brand-path mismatch features targeted at error analysis
# ================================================================
print("E6: Add Group 7 brand-path mismatch features")
print("-" * 50)

X_e6     = df_g7[ALL_65].copy()
y_e6_bin = (df_g7['status'] == 'phishing').astype(int)

# Same train/val/test split as E5 for fair comparison
X_tr_val6, X_te6, y_tr_val6, y_te6 = train_test_split(
    X_e6, y_e6_bin, test_size=0.2, random_state=42, stratify=y_e6_bin
)
X_tr6, X_val6, y_tr6, y_val6 = train_test_split(
    X_tr_val6, y_tr_val6, test_size=0.2, random_state=42, stratify=y_tr_val6
)

selected_e6 = mi_select(X_tr6, y_tr6, top_k=65)

xgb_e6 = XGBClassifier(
    n_estimators=300, learning_rate=0.05, max_depth=6,
    subsample=0.8, colsample_bytree=0.8,
    use_label_encoder=False, eval_metric='logloss',
    random_state=42, n_jobs=-1
)
xgb_e6.fit(X_tr6[selected_e6], y_tr6)

opt_threshold_e6 = tune_threshold(xgb_e6, X_val6[selected_e6], y_val6)

r_e6 = evaluate_model(xgb_e6, X_te6[selected_e6], y_te6,
                      threshold=opt_threshold_e6,
                      label=f'E6: XGBoost + MI + 65 features (Group 7) + threshold={opt_threshold_e6}')
all_results.append(r_e6)
"""

new_cell_e6 = {
    "cell_type": "code",
    "execution_count": None,
    "metadata": {},
    "outputs": [],
    "source": cell_e6_source
}

# Insert E6 after E5. E5 is now at index 9, so insert at 10 (before old table at 10)
cells.insert(10, new_cell_e6)

# ── 4. Update comparison table cell (now at index 11) ─────────────────────
# Find the table cell by searching for "BENCHMARK COMPARISON RESULTS"
for i, c in enumerate(cells):
    src = ''.join(c['source'])
    if 'BENCHMARK COMPARISON RESULTS' in src:
        # Update the final print lines to reference E6 label correctly
        new_src = src.replace(
            "print(f\"Our E5 final:        Accuracy={results_df.iloc[-1]['accuracy']*100:.2f}%, F1={results_df.iloc[-1]['f1']*100:.2f}%\")",
            "print(f\"Our E6 final:        Accuracy={results_df.iloc[-1]['accuracy']*100:.2f}%, F1={results_df.iloc[-1]['f1']*100:.2f}%\")"
        )
        cells[i]['source'] = new_src
        print(f"Updated comparison table at cell index {i}")
        break

nb['cells'] = cells

with open('benchmark_comparison.ipynb', 'w', encoding='utf-8') as f:
    json.dump(nb, f, indent=1)

print(f"Notebook patched. Total cells: {len(nb['cells'])}")