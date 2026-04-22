# ================================================================
# regenerate_csv.py
# Reads the baseline CSV, computes Step 1 new features from URLs,
# and saves as a new CSV. Original file is never modified.
# ================================================================

import re
import pandas as pd
from urllib.parse import urlparse
from constants import DATASET_BASELINE, DATASET_STEP1, DATASET_STEP2, DATASET_STEP3

SUSPICIOUS_SUB_KW = [
    'secure', 'update', 'login', 'verify',
    'account', 'confirm', 'support', 'alert'
]

SUSPICIOUS_PATH_KW = [
    'verify', 'confirm', 'update', 'secure', 'login',
    'signin', 'account', 'password', 'bank',
    'validate', 'wallet', 'token', 'recover'
]


def consec_digits_domain(url):
    h = urlparse(url).hostname or ''
    runs = re.findall(r'\d+', h)
    return max((len(r) for r in runs), default=0)


def path_has_php(url):
    return int(urlparse(url).path.lower().endswith('.php'))


def subdomain_suspicious_kw(url):
    import tldextract
    info = tldextract.extract(url)
    sub = (info.subdomain or '').lower()
    return sum(1 for k in SUSPICIOUS_SUB_KW if k in sub)


def suspicious_path_kw(url):
    path = urlparse(url).path.lower()
    return sum(1 for k in SUSPICIOUS_PATH_KW if k in path)


import math

_HOMOGLYPHS = {'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '@': 'a', '$': 's'}

# Group 7 brand lists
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


def vowel_ratio_domain(url):
    """Vowel ratio in domain — DGA domains have low/zero vowels"""
    try:
        import tldextract
        domain = tldextract.extract(url).domain.lower()
        letters = [c for c in domain if c.isalpha()]
        if not letters:
            return 0.0
        return round(sum(1 for c in letters if c in 'aeiou') / len(letters), 4)
    except Exception:
        return 0.0


def homoglyph_count(url):
    """Count visual substitutions in domain: 0→o, 1→l, 3→e etc."""
    try:
        import tldextract
        domain = tldextract.extract(url).domain.lower()
        return sum(1 for c in domain if c in _HOMOGLYPHS)
    except Exception:
        return 0


def long_digit_sequences(url):
    """Count digit runs >= 5 chars in full URL (tracking tokens, session IDs)"""
    try:
        return len(re.findall(r'\d{5,}', url))
    except Exception:
        return 0


def path_query_entropy(url):
    """Shannon entropy of path+query — high entropy = obfuscated/random path"""
    try:
        parsed = urlparse(url)
        path_query = parsed.path + parsed.query
        if not path_query:
            return 0.0
        freq = [path_query.count(c) / len(path_query) for c in set(path_query)]
        return round(-sum(p * math.log2(p) for p in freq if p > 0), 4)
    except Exception:
        return 0.0


def path_financial_brand(url):
    path_q = (urlparse(url).path + urlparse(url).query).lower()
    return sum(1 for b in _FINANCIAL_BRANDS if b in path_q)


def path_tech_brand(url):
    path_q = (urlparse(url).path + urlparse(url).query).lower()
    return sum(1 for b in _TECH_BRANDS if b in path_q)


def brand_domain_mismatch(url):
    try:
        import tldextract
        domain_lower = tldextract.extract(url).domain.lower()
    except Exception:
        domain_lower = ''
    path_q = (urlparse(url).path + urlparse(url).query).lower()
    all_brands = _FINANCIAL_BRANDS + _TECH_BRANDS
    return int(any(b in path_q and b not in domain_lower for b in all_brands))


if __name__ == "__main__":
    # ── Step 1: baseline → step1 ──────────────────────────────
    print(f"Reading: {DATASET_BASELINE}")
    df = pd.read_csv(DATASET_BASELINE)
    print(f"Loaded {len(df)} rows, {len(df.columns)} columns")

    print("Computing Step 1 features...")
    df['consec_digits_domain']    = df['url'].apply(consec_digits_domain)
    df['path_has_php']            = df['url'].apply(path_has_php)
    df['subdomain_suspicious_kw'] = df['url'].apply(subdomain_suspicious_kw)
    df['suspicious_path_kw']      = df['url'].apply(suspicious_path_kw)

    print(f"Saving: {DATASET_STEP1}")
    df.to_csv(DATASET_STEP1, index=False)
    print(f"Step 1 done. Shape: {df.shape}")

    # ── Step 2: step1 → step2 ──────────────────────────────────
    print(f"\nReading: {DATASET_STEP1}")
    df2 = pd.read_csv(DATASET_STEP1)
    print(f"Loaded {len(df2)} rows, {len(df2.columns)} columns")

    print("Computing Step 2 novel features (this takes ~1-2 minutes)...")
    print("  vowel_ratio_domain...")
    df2['vowel_ratio_domain']   = df2['url'].apply(vowel_ratio_domain)
    print("  homoglyph_count...")
    df2['homoglyph_count']      = df2['url'].apply(homoglyph_count)
    print("  long_digit_sequences...")
    df2['long_digit_sequences'] = df2['url'].apply(long_digit_sequences)
    print("  path_query_entropy...")
    df2['path_query_entropy']   = df2['url'].apply(path_query_entropy)

    print(f"Saving: {DATASET_STEP2}")
    df2.to_csv(DATASET_STEP2, index=False)
    print(f"Step 2 done. Final shape: {df2.shape}")
    print(f"\nNew columns added in Step 2:")
    print(f"  vowel_ratio_domain   — vowel ratio in domain (DGA detection)")
    print(f"  homoglyph_count      — visual substitutions in domain (0->o, 1->l)")
    print(f"  long_digit_sequences — digit runs >=5 in full URL (tracking tokens)")
    print(f"  path_query_entropy   — entropy of path+query (obfuscation detection)")

    # -- Step 3: step2 -> step3 ----------------------------------------
    print(f"\nReading: {DATASET_STEP2}")
    df3 = pd.read_csv(DATASET_STEP2, low_memory=False)
    print(f"Loaded {len(df3)} rows, {len(df3.columns)} columns")

    print("Computing Step 3 brand-path mismatch features...")
    print("  path_financial_brand...")
    df3['path_financial_brand']  = df3['url'].apply(path_financial_brand)
    print("  path_tech_brand...")
    df3['path_tech_brand']       = df3['url'].apply(path_tech_brand)
    print("  brand_domain_mismatch...")
    df3['brand_domain_mismatch'] = df3['url'].apply(brand_domain_mismatch)

    print(f"Saving: {DATASET_STEP3}")
    df3.to_csv(DATASET_STEP3, index=False)
    print(f"Step 3 done. Final shape: {df3.shape}")
    print(f"\nNew columns added in Step 3:")
    print(f"  path_financial_brand  — financial brands in path (paypal, absa, wellsfargo...)")
    print(f"  path_tech_brand       — tech brands in path (adobe, microsoft, google...)")
    print(f"  brand_domain_mismatch — brand in path but not in domain (phishing mismatch signal)")
