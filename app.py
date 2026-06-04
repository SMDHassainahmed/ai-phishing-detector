
import re
import datetime
import tldextract
import whois
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.ensemble import RandomForestClassifier

# ==========================================
# 1. CYBERSECURITY FEATURE EXTRACTION ENGINE
# ==========================================
def extract_url_features(url):
    """
    Parses a text URL and extracts security-focused mathematical metrics 
    to determine potential malicious intent or structural anomalies.
    """
    features = {}
    url = str(url).strip()
    
    # Feature 1: URL Length (Phishing strings are often abnormally elongated)
    features['url_length'] = len(url)
    
    # Feature 2: Character Count Obfuscation (Counting structural splits)
    features['qty_dots'] = url.count('.')
    features['qty_hyphens'] = url.count('-')
    features['qty_slash'] = url.count('/')
    
    # Feature 3: Credential Harvesting Spoof Flag (Looking for the '@' symbol)
    features['has_at_symbol'] = 1 if '@' in url else 0
    
    # Feature 4: Direct IP Routing Check (Bypassing standard DNS registry)
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    domain_info = tldextract.extract(url)
    features['is_ip'] = 1 if ip_pattern.match(domain_info.domain) else 0
    
    # Feature 5: Deep Sub-domain Layering Count
    subdomains = domain_info.subdomain.split('.')
    features['qty_subdomains'] = len(subdomains) if subdomains[0] != '' else 0
    
    # Feature 6: Domain Age Intelligence (Active WHOIS Network Lookup)
    try:
        w = whois.whois(domain_info.registered_domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if creation_date:
            age_days = (datetime.datetime.now() - creation_date).days
            features['domain_age_days'] = age_days if age_days > 0 else 0
        else:
            features['domain_age_days'] = 0
    except Exception:
        # If WHOIS lookup breaks or fails, assume it's an unindexed zero-day threat domain
        features['domain_age_days'] = 0
        
    return features

# ==========================================
# 2. MODEL ENGINE STANDARDIZATION & DATA
# ==========================================
@st.cache_resource
def initialize_and_train_model():
    """
    Trains a static baseline Random Forest Classifier using known threat 
    signatures and benign anchors. 
    """
    # Base training data configuration (0 = Legitimate, 1 = Malicious/Phishing)
    training_data = [
        {"url": "https://www.google.com", "label": 0},
        {"url": "https://github.com", "label": 0},
        {"url": "https://www.amazon.com", "label": 0},
        {"url": "http://login-paypal-security-update.com/verify", "label": 1},
        {"url": "http://182.23.41.12/bank/login.html", "label": 1},
        {"url": "http://secure-signing-web-portal-check.net/auth", "label": 1}
    ]
    
    processed_records = []
    for item in training_data:
        feats = extract_url_features(item['url'])
        feats['label'] = item['label']
        processed_records.append(feats)
        
    df = pd.DataFrame(processed_records)
    
    X = df.drop(columns=['label'])
    y = df['label']
    
    # Initialize Core Classifier Engine
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X, y)
    return model

# Initialize the Model
trained_clf = initialize_and_train_model()

# ==========================================
# 3. INTERACTIVE WEB INTERFACE (STREAMLIT)
# ==========================================
st.set_page_config(page_title="AI Threat Scanner", page_icon="🛡️", layout="centered")

st.title("🛡️ AI Phishing & Malicious URL Detector")
st.markdown("---")
st.write("Analyze inbound web URLs using local security metrics and predictive machine learning heuristics.")

# Input Field
user_input_url = st.text_input("Input Target URL for Sandboxed Inspection:", placeholder="example.com/path")

if st.button("Execute Threat Scan"):
    if user_input_url:
        with st.spinner("Parsing string heuristics and querying network vectors..."):
            # Step A: Run structural inspection
            url_metrics = extract_url_features(user_input_url)
            
            # Step B: Transform metrics for the ML pipeline
            feature_vector = pd.DataFrame([url_metrics])
            
            # Step C: Model Prediction Inference
            prediction = trained_clf.predict(feature_vector)[0]
            prediction_proba = trained_clf.predict_proba(feature_vector)[0][1]
            
        # Display Core Metrics
        st.subheader("📊 Analytical Telemetry Metrics")
        col1, col2, col3 = st.columns(3)
        col1.metric("Character Length", url_metrics['url_length'])
        col2.metric("Sub-domain Depth", url_metrics['qty_subdomains'])
        col3.metric("Domain Age (Days)", url_metrics['domain_age_days'] if url_metrics['domain_age_days'] > 0 else "Zero-Day/Unknown")
        
        st.markdown("---")
        
        # Display Final Security Classification Result
        if prediction == 1 or prediction_proba > 0.5 or url_metrics['is_ip'] == 1:
            st.error(f"🚨 **DANGER FLAG DETECTED**")
            st.write(f"The input URL matches known anomalous threat patterns. (Malicious Match Confidence: {prediction_proba * 100:.1f}%)")
            
            # Actionable Security Feedback
            if url_metrics['is_ip'] == 1:
                st.warning("⚠️ **Threat Indicator:** This link routes traffic directly through raw IP addresses instead of trusted domain text registers.")
            if url_metrics['domain_age_days'] == 0:
                st.warning("⚠️ **Threat Indicator:** Domain registration missing or critically low; structural sign of an ephemeral phishing container.")
        else:
            st.success(f"✅ **CLEAN VECTOR STATUS**")
            st.write(f"No anomalous security heuristics triggered. (Malicious Match Confidence: {prediction_proba * 100:.1f}%)")
    else:
        st.warning("Please provide a valid URL string value before running the inspection execution sequence.")
0

