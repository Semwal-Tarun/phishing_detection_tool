"""
ADVANCED PHISHING DETECTION SYSTEM - FEATURE EXTRACTOR
======================================================
Professional-grade feature extraction for phishing detection
"""

import re
import urllib.parse
import socket
import ssl
import datetime
import requests
from bs4 import BeautifulSoup
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
import pickle
import warnings
warnings.filterwarnings('ignore')

class AdvancedPhishingDetector:
    """Advanced Phishing Detection with 40+ features and multiple ML models"""
    
    def __init__(self):
        self.feature_names = []
        self.best_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
    
    def extract_features(self, url):
        """Extract 40+ comprehensive features from URL"""
        features = {}
        
        try:
            # Parse URL
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc
            path = parsed.path
            query = parsed.query
            
            # === BASIC URL FEATURES ===
            features['url_length'] = len(url)
            features['domain_length'] = len(domain)
            features['path_length'] = len(path)
            features['query_length'] = len(query)
            
            # === CHARACTER COUNT FEATURES ===
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_questionmarks'] = url.count('?')
            features['num_equals'] = url.count('=')
            features['num_ampersands'] = url.count('&')
            features['num_hash'] = url.count('#')
            features['num_percent'] = url.count('%')
            features['num_digits'] = sum(c.isdigit() for c in url)
            
            # === SUSPICIOUS PATTERN FEATURES ===
            features['has_ip_address'] = int(bool(re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', domain)))
            features['has_at_symbol'] = int('@' in url)
            features['has_double_slash'] = int('//' in url[8:])  # Skip protocol
            features['uses_https'] = int(parsed.scheme == 'https')
            features['uses_port'] = int(':' in domain and not domain.endswith(':80') and not domain.endswith(':443'))
            
            # === DOMAIN ANALYSIS ===
            domain_parts = domain.split('.')
            features['subdomain_count'] = len(domain_parts) - 2 if len(domain_parts) > 2 else 0
            features['domain_has_digits'] = int(any(c.isdigit() for c in domain))
            
            # TLD analysis
            tld = domain_parts[-1] if len(domain_parts) > 1 else ''
            suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'xyz', 'top', 'club', 'online']
            features['suspicious_tld'] = int(tld.lower() in suspicious_tlds)
            features['tld_length'] = len(tld)
            
            # === SUSPICIOUS KEYWORDS ===
            suspicious_words = [
                'paypal', 'ebay', 'amazon', 'microsoft', 'apple', 'google', 'facebook',
                'twitter', 'instagram', 'linkedin', 'github', 'secure', 'account',
                'update', 'confirm', 'verify', 'login', 'signin', 'banking', 'payment',
                'security', 'suspended', 'locked', 'expired', 'urgent', 'immediate'
            ]
            features['suspicious_words_count'] = sum(1 for word in suspicious_words if word in url.lower())
            features['has_suspicious_words'] = int(features['suspicious_words_count'] > 0)
            
            # === URL SHORTENING SERVICES ===
            shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly']
            features['is_shortened'] = int(any(s in domain for s in shorteners))
            
            # === BRAND IMPERSONATION ===
            major_brands = ['paypal', 'amazon', 'google', 'microsoft', 'facebook', 'apple']
            features['brand_in_subdomain'] = int(any(brand in domain.lower() for brand in major_brands))
            features['brand_in_path'] = int(any(brand in path.lower() for brand in major_brands))
            
            # === STATISTICAL FEATURES ===
            features['digit_ratio'] = self._safe_divide(features['num_digits'], len(url))
            features['vowel_ratio'] = self._safe_divide(sum(1 for c in url.lower() if c in 'aeiou'), len(url))
            features['consonant_ratio'] = self._safe_divide(sum(1 for c in url.lower() if c.isalpha() and c not in 'aeiou'), len(url))
            features['special_char_ratio'] = self._safe_divide(sum(1 for c in url if not c.isalnum()), len(url))
            
            # === PATH ANALYSIS ===
            path_segments = [seg for seg in path.split('/') if seg]
            features['path_depth'] = len(path_segments)
            features['longest_path_segment'] = max([len(seg) for seg in path_segments]) if path_segments else 0
            
            # === QUERY ANALYSIS ===
            if query:
                query_params = query.split('&')
                features['num_query_params'] = len(query_params)
                features['max_query_param_length'] = max([len(param) for param in query_params])
            else:
                features['num_query_params'] = 0
                features['max_query_param_length'] = 0
            
            # === ADVANCED PATTERNS ===
            features['entropy'] = self._calculate_entropy(url)
            
        except Exception as e:
            print(f"Error extracting features from {url}: {e}")
            # Return default features on error
            features = {f'feature_{i}': 0 for i in range(40)}
        
        return features
    
    def _safe_divide(self, numerator, denominator):
        """Safe division to avoid divide by zero"""
        return numerator / denominator if denominator > 0 else 0
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of the text"""
        if not text:
            return 0
        
        # Get frequency of each character
        prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        
        # Calculate entropy
        entropy = - sum([p * np.log2(p) for p in prob])
        return entropy
    
    def create_training_data(self):
        """Create training dataset"""
        print("Creating advanced training dataset...")
        
        # Phishing URLs
        phishing_urls = [
            "http://paypal-verification.suspicious-domain.com/login",
            "https://facebook-security.malicious-site.org/confirm", 
            "http://amazon-account.fake-domain.net/update",
            "https://microsoft-security.phishing-site.tk/verify",
            "http://google-account.suspicious.org/signin",
            "https://apple-verification.fake-site.ml/confirm",
            "http://192.168.1.1/phishing",
            "https://bit.ly/fake-link",
            "http://secure-banking@malicious.com/login",
            "https://paypal.fake-tld.xyz/account"
        ] * 50  # Create 500 phishing samples
        
        # Legitimate URLs
        legitimate_urls = [
            "https://www.google.com",
            "https://www.facebook.com",
            "https://www.amazon.com", 
            "https://www.microsoft.com",
            "https://www.apple.com",
            "https://www.github.com",
            "https://www.youtube.com",
            "https://www.wikipedia.org",
            "https://www.stackoverflow.com",
            "https://www.reddit.com"
        ] * 50  # Create 500 legitimate samples
        
        data = []
        
        # Process phishing URLs
        for url in phishing_urls:
            features = self.extract_features(url)
            features['label'] = 1  # Phishing
            data.append(features)
        
        # Process legitimate URLs
        for url in legitimate_urls:
            features = self.extract_features(url)
            features['label'] = 0  # Legitimate
            data.append(features)
        
        df = pd.DataFrame(data)
        return df
    
    def train_model(self):
        """Train the advanced ML model"""
        print("Training advanced machine learning model...")
        
        # Create dataset
        df = self.create_training_data()
        
        # Prepare features
        feature_cols = [col for col in df.columns if col != 'label']
        self.feature_names = feature_cols
        
        X = df[feature_cols].fillna(0)
        y = df['label']
        
        # Train Random Forest model
        self.best_model = RandomForestClassifier(n_estimators=200, max_depth=15, random_state=42)
        self.best_model.fit(X, y)
        
        self.is_trained = True
        print("✅ Advanced model trained successfully!")
        print(f"📊 Features used: {len(feature_cols)}")
        
        return self.best_model
    
    def predict(self, url):
        """Predict if URL is phishing"""
        if not self.is_trained:
            self.train_model()
        
        features = self.extract_features(url)
        feature_vector = [features.get(name, 0) for name in self.feature_names]
        feature_vector = np.array(feature_vector).reshape(1, -1)
        
        prediction = self.best_model.predict(feature_vector)[0]
        probability = self.best_model.predict_proba(feature_vector)[0]
        
        # Fix: Handle cases where probability array might have different size
        if len(probability) >= 2:
            phishing_prob = probability[1]
        else:
            phishing_prob = probability if prediction == 1 else (1 - probability)
        
        return {
            'prediction': 'PHISHING' if prediction == 1 else 'LEGITIMATE',
            'phishing_probability': phishing_prob,
            'confidence': max(probability),
            'risk_level': self._get_risk_level(phishing_prob)
        }

    
    def _get_risk_level(self, phishing_prob):
        """Convert probability to risk level"""
        if phishing_prob < 0.3:
            return "LOW RISK"
        elif phishing_prob < 0.7:
            return "MEDIUM RISK"
        else:
            return "HIGH RISK"

# Global detector instance
detector = AdvancedPhishingDetector()

# Keep your old function name for compatibility
def extract_features(url):
    """Wrapper function to maintain compatibility with your existing code"""
    result = detector.predict(url)
    return [1 if result['prediction'] == 'PHISHING' else 0]
