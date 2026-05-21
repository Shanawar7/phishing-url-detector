from flask import Flask, request, jsonify
from flask_cors import CORS
import pandas as pd
import pickle
import urllib.parse
import re
import socket
import whois
import time
from tld import get_tld
from urllib.parse import urlparse
import numpy as np
import requests
from bs4 import BeautifulSoup
import warnings
import hashlib
import ssl
import datetime
from collections import Counter
warnings.filterwarnings('ignore')

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Loading the trained model, scaler, and feature names
try:
    with open('phishing_model.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('scaler.pkl', 'rb') as f:
        scaler = pickle.load(f)
    with open('feature_names.pkl', 'rb') as f:
        features = pickle.load(f)
    print("Model loaded successfully!")
except Exception as e:
    print(f"Error loading model: {e}")
    model, scaler, features = None, None, None

def _is_random_domain(hostname):
    """Check if domain appears to be randomly generated."""
    if not hostname or len(hostname) < 10:
        return False
    
    # Check for high digit ratio
    digit_ratio = sum(c.isdigit() for c in hostname) / len(hostname)
    if digit_ratio > 0.3:
        return True
    
    # Check for uncommon character patterns
    consonant_clusters = re.findall(r'[bcdfghjklmnpqrstvwxyz]{4,}', hostname.lower())
    if consonant_clusters:
        return True
    
    return False

def _calculate_entropy(text):
    """Calculate Shannon entropy of text."""
    if not text:
        return 0
    
    char_counts = Counter(text)
    text_len = len(text)
    entropy = 0
    
    for count in char_counts.values():
        p = count / text_len
        entropy -= p * np.log2(p)
    
    return entropy

def _calculate_statistical_report(features):
    """Calculate statistical report based on multiple risk factors."""
    risk_score = 0
    
    # High-risk indicators
    if features.get('phish_hints', 0) > 2:
        risk_score += 2
    if features.get('suspecious_tld', 0):
        risk_score += 1
    if features.get('ip', 0):
        risk_score += 2
    if features.get('shortening_service', 0):
        risk_score += 1
    if features.get('very_new_domain', 0):
        risk_score += 1
    if features.get('brand_in_subdomain', 0):
        risk_score += 2
    
    return 1 if risk_score >= 3 else 0

def extract_enhanced_features(url, timeout=5):
    """Extract comprehensive features from a URL with improved feature engineering."""
    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname or ''
        path = parsed_url.path or ''
        query = parsed_url.query or ''
        full_url = url.lower()

        # Initialize all features
        url_features = {feature: 0 for feature in features}

        # Basic URL features
        url_features['length_url'] = len(url)
        url_features['length_hostname'] = len(hostname)
        url_features['nb_dots'] = url.count('.')
        url_features['nb_hyphens'] = url.count('-')
        url_features['nb_at'] = url.count('@')
        url_features['nb_qm'] = url.count('?')
        url_features['nb_and'] = url.count('&')
        url_features['nb_or'] = url.count('|')
        url_features['nb_eq'] = url.count('=')
        url_features['nb_underscore'] = url.count('_')
        url_features['nb_tilde'] = url.count('~')
        url_features['nb_percent'] = url.count('%')
        url_features['nb_slash'] = url.count('/')
        url_features['nb_star'] = url.count('*')
        url_features['nb_colon'] = url.count(':')
        url_features['nb_comma'] = url.count(',')
        url_features['nb_semicolumn'] = url.count(';')
        url_features['nb_dollar'] = url.count('$')
        url_features['nb_space'] = url.count(' ')

        # Binary features
        url_features['nb_www'] = 1 if 'www' in hostname else 0
        url_features['nb_com'] = 1 if '.com' in hostname else 0
        url_features['nb_dslash'] = 1 if '//' in url[8:] else 0
        url_features['http_in_path'] = 1 if 'http' in path else 0
        url_features['https_token'] = 1 if 'https' in path else 0

        # Enhanced ratio calculations
        digits = sum(c.isdigit() for c in url)
        url_features['ratio_digits_url'] = digits / len(url) if len(url) > 0 else 0
        digits_host = sum(c.isdigit() for c in hostname)
        url_features['ratio_digits_host'] = digits_host / len(hostname) if len(hostname) > 0 else 0

        # Advanced features
        url_features['punycode'] = 1 if hostname.startswith('xn--') else 0
        url_features['port'] = 1 if parsed_url.port and parsed_url.port not in [80, 443] else 0

        # Enhanced TLD features
        tld = ''
        try:
            tld_info = get_tld(url, as_object=True, fail_silently=True)
            if tld_info:
                tld = tld_info.tld
                url_features['tld_in_path'] = 1 if tld in path else 0
                subdomain = tld_info.subdomain
                url_features['tld_in_subdomain'] = 1 if tld in subdomain else 0
        except:
            pass

        # Enhanced subdomain analysis
        if hostname:
            parts = hostname.split('.')
            if len(parts) >= 2:
                url_features['nb_subdomains'] = len(parts) - 2
                subdomains = parts[:-2]
                url_features['abnormal_subdomain'] = 1 if any(len(sub) > 15 for sub in subdomains) else 0
                
                # Check for suspicious subdomain patterns
                suspicious_patterns = ['secure', 'login', 'update', 'verify', 'account']
                url_features['suspicious_subdomain'] = 1 if any(pattern in '.'.join(subdomains) for pattern in suspicious_patterns) else 0
            else:
                url_features['nb_subdomains'] = 0

        # Enhanced suspicious patterns
        url_features['prefix_suffix'] = 1 if '-' in hostname else 0
        url_features['random_domain'] = 1 if _is_random_domain(hostname) else 0

        # URL shortening services (expanded list)
        shortening_services = [
            'bit.ly', 't.co', 'goo.gl', 'tinyurl.com', 'rebrand.ly', 'short.link', 
            'ow.ly', 'buff.ly', 'is.gd', 'tiny.cc', 'url.cn', 'v.gd', 'tr.im'
        ]
        url_features['shortening_service'] = 1 if any(service in hostname for service in shortening_services) else 0

        # Enhanced path analysis
        url_features['path_extension'] = 1 if path.endswith(('.php', '.html', '.asp', '.jsp', '.exe', '.cgi')) else 0
        
        # Suspicious path patterns
        suspicious_paths = ['admin', 'login', 'signin', 'account', 'verify', 'update', 'secure']
        url_features['suspicious_path'] = 1 if any(pattern in path.lower() for pattern in suspicious_paths) else 0

        # Enhanced word analysis
        words = re.findall(r'\w+', full_url)
        if words:
            word_lengths = [len(word) for word in words]
            url_features['length_words_raw'] = len(words)
            url_features['shortest_words_raw'] = min(word_lengths, default=0)
            url_features['longest_words_raw'] = max(word_lengths, default=0)
            url_features['avg_words_raw'] = sum(word_lengths) / len(word_lengths)
            
            # Check for repeated words
            word_counts = Counter(words)
            url_features['repeated_words'] = 1 if any(count > 1 for count in word_counts.values()) else 0
        
        # Enhanced host word analysis
        if hostname:
            host_words = hostname.split('.')
            if host_words:
                host_lengths = [len(word) for word in host_words]
                url_features['shortest_word_host'] = min(host_lengths, default=0)
                url_features['longest_word_host'] = max(host_lengths, default=0)
                url_features['avg_word_host'] = sum(host_lengths) / len(host_lengths)

        # Enhanced path word analysis
        if path and path != '/':
            path_words = [word for word in path.split('/') if word]
            if path_words:
                path_lengths = [len(word) for word in path_words]
                url_features['shortest_word_path'] = min(path_lengths, default=0)
                url_features['longest_word_path'] = max(path_lengths, default=0)
                url_features['avg_word_path'] = sum(path_lengths) / len(path_lengths)

        # Enhanced character analysis
        if url:
            char_counts = Counter(url)
            url_features['char_repeat'] = max(char_counts.values())
            url_features['entropy'] = _calculate_entropy(url)

        # Enhanced phishing keywords
        phishing_keywords = [
            'login', 'signin', 'update', 'secure', 'account', 'verify', 'confirm', 
            'suspend', 'restrict', 'alert', 'warning', 'urgent', 'expired', 'validate',
            'authenticate', 'activation', 'locked', 'blocked', 'security', 'billing'
        ]
        url_features['phish_hints'] = sum(1 for keyword in phishing_keywords if keyword in full_url)

        # Enhanced brand analysis
        popular_brands = [
            'paypal', 'amazon', 'apple', 'google', 'facebook', 'microsoft', 'netflix', 
            'instagram', 'twitter', 'linkedin', 'ebay', 'yahoo', 'chase', 'citibank',
            'bankofamerica', 'wells', 'adobe', 'dropbox', 'github', 'spotify'
        ]
        url_features['domain_in_brand'] = 1 if any(brand in hostname for brand in popular_brands) else 0
        
        if hostname:
            first_subdomain = hostname.split('.')[0]
            url_features['brand_in_subdomain'] = 1 if any(brand in first_subdomain for brand in popular_brands) else 0
        
        url_features['brand_in_path'] = 1 if any(brand in path for brand in popular_brands) else 0

        # Enhanced suspicious TLD
        suspicious_tlds = ['tk', 'xyz', 'top', 'click', 'download', 'stream', 'science', 'racing', 'work', 'date']
        url_features['suspecious_tld'] = 1 if tld in suspicious_tlds else 0

        # Enhanced IP address check
        try:
            socket.inet_aton(hostname)
            url_features['ip'] = 1
        except:
            url_features['ip'] = 0

        # Enhanced WHOIS information
        try:
            w = whois.whois(hostname)
            url_features['whois_registered_domain'] = 1 if w.domain_name else 0
            
            # Enhanced domain age calculation
            if w.creation_date:
                creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                age_days = (datetime.datetime.now() - creation_date).days
                url_features['domain_age'] = age_days / 365  # Convert to years
                
                # Flag very new domains (less than 30 days)
                url_features['very_new_domain'] = 1 if age_days < 30 else 0
            else:
                url_features['domain_age'] = -1
                url_features['very_new_domain'] = 0
                
            # Enhanced registration length
            if w.expiration_date and w.creation_date:
                exp_date = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
                creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                reg_length = (exp_date - creation_date).days / 365
                url_features['domain_registration_length'] = reg_length
                
                # Flag short registration periods
                url_features['short_registration'] = 1 if reg_length < 1 else 0
            else:
                url_features['domain_registration_length'] = -1
                url_features['short_registration'] = 0
                
        except:
            url_features['whois_registered_domain'] = 0
            url_features['domain_age'] = -1
            url_features['domain_registration_length'] = -1
            url_features['very_new_domain'] = 0
            url_features['short_registration'] = 0

        # Enhanced web content analysis
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            response = requests.get(url, timeout=timeout, allow_redirects=True, headers=headers)
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Enhanced link analysis
            all_links = soup.find_all('a', href=True)
            url_features['nb_hyperlinks'] = len(all_links)
            
            if all_links:
                internal_links = sum(1 for link in all_links if hostname in link['href'])
                external_links = len(all_links) - internal_links
                url_features['ratio_intHyperlinks'] = internal_links / len(all_links)
                url_features['ratio_extHyperlinks'] = external_links / len(all_links)
                
                # Check for suspicious redirect patterns
                redirect_links = sum(1 for link in all_links if 'redirect' in link['href'].lower())
                url_features['suspicious_redirects'] = 1 if redirect_links > 0 else 0
            
            # Enhanced form analysis
            forms = soup.find_all('form')
            url_features['login_form'] = 1 if any('login' in str(form).lower() or 'password' in str(form).lower() for form in forms) else 0
            url_features['multiple_forms'] = 1 if len(forms) > 3 else 0
            
            # Enhanced CSS analysis
            css_links = soup.find_all('link', rel='stylesheet')
            external_css = sum(1 for css in css_links if 'href' in css.attrs and hostname not in css['href'])
            url_features['nb_extCSS'] = external_css
            
            # Enhanced iframe analysis
            iframes = soup.find_all('iframe')
            url_features['iframe'] = 1 if iframes else 0
            url_features['hidden_iframe'] = 1 if any('hidden' in str(iframe) for iframe in iframes) else 0
            
            # Enhanced title analysis
            title = soup.find('title')
            if title:
                url_features['empty_title'] = 1 if not title.text.strip() else 0
                url_features['domain_in_title'] = 1 if hostname in title.text.lower() else 0
                url_features['suspicious_title'] = 1 if any(word in title.text.lower() for word in ['login', 'secure', 'update', 'verify']) else 0
            else:
                url_features['empty_title'] = 1
                url_features['domain_in_title'] = 0
                url_features['suspicious_title'] = 0
            
            # Check for SSL certificate
            if url.startswith('https://'):
                try:
                    context = ssl.create_default_context()
                    with socket.create_connection((hostname, 443), timeout=5) as sock:
                        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                            cert = ssock.getpeercert()
                            url_features['valid_ssl'] = 1 if cert else 0
                except:
                    url_features['valid_ssl'] = 0
            else:
                url_features['valid_ssl'] = 0
                
        except:
            # Default values if page can't be fetched
            url_features['nb_hyperlinks'] = 0
            url_features['ratio_intHyperlinks'] = 0
            url_features['ratio_extHyperlinks'] = 0
            url_features['login_form'] = 0
            url_features['nb_extCSS'] = 0
            url_features['iframe'] = 0
            url_features['empty_title'] = 0
            url_features['domain_in_title'] = 0
            url_features['valid_ssl'] = 0

        # Set default values for remaining features
        remaining_features = [
            'nb_redirection', 'nb_external_redirection', 'ratio_nullHyperlinks',
            'ratio_intRedirection', 'ratio_extRedirection', 'ratio_intErrors', 
            'ratio_extErrors', 'external_favicon', 'links_in_tags', 'submit_email',
            'ratio_intMedia', 'ratio_extMedia', 'sfh', 'popup_window', 'safe_anchor',
            'onmouseover', 'right_clic', 'domain_with_copyright', 'web_traffic',
            'dns_record', 'google_index', 'page_rank', 'statistical_report'
        ]
        
        for feature in remaining_features:
            if feature not in url_features:
                url_features[feature] = 0

        # Enhanced special feature calculations
        url_features['dns_record'] = 1 if hostname else 0
        url_features['google_index'] = 1 if 'google' in hostname else 0
        url_features['statistical_report'] = _calculate_statistical_report(url_features)

        return url_features

    except Exception as e:
        print(f"Error extracting features: {e}")
        return None

def predict_phishing_enhanced(url, debug=False):
    """Enhanced phishing prediction with improved confidence scoring."""
    if not all([model, scaler, features]):
        return "Error", 0.0, ["Model not loaded properly."]
    
    url_features = extract_enhanced_features(url)
    if url_features is None:
        return "Error", 0.0, ["Unable to extract features from the URL."]

    # Create DataFrame
    url_df = pd.DataFrame([url_features], columns=features)
    
    # Scale features
    url_scaled = scaler.transform(url_df)
    
    # Get prediction
    prediction = model.predict(url_scaled)[0]
    probabilities = model.predict_proba(url_scaled)[0]
    phishing_probability = probabilities[1]
    
    # Enhanced post-processing with confidence adjustment
    hostname = urlparse(url).hostname or ''
    
    # Enhanced whitelist of legitimate domains
    legitimate_domains = [
        'google.com', 'facebook.com', 'amazon.com', 'microsoft.com', 'apple.com',
        'youtube.com', 'twitter.com', 'instagram.com', 'linkedin.com', 'github.com',
        'stackoverflow.com', 'wikipedia.org', 'reddit.com', 'netflix.com', 'spotify.com',
        'dropbox.com', 'adobe.com', 'office.com', 'live.com', 'gmail.com'
    ]
    
    # Check for known legitimate domains
    is_legitimate_domain = any(domain in hostname for domain in legitimate_domains)
    
    # Adjust confidence based on domain reputation
    if is_legitimate_domain:
        if prediction == 1:
            phishing_probability = min(phishing_probability, 0.25)
            if phishing_probability < 0.5:
                prediction = 0
    
    # Additional confidence adjustments
    if url_features.get('ip', 0) == 1:
        phishing_probability = max(phishing_probability, 0.8)
        prediction = 1
    
    if url_features.get('phish_hints', 0) >= 3:
        phishing_probability = max(phishing_probability, 0.75)
        prediction = 1
    
    # Generate detailed risk analysis
    risk_factors = []
    if url_features.get('phish_hints', 0) > 0:
        risk_factors.append(f"Contains {url_features['phish_hints']} phishing keywords")
    if url_features.get('suspecious_tld', 0):
        risk_factors.append("Uses suspicious TLD")
    if url_features.get('ip', 0):
        risk_factors.append("Uses IP address instead of domain")
    if url_features.get('brand_in_subdomain', 0):
        risk_factors.append("Brand name in subdomain (possible impersonation)")
    if url_features.get('very_new_domain', 0):
        risk_factors.append("Very new domain (less than 30 days)")
    if url_features.get('shortening_service', 0):
        risk_factors.append("Uses URL shortening service")
    
    result = 'Phishing' if prediction == 1 else 'Legitimate'
    
    return result, phishing_probability, risk_factors

# API Routes
@app.route('/', methods=['GET'])
def home():
    """Health check endpoint."""
    return jsonify({
        'status': 'success',
        'message': 'Phishing Detection API is running',
        'version': '1.0.0'
    })

@app.route('/predict', methods=['POST'])
def predict():
    """Main prediction endpoint."""
    try:
        # Get JSON data from request
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({
                'status': 'error',
                'message': 'URL is required in the request body'
            }), 400
        
        url = data['url'].strip()
        
        if not url:
            return jsonify({
                'status': 'error',
                'message': 'URL cannot be empty'
            }), 400
        
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Get prediction
        result, probability, risk_factors = predict_phishing_enhanced(url)
        
        # Prepare response
        response = {
            'status': 'success',
            'url': url,
            'prediction': result,
            'probability': round(probability, 4),
            'confidence': round(probability * 100, 2),
            'risk_factors': risk_factors,
            'is_phishing': result == 'Phishing'
        }
        
        return jsonify(response)
        
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'An error occurred: {str(e)}'
        }), 500

@app.route('/batch_predict', methods=['POST'])
def batch_predict():
    """Batch prediction endpoint for multiple URLs."""
    try:
        data = request.get_json()
        
        if not data or 'urls' not in data:
            return jsonify({
                'status': 'error',
                'message': 'URLs list is required in the request body'
            }), 400
        
        urls = data['urls']
        
        if not isinstance(urls, list):
            return jsonify({
                'status': 'error',
                'message': 'URLs must be provided as a list'
            }), 400
        
        if len(urls) > 10:  # Limit batch size
            return jsonify({
                'status': 'error',
                'message': 'Maximum 10 URLs allowed per batch request'
            }), 400
        
        results = []
        
        for url in urls:
            try:
                url = url.strip()
                if not url.startswith(('http://', 'https://')):
                    url = 'https://' + url
                
                result, probability, risk_factors = predict_phishing_enhanced(url)
                
                results.append({
                    'url': url,
                    'prediction': result,
                    'probability': round(probability, 4),
                    'confidence': round(probability * 100, 2),
                    'risk_factors': risk_factors,
                    'is_phishing': result == 'Phishing'
                })
                
            except Exception as e:
                results.append({
                    'url': url,
                    'error': str(e),
                    'prediction': 'Error',
                    'probability': 0,
                    'confidence': 0,
                    'risk_factors': [],
                    'is_phishing': False
                })
        
        return jsonify({
            'status': 'success',
            'results': results
        })
        
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'An error occurred: {str(e)}'
        }), 500

@app.route('/health', methods=['GET'])
def health():
    """Detailed health check."""
    model_status = 'loaded' if all([model, scaler, features]) else 'not loaded'
    
    return jsonify({
        'status': 'success',
        'api_status': 'running',
        'model_status': model_status,
        'features_count': len(features) if features else 0,
        'endpoints': [
            {'path': '/', 'method': 'GET', 'description': 'Basic health check'},
            {'path': '/predict', 'method': 'POST', 'description': 'Single URL prediction'},
            {'path': '/batch_predict', 'method': 'POST', 'description': 'Batch URL prediction'},
            {'path': '/health', 'method': 'GET', 'description': 'Detailed health check'}
        ]
    })

if __name__ == '__main__':
    # Check if model is loaded
    if not all([model, scaler, features]):
        print("Warning: Model components not loaded properly!")
        print("Make sure the following files exist in the same directory:")
        print("- phishing_model.pkl")
        print("- scaler.pkl") 
        print("- feature_names.pkl")
    
    print("Starting Phishing Detection API...")
    print("API will be available at: http://localhost:5000")
    print("Endpoints:")
    print("  GET  /          - Basic health check")
    print("  POST /predict   - Single URL prediction")
    print("  POST /batch_predict - Batch URL prediction")
    print("  GET  /health    - Detailed health check")
    
    app.run(debug=True, host='0.0.0.0', port=5000)