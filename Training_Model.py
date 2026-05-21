import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import pickle

# Loading the cleaned dataset
df = pd.read_csv('cleaned_dataset.csv')

# Selecting features and target
features = [
    'length_url', 'length_hostname', 'ip', 'nb_dots', 'nb_hyphens', 'nb_at', 'nb_qm', 'nb_and',
    'nb_or', 'nb_eq', 'nb_underscore', 'nb_tilde', 'nb_percent', 'nb_slash', 'nb_star', 'nb_colon',
    'nb_comma', 'nb_semicolumn', 'nb_dollar', 'nb_space', 'nb_www', 'nb_com', 'nb_dslash',
    'http_in_path', 'https_token', 'ratio_digits_url', 'ratio_digits_host', 'punycode', 'port',
    'tld_in_path', 'tld_in_subdomain', 'abnormal_subdomain', 'nb_subdomains', 'prefix_suffix',
    'random_domain', 'shortening_service', 'path_extension', 'nb_redirection', 'nb_external_redirection',
    'length_words_raw', 'char_repeat', 'shortest_words_raw', 'shortest_word_host', 'shortest_word_path',
    'longest_words_raw', 'longest_word_host', 'longest_word_path', 'avg_words_raw', 'avg_word_host',
    'avg_word_path', 'phish_hints', 'domain_in_brand', 'brand_in_subdomain', 'brand_in_path',
    'suspecious_tld', 'statistical_report', 'nb_hyperlinks', 'ratio_intHyperlinks', 'ratio_extHyperlinks',
    'ratio_nullHyperlinks', 'nb_extCSS', 'ratio_intRedirection', 'ratio_extRedirection', 'ratio_intErrors',
    'ratio_extErrors', 'login_form', 'external_favicon', 'links_in_tags', 'submit_email',
    'ratio_intMedia', 'ratio_extMedia', 'sfh', 'iframe', 'popup_window', 'safe_anchor', 'onmouseover',
    'right_clic', 'empty_title', 'domain_in_title', 'domain_with_copyright', 'whois_registered_domain',
    'domain_registration_length', 'domain_age', 'web_traffic', 'dns_record', 'google_index', 'page_rank'
]
X = df[features]
y = df['is_phishing'].map({'Yes': 1, 'No': 0})  # Converting to binary (1 for phishing, 0 for legitimate)

# Splitting the data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Scaling the features
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# Training the Random Forest Classifier
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train_scaled, y_train)

# Evaluating the model
y_pred = model.predict(X_test_scaled)
print("Accuracy Score:", accuracy_score(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred))
print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Saving the model and scaler
with open('phishing_model.pkl', 'wb') as f:
    pickle.dump(model, f)
with open('scaler.pkl', 'wb') as f:
    pickle.dump(scaler, f)

# Function to predict phishing probability for a new URL
def predict_phishing(url_data, model, scaler):
    # Assuming url_data is a dictionary with the same features as the dataset
    url_df = pd.DataFrame([url_data], columns=features)
    url_scaled = scaler.transform(url_df)
    prediction = model.predict(url_scaled)[0]
    probability = model.predict_proba(url_scaled)[0][1]  # Probability of being phishing
    return 'Phishing' if prediction == 1 else 'Legitimate', probability

# Example usage
example_url = X.iloc[0].to_dict()
result, prob = predict_phishing(example_url, model, scaler)
print(f"\nExample URL Prediction: {result}, Phishing Probability: {prob:.2%}")

# Saving feature names for future use
with open('feature_names.pkl', 'wb') as f:
    pickle.dump(features, f)