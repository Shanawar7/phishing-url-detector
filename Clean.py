import pandas as pd
import numpy as np

# Loading the dataset
df = pd.read_csv('dataset.csv')

# Cleaning the data
# Removing any rows with missing values
df = df.dropna()

# Converting numerical columns to appropriate types, handling invalid values
numerical_columns = [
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

for col in numerical_columns:
    # Converting to numeric, coercing errors to NaN
    df[col] = pd.to_numeric(df[col], errors='coerce')
    # Filling NaN with 0 for numerical columns
    df[col] = df[col].fillna(0)

# Converting status to binary phishing indicator
df['is_phishing'] = df['status'].apply(lambda x: 'Yes' if str(x).lower() == 'phishing' else 'No')

# Ensuring URL column is string type
df['url'] = df['url'].astype(str)

# Removing any duplicate rows
df = df.drop_duplicates()

# Saving the cleaned dataset with the new column
df.to_csv('cleaned_dataset.csv', index=False)

# Displaying the first few rows to verify
print(df.head())
print("\nColumns in cleaned dataset:", df.columns.tolist())
print("Number of rows after cleaning:", len(df))