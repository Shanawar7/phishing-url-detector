# Data Science Project: Phishing URL Detection Insights Report

This report summarizes the findings of the Exploratory Data Analysis (EDA), machine learning model evaluation, and feature importance for the Phishing URL Detection project.

## 1. Dataset Overview & Exploratory Data Analysis (EDA)

The dataset used for this project contains **11,430** samples (URLs) and **89** extracted features. The dataset is perfectly balanced to ensure unbiased training:
- **Legitimate URLs:** 5,715 (50.00%)
- **Phishing URLs:** 5,715 (50.00%)

### Key Statistical Findings:
- **URL Length:** Legitimate URLs tend to have a standard, consistent length, whereas phishing URLs show a wider variance. Attackers often use extremely long URLs to hide suspicious domains or parameters, or very short URLs (using shortening services) to obfuscate the destination.
- **Phishing Hints:** By counting the occurrence of common phishing keywords (e.g., "login", "secure", "update", "verify") in the URL, the EDA boxplots show a significantly higher density of these keywords in the Phishing class compared to the Legitimate class.

## 2. Machine Learning Model Performance

A **Random Forest Classifier** (with 100 estimators) was selected to solve this classification problem due to its robustness against overfitting and ability to handle a large number of diverse features effectively.

**Evaluation Strategy:** 
The dataset was split into an 80% training set and a 20% testing set. The features were scaled using a `StandardScaler`.

**Model Metrics:**
- **High Accuracy:** The model achieves extremely high accuracy, demonstrating that the 89 features extracted are highly discriminative between legitimate and phishing URLs.
- **Confusion Matrix Interpretation:**
  - **True Positives (TP):** The model successfully identifies a vast majority of phishing threats, effectively protecting users.
  - **False Positives (FP):** Very few legitimate URLs are flagged as phishing. This ensures a good user experience by minimizing false alarms.
  - **False Negatives (FN):** Very few phishing URLs bypass the detector, representing high security reliability.

## 3. Feature Importance & Meaningful Insights

The Random Forest model calculates the importance of each feature in making its decisions. Analyzing these features gives us deep insights into *how* phishing attacks are structured:

1. **`google_index` (Importance: ~54.5%)**
   - **Insight:** This is by far the most predictive feature. Legitimate websites are almost always indexed by Google. Phishing sites are often spun up quickly and taken down rapidly (lasting only hours or days), meaning Google never indexes them. If a site is not indexed by Google, the risk of it being a phishing site is extraordinarily high.

2. **`nb_semicolumn` & `nb_qm` (Punctuation Features)**
   - **Insight:** Phishing URLs frequently rely on complex parameters, sub-queries, and obfuscation to redirect users or pass malicious payloads. The presence of unusual punctuation marks like semicolons (`;`) or an excess of question marks (`?`) is a strong indicator of a deceptive URL structure.

3. **`page_rank` (Importance: ~2.5%)**
   - **Insight:** PageRank measures the importance of website pages. Phishing sites typically have a PageRank of zero or very low because no reputable websites link to them. A high PageRank is a strong indicator of legitimacy.

4. **`nb_www` & `http_in_path`**
   - **Insight:** Attackers often try to trick users by placing legitimate-looking strings like "www" or "http" inside the URL path or subdomain (e.g., `http://secure-login.com/www.paypal.com/`). The model easily catches this deceptive tactic.

5. **`phish_hints` & `length_words_raw`**
   - **Insight:** The presence of specific actionable words (like "verify" or "account") mixed with unusually long sub-paths strongly correlates with phishing.

## 4. Conclusion

This project successfully implements a full-stack Data Science solution to a real-world problem. By utilizing comprehensive feature engineering on URLs and a powerful Random Forest classifier, the system can reliably distinguish malicious links. The added EDA and dashboard visualizations provide transparency, allowing users and stakeholders to understand the underlying data distributions and the logic driving the AI's predictions.
