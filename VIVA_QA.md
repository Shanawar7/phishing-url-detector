# Phishing URL Detector Viva Q&A

This file contains the 13 viva questions and the answers provided for the project.

## Q1: Give the overview of the project?

**Answer:**
- A Flask-based Phishing URL Detector with a web UI and an API using a RandomForest model.
- `app.py` handles user auth, dashboard, scan history, analytics, and SQLite persistence.
- `api.py` exposes prediction endpoints and loads model artifacts.
- `Model.py` contains standalone prediction and feature extraction logic.
- `Clean.py` cleans `dataset.csv` into `cleaned_dataset.csv`.
- `Training_Model.py` trains the model and saves `phishing_model.pkl`, `scaler.pkl`, and `feature_names.pkl`.
- `eda_script.py` generates descriptive statistics and visualizations.

## Q2: Which model you used and why?

**Answer:**
- Used **Random Forest**.
- Because it handles tabular feature data well, is robust to noisy features, and provides strong baseline performance.
- It is easy to train, stable, and works well for phishing detection with engineered URL features.

## Q3: How did you perform the preprocessing on the dataset?

**Answer:**
- In `Clean.py`:
  - Load `dataset.csv`.
  - Drop rows with missing values.
  - Convert listed columns to numeric with `pd.to_numeric(..., errors='coerce')`.
  - Replace invalid values with `0`.
  - Convert `status` into binary `is_phishing` label (`Yes`/`No`).
  - Ensure `url` is string.
  - Remove duplicate rows.
  - Save to `cleaned_dataset.csv`.

## Q4: What is the division of testing and training?

**Answer:**
- Used **80% training** and **20% testing**.
- Implemented with `train_test_split(X, y, test_size=0.2, random_state=42)`.

## Q5: What is the project flow?

**Answer:**
- Dataset loaded from `dataset.csv`.
- Cleaned by `Clean.py` to `cleaned_dataset.csv`.
- Training via `Training_Model.py`: select features, scale with `StandardScaler`, train RandomForest, save model artifacts.
- API in `api.py` loads model and scaler, extracts features from input URL, scales inputs, predicts, post-processes, and returns JSON.
- Web app in `app.py` manages users, sessions, scan storage, and displays dashboards and analytics.

## Q6: How is your project detecting the URL is phishing or not? On what basis?

**Answer:**
- Detection is based on engineered features from the URL, hostname, page content, WHOIS, and registration data.
- It uses features like URL length, dots/hyphens, suspicious words, IP detection, suspicious TLDs, keyword counts, brand impersonation, shortening services, WHOIS domain age, and page metadata.
- These features are passed to the model, which predicts phishing or legitimate.

## Q7: Do you have some rule-based things? or something like fuzzy logic used? if yes then where and why?

**Answer:**
- Yes, there is rule-based logic in `api.py`/`Model.py` after prediction.
- Examples:
  - Whitelist of known legitimate domains reduces phishing confidence.
  - IP address presence forces higher phishing probability.
  - High phishing keyword counts raise probability.
- This is not formal fuzzy logic, but it is rule-based post-processing to refine model output.

## Q8: Tell me about the dataset? How it divided into phishing, safe, and wrong URL?

**Answer:**
- The raw dataset is `dataset.csv`.
- Cleaned dataset is `cleaned_dataset.csv`.
- The dataset contains URL feature values and a `status` label.
- The label is mapped to `is_phishing`: `phishing` becomes `Yes`, and other values become `No`.
- Phishing vs safe is determined by the dataset label.

## Q9: How did you implement EDA? Explain everything.

**Answer:**
- `eda_script.py` loads `cleaned_dataset.csv`.
- Writes descriptive statistics to `static/descriptive_statistics.txt`.
- Generates plots saved in `static/images/`:
  - Target distribution of phishing vs legitimate.
  - URL length distribution by class.
  - Correlation matrix of top features with the target.
  - Boxplot of phishing hint counts by class.
- EDA highlights class distribution, feature relationships, and important patterns.

## Q10: You have port 5000 and 8000. How is it working? Explain the workflow.

**Answer:**
- Port **5000** is used by `api.py`, the prediction API.
- Port **8000** is used by `app.py`, the web application.
- The API handles machine learning prediction and returns JSON results.
- The web app handles user management, session state, scan history, and analytics.
- The web UI can call the API for predictions and then store results in SQLite.

## Q11: You chose Random Forest? Why this? Why can't anything else? Is there any other approach? If yes how is it better and why you didn't use that?

**Answer:**
- Random Forest was chosen because it is robust for tabular data, easy to deploy, and performs well with many engineered features.
- Other approaches exist, such as XGBoost, LightGBM, Logistic Regression, SVM, or neural networks.
- XGBoost/LightGBM may provide better accuracy on tabular data.
- Logistic Regression and SVM are possible but may require more tuning.
- Neural networks are more complex and harder to interpret.
- Random Forest was a practical tradeoff between performance, simplicity, and explainability.

## Q12: You used StandardScaler but if there is no need for these in Random Forest?

**Answer:**
- Correct: Random Forest does not require scaling.
- Scaling was used for consistency and because the pipeline may support other models later.
- It keeps the feature vector in the same range and avoids large magnitude differences.
- The model will still work without scaling, but the pipeline uses the saved scaler for consistency.

## Q13: What is the whole workflow of the project? From user URL input to result?

**Answer:**
1. User inputs a URL in the UI.
2. The app or API receives the URL and formats it.
3. `extract_enhanced_features(url)` computes many features from URL, hostname, WHOIS, and page content.
4. The features are assembled into a vector matching `feature_names`.
5. The vector is scaled with `StandardScaler`.
6. The RandomForest model predicts phishing probability.
7. Rule-based adjustments refine the prediction.
8. The API returns JSON with `prediction`, `probability`, `confidence`, and `risk_factors`.
9. The frontend displays the result, and if logged in, stores scan history in SQLite.
