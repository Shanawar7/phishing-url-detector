import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import os

def run_eda():
    print("Starting Exploratory Data Analysis (EDA)...")
    
    # Load dataset
    df = pd.read_csv('cleaned_dataset.csv')
    
    # Ensure images directory exists
    os.makedirs('static/images', exist_ok=True)
    
    # 1. Descriptive Statistics
    print("Generating Descriptive Statistics...")
    with open('static/descriptive_statistics.txt', 'w') as f:
        f.write("=== Dataset Descriptive Statistics ===\n\n")
        f.write(f"Total number of samples: {len(df)}\n")
        f.write(f"Total number of features: {len(df.columns) - 1}\n\n")
        
        f.write("--- Class Distribution ---\n")
        class_counts = df['is_phishing'].value_counts()
        for idx, val in class_counts.items():
            f.write(f"{idx}: {val} ({val/len(df)*100:.2f}%)\n")
        
        f.write("\n--- Basic Statistics for Numerical Features ---\n")
        f.write(df.describe().to_string())
    print("Descriptive statistics saved to 'static/descriptive_statistics.txt'.")

    # Set seaborn style for better visuals
    sns.set_theme(style="whitegrid")

    # 2. Target Distribution Plot
    print("Generating Target Distribution Plot...")
    plt.figure(figsize=(8, 6))
    ax = sns.countplot(x='is_phishing', data=df, palette='Set2')
    plt.title('Distribution of Phishing vs Legitimate URLs', fontsize=16)
    plt.xlabel('Is Phishing?', fontsize=14)
    plt.ylabel('Count', fontsize=14)
    for p in ax.patches:
        ax.annotate(f'{p.get_height()}', (p.get_x() + p.get_width() / 2., p.get_height()),
                    ha='center', va='baseline', fontsize=12, color='black', xytext=(0, 5),
                    textcoords='offset points')
    plt.tight_layout()
    plt.savefig('static/images/target_distribution.png')
    plt.close()

    # 3. URL Length Comparison
    print("Generating URL Length Distribution Plot...")
    plt.figure(figsize=(10, 6))
    sns.kdeplot(data=df[df['is_phishing'] == 'No']['length_url'], label='Legitimate', fill=True, color='green')
    sns.kdeplot(data=df[df['is_phishing'] == 'Yes']['length_url'], label='Phishing', fill=True, color='red')
    plt.title('Distribution of URL Lengths by Class', fontsize=16)
    plt.xlabel('URL Length', fontsize=14)
    plt.ylabel('Density', fontsize=14)
    plt.xlim(0, 200) # Truncate for better visibility since some URLs can be very long
    plt.legend()
    plt.tight_layout()
    plt.savefig('static/images/url_length_distribution.png')
    plt.close()
    
    # 4. Top Feature Correlations with Target
    print("Generating Correlation Matrix Plot...")
    # Map target to binary for correlation
    df_corr = df.copy()
    df_corr['is_phishing_binary'] = df_corr['is_phishing'].map({'Yes': 1, 'No': 0})
    
    # Find top 10 features most correlated with target
    correlations = df_corr.select_dtypes(include=[np.number]).corr()['is_phishing_binary'].abs().sort_values(ascending=False)
    top_features = correlations.index[1:11] # Exclude the target itself
    
    # Create correlation matrix for top features + target
    top_corr_matrix = df_corr[top_features.tolist() + ['is_phishing_binary']].corr()
    
    plt.figure(figsize=(12, 10))
    sns.heatmap(top_corr_matrix, annot=True, cmap='coolwarm', fmt=".2f", linewidths=0.5)
    plt.title('Correlation Matrix of Top 10 Features with Target', fontsize=16)
    plt.tight_layout()
    plt.savefig('static/images/correlation_matrix.png')
    plt.close()

    # 5. Phishing Hints Count vs Class
    print("Generating Phishing Hints Plot...")
    if 'phish_hints' in df.columns:
        plt.figure(figsize=(10, 6))
        sns.boxplot(x='is_phishing', y='phish_hints', data=df, palette='Set2')
        plt.title('Number of Phishing Hints (Keywords) by Class', fontsize=16)
        plt.xlabel('Is Phishing?', fontsize=14)
        plt.ylabel('Number of Phishing Hints', fontsize=14)
        plt.tight_layout()
        plt.savefig('static/images/phishing_hints_boxplot.png')
        plt.close()
        
    print("EDA Visualizations complete! Saved to 'static/images/'.")

if __name__ == '__main__':
    run_eda()
