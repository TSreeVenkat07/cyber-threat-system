"""
Machine Learning Model Training Module
Trains a Random Forest classifier to detect and classify cyber attacks
Includes feature engineering, cross-validation, and model persistence
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import os

class CyberThreatMLModel:
    def __init__(self, data_file='cyber_logs_large.csv'):
        """Initialize the ML model"""
        self.data_file = data_file
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_columns = None
        self.X = None
        self.y = None
        
    def load_and_prepare_data(self):
        """Load and prepare the dataset for training"""
        print("Loading dataset...")
        df = pd.read_csv(self.data_file)
        
        print(f"Dataset loaded: {len(df)} records")
        print(f"Attack types: {df['attack_type'].unique()}")
        print(f"\nAttack distribution:")
        print(df['attack_type'].value_counts())
        
        return df
    
    def engineer_features(self, df):
        """Create advanced features from raw data"""
        print("\nEngineering features...")
        
        # Convert timestamp to datetime features
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        
        # Create derived features
        df['bytes_per_second'] = df['packet_size'] / (df['duration'] + 1)  # Avoid division by zero
        df['is_high_entropy'] = (df['payload_entropy'] > 7).astype(int)
        df['is_suspicious_port'] = df['port'].isin([22, 23, 3389, 3306, 1433]).astype(int)
        
        # Encode protocol
        protocol_encoder = LabelEncoder()
        df['protocol_encoded'] = protocol_encoder.fit_transform(df['protocol'])
        
        # Select features for training
        self.feature_columns = [
            'port', 'packet_size', 'duration', 'failed_logins', 
            'payload_entropy', 'hour', 'day_of_week', 'bytes_per_second',
            'is_high_entropy', 'is_suspicious_port', 'protocol_encoded'
        ]
        
        X = df[self.feature_columns]
        y = df['attack_type']
        
        print(f"Features created: {self.feature_columns}")
        
        return X, y, df
    
    def train_model(self, X, y):
        """Train the Random Forest classifier with cross-validation"""
        print("\nSplitting data into train/test sets...")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Initialize preprocessors
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        
        # Scale features
        print("Scaling features...")
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Encode labels
        y_train_encoded = self.label_encoder.fit_transform(y_train)
        y_test_encoded = self.label_encoder.transform(y_test)
        
        # Train Random Forest
        print("\nTraining Random Forest Classifier...")
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        )
        
        self.model.fit(X_train_scaled, y_train_encoded)
        
        # Cross-validation
        print("\nPerforming cross-validation...")
        cv_scores = cross_val_score(self.model, X_train_scaled, y_train_encoded, cv=5)
        print(f"Cross-validation scores: {cv_scores}")
        print(f"Mean CV accuracy: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
        
        # Evaluate on test set
        y_pred = self.model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test_encoded, y_pred)
        
        print(f"\n{'='*60}")
        print(f"MODEL PERFORMANCE")
        print(f"{'='*60}")
        print(f"Test Accuracy: {accuracy:.4f}")
        print(f"\nClassification Report:")
        print(classification_report(
            y_test_encoded, y_pred, 
            target_names=self.label_encoder.classes_
        ))
        
        # Feature importance
        feature_importance = pd.DataFrame({
            'feature': self.feature_columns,
            'importance': self.model.feature_importances_
        }).sort_values('importance', ascending=False)
        
        print(f"\nFeature Importance:")
        print(feature_importance)
        
        return X_test_scaled, y_test_encoded, y_pred
    
    def visualize_results(self, y_test, y_pred):
        """Create visualizations of model performance"""
        print("\nGenerating visualizations...")
        
        # Confusion Matrix
        plt.figure(figsize=(10, 8))
        cm = confusion_matrix(y_test, y_pred)
        sns.heatmap(
            cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=self.label_encoder.classes_,
            yticklabels=self.label_encoder.classes_
        )
        plt.title('Confusion Matrix - Cyber Attack Classification', fontsize=14, fontweight='bold')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.tight_layout()
        plt.savefig('confusion_matrix.png', dpi=300, bbox_inches='tight')
        print("✓ Confusion matrix saved as 'confusion_matrix.png'")
        
        # Feature Importance
        plt.figure(figsize=(10, 6))
        feature_importance = pd.DataFrame({
            'feature': self.feature_columns,
            'importance': self.model.feature_importances_
        }).sort_values('importance', ascending=True)
        
        plt.barh(feature_importance['feature'], feature_importance['importance'], color='steelblue')
        plt.xlabel('Importance Score')
        plt.title('Feature Importance in Attack Classification', fontsize=14, fontweight='bold')
        plt.tight_layout()
        plt.savefig('feature_importance.png', dpi=300, bbox_inches='tight')
        print("✓ Feature importance plot saved as 'feature_importance.png'")
        
        plt.close('all')
    
    def save_model(self):
        """Save the trained model and preprocessing objects"""
        print("\nSaving model and preprocessing objects...")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'label_encoder': self.label_encoder,
            'feature_columns': self.feature_columns,
            'trained_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        joblib.dump(model_data, 'cyber_threat_model.pkl')
        print("✓ Model saved as 'cyber_threat_model.pkl'")
    
    def run_full_training_pipeline(self):
        """Execute the complete training pipeline"""
        print(f"\n{'='*60}")
        print("CYBER THREAT ML MODEL TRAINING")
        print(f"{'='*60}\n")
        
        # Load data
        df = self.load_and_prepare_data()
        
        # Engineer features
        X, y, df_processed = self.engineer_features(df)
        
        # Train model
        X_test, y_test, y_pred = self.train_model(X, y)
        
        # Visualize results
        self.visualize_results(y_test, y_pred)
        
        # Save model
        self.save_model()
        
        print(f"\n{'='*60}")
        print("TRAINING COMPLETE!")
        print(f"{'='*60}\n")

if __name__ == "__main__":
    trainer = CyberThreatMLModel()
    trainer.run_full_training_pipeline()
