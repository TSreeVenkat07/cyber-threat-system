"""
Prediction Module
Loads trained ML model and makes predictions on new cyber attack data
Includes confidence scoring and uncertainty handling
"""

import pandas as pd
import numpy as np
import joblib
from datetime import datetime

class CyberThreatPredictor:
    def __init__(self, model_path='cyber_threat_model.pkl'):
        """Initialize the predictor with trained model"""
        self.model_path = model_path
        self.model_data = None
        self.load_model()
    
    def load_model(self):
        """Load the trained model and preprocessing objects"""
        try:
            self.model_data = joblib.load(self.model_path)
            print(f"✓ Model loaded successfully")
            print(f"  Trained on: {self.model_data['trained_date']}")
        except FileNotFoundError:
            raise FileNotFoundError(
                f"Model file '{self.model_path}' not found. "
                "Please train the model first using train.py"
            )
    
    def preprocess_input(self, attack_data):
        """Preprocess input data to match training format"""
        # Convert to DataFrame if dict
        if isinstance(attack_data, dict):
            df = pd.DataFrame([attack_data])
        else:
            df = attack_data.copy()
        
        # Engineer features (same as training)
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df['hour'] = df['timestamp'].dt.hour
            df['day_of_week'] = df['timestamp'].dt.dayofweek
        else:
            # Use current time if not provided
            now = datetime.now()
            df['hour'] = now.hour
            df['day_of_week'] = now.weekday()
        
        # Create derived features
        df['bytes_per_second'] = df['packet_size'] / (df['duration'] + 1)
        df['is_high_entropy'] = (df['payload_entropy'] > 7).astype(int)
        df['is_suspicious_port'] = df['port'].isin([22, 23, 3389, 3306, 1433]).astype(int)
        
        # Encode protocol
        protocol_map = {'TCP': 0, 'UDP': 1, 'ICMP': 2}
        df['protocol_encoded'] = df['protocol'].map(protocol_map).fillna(0).astype(int)
        
        # Select features
        X = df[self.model_data['feature_columns']]
        
        return X
    
    def predict(self, attack_data):
        """
        Predict attack type with confidence score
        
        Args:
            attack_data: dict or DataFrame with attack features
            
        Returns:
            dict with prediction, confidence, and probabilities
        """
        # Preprocess input
        X = self.preprocess_input(attack_data)
        
        # Scale features
        X_scaled = self.model_data['scaler'].transform(X)
        
        # Get prediction
        prediction_encoded = self.model_data['model'].predict(X_scaled)[0]
        attack_type = self.model_data['label_encoder'].inverse_transform([prediction_encoded])[0]
        
        # Get confidence (probability of predicted class)
        probabilities = self.model_data['model'].predict_proba(X_scaled)[0]
        confidence = probabilities[prediction_encoded]
        
        # Get all class probabilities
        all_probabilities = {
            self.model_data['label_encoder'].inverse_transform([i])[0]: prob
            for i, prob in enumerate(probabilities)
        }
        
        # Determine confidence level
        if confidence >= 0.85:
            confidence_level = "HIGH"
        elif confidence >= 0.65:
            confidence_level = "MEDIUM"
        else:
            confidence_level = "LOW"
        
        result = {
            'attack_type': attack_type,
            'confidence': confidence,
            'confidence_level': confidence_level,
            'all_probabilities': all_probabilities,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        return result
    
    def predict_batch(self, attack_data_list):
        """Predict multiple attacks at once"""
        results = []
        for attack_data in attack_data_list:
            result = self.predict(attack_data)
            results.append(result)
        return results

if __name__ == "__main__":
    # Example usage
    predictor = CyberThreatPredictor()
    
    # Sample attack data
    sample_attack = {
        'source_ip': '192.168.1.45',
        'dest_ip': '10.0.0.5',
        'port': 22,
        'protocol': 'TCP',
        'packet_size': 1024,
        'duration': 120,
        'failed_logins': 15,
        'payload_entropy': 7.2
    }
    
    result = predictor.predict(sample_attack)
    
    print("\n" + "="*60)
    print("PREDICTION RESULT")
    print("="*60)
    print(f"Attack Type: {result['attack_type']}")
    print(f"Confidence: {result['confidence']:.2%} ({result['confidence_level']})")
    print(f"\nAll Probabilities:")
    for attack, prob in sorted(result['all_probabilities'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {attack:20s}: {prob:.2%}")
