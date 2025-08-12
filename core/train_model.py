#!/usr/bin/env python3
"""
Model Training Script for AI-Powered Web Vulnerability Scanner
"""

import os
import json
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import LabelEncoder
import logging

class ModelTrainer:
    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.vectorizer = TfidfVectorizer(max_features=1000, stop_words='english')
        self.label_encoder = LabelEncoder()
        
        # Create models directory
        os.makedirs('models', exist_ok=True)
        
        # Setup logging
        logging.basicConfig(level=logging.INFO)
    
    def generate_training_data(self):
        """Generate synthetic training data for vulnerability detection"""
        training_data = []
        
        # SQL Injection examples
        sql_injection_examples = [
            {
                'response_text': 'mysql syntax error near \'OR 1=1\' at line 1',
                'response_code': 500,
                'response_time': 0.5,
                'has_sql_error': True,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': True,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'SQL Injection'
            },
            {
                'response_text': 'ORA-00936: missing expression',
                'response_code': 500,
                'response_time': 0.3,
                'has_sql_error': True,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': True,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'SQL Injection'
            },
            {
                'response_text': 'PostgreSQL query failed: syntax error',
                'response_code': 500,
                'response_time': 0.4,
                'has_sql_error': True,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': True,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'SQL Injection'
            }
        ]
        
        # XSS examples
        xss_examples = [
            {
                'response_text': '<script>alert("XSS")</script> was executed',
                'response_code': 200,
                'response_time': 0.2,
                'has_sql_error': False,
                'has_xss_pattern': True,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': True,
                'has_alert': True,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'XSS'
            },
            {
                'response_text': 'javascript:alert("XSS") executed successfully',
                'response_code': 200,
                'response_time': 0.1,
                'has_sql_error': False,
                'has_xss_pattern': True,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': True,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'XSS'
            }
        ]
        
        # Command Injection examples
        command_injection_examples = [
            {
                'response_text': 'cmd.exe executed successfully',
                'response_code': 200,
                'response_time': 0.8,
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Command Injection'
            },
            {
                'response_text': '/bin/sh: command executed',
                'response_code': 200,
                'response_time': 0.6,
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Command Injection'
            }
        ]
        
        # Safe examples
        safe_examples = [
            {
                'response_text': 'Welcome to our website',
                'response_code': 200,
                'response_time': 0.1,
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Safe'
            },
            {
                'response_text': 'Page not found',
                'response_code': 404,
                'response_time': 0.05,
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Safe'
            },
            {
                'response_text': 'Access denied',
                'response_code': 403,
                'response_time': 0.1,
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Safe'
            }
        ]
        
        # Combine all examples
        training_data.extend(sql_injection_examples)
        training_data.extend(xss_examples)
        training_data.extend(command_injection_examples)
        training_data.extend(safe_examples)
        
        # Add more variations
        for i in range(50):
            # SQL Injection variations
            training_data.append({
                'response_text': f'mysql error near \'OR {i}=1\' at line {i}',
                'response_code': 500,
                'response_time': 0.3 + (i * 0.01),
                'has_sql_error': True,
                'has_xss_pattern': False,
                'has_error_keywords': True,
                'has_stack_trace': False,
                'has_database_info': True,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'SQL Injection'
            })
            
            # XSS variations
            training_data.append({
                'response_text': f'<script>alert("XSS{i}")</script> executed',
                'response_code': 200,
                'response_time': 0.1 + (i * 0.01),
                'has_sql_error': False,
                'has_xss_pattern': True,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': True,
                'has_alert': True,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'XSS'
            })
            
            # Safe variations
            training_data.append({
                'response_text': f'Welcome to page {i}',
                'response_code': 200,
                'response_time': 0.05 + (i * 0.01),
                'has_sql_error': False,
                'has_xss_pattern': False,
                'has_error_keywords': False,
                'has_stack_trace': False,
                'has_database_info': False,
                'has_script_tags': False,
                'has_alert': False,
                'has_union': False,
                'has_select': False,
                'has_drop': False,
                'has_insert': False,
                'has_update': False,
                'has_delete': False,
                'label': 'Safe'
            })
        
        return training_data
    
    def prepare_features(self, training_data):
        """Prepare features for training"""
        features = []
        labels = []
        
        for data in training_data:
            # Extract feature vector
            feature_vector = [
                len(data['response_text']),  # response_length
                data['response_code'],
                data['response_time'],
                data['has_sql_error'],
                data['has_xss_pattern'],
                data['has_error_keywords'],
                data['has_stack_trace'],
                data['has_database_info'],
                data['has_script_tags'],
                data['has_alert'],
                data['has_union'],
                data['has_select'],
                data['has_drop'],
                data['has_insert'],
                data['has_update'],
                data['has_delete']
            ]
            
            features.append(feature_vector)
            labels.append(data['label'])
        
        return np.array(features), np.array(labels)
    
    def train_model(self):
        """Train the vulnerability detection model"""
        logging.info("Generating training data...")
        training_data = self.generate_training_data()
        
        logging.info("Preparing features...")
        X, y = self.prepare_features(training_data)
        
        # Encode labels
        y_encoded = self.label_encoder.fit_transform(y)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
        )
        
        logging.info(f"Training data shape: {X_train.shape}")
        logging.info(f"Test data shape: {X_test.shape}")
        
        # Train model
        logging.info("Training Random Forest model...")
        self.model.fit(X_train, y_train)
        
        # Evaluate model
        logging.info("Evaluating model...")
        y_pred = self.model.predict(X_test)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        cv_scores = cross_val_score(self.model, X, y_encoded, cv=5)
        
        logging.info(f"Accuracy: {accuracy:.3f}")
        logging.info(f"Cross-validation scores: {cv_scores.mean():.3f} (+/- {cv_scores.std() * 2:.3f})")
        
        # Classification report
        logging.info("\nClassification Report:")
        logging.info(classification_report(y_test, y_pred, target_names=self.label_encoder.classes_))
        
        # Save model and components
        logging.info("Saving model...")
        self.save_model()
        
        # Test predictions
        self.test_predictions()
        
        return {
            'accuracy': accuracy,
            'cv_mean': cv_scores.mean(),
            'cv_std': cv_scores.std(),
            'classes': self.label_encoder.classes_.tolist()
        }
    
    def save_model(self):
        """Save the trained model and components"""
        # Save Random Forest model
        with open('models/vuln_rf_model.pkl', 'wb') as f:
            pickle.dump(self.model, f)
        
        # Save TF-IDF vectorizer
        with open('models/tfidf_vectorizer.pkl', 'wb') as f:
            pickle.dump(self.vectorizer, f)
        
        # Save label encoder
        with open('models/label_encoder.pkl', 'wb') as f:
            pickle.dump(self.label_encoder, f)
        
        logging.info("Model saved successfully")
    
    def test_predictions(self):
        """Test model predictions with sample data"""
        logging.info("Testing model predictions...")
        
        # Sample test cases
        test_cases = [
            {
                'name': 'SQL Injection Test',
                'features': [100, 500, 0.5, True, False, True, False, True, False, False, False, False, False, False, False, False]
            },
            {
                'name': 'XSS Test',
                'features': [50, 200, 0.2, False, True, False, False, False, True, True, False, False, False, False, False, False]
            },
            {
                'name': 'Safe Test',
                'features': [30, 200, 0.1, False, False, False, False, False, False, False, False, False, False, False, False, False]
            }
        ]
        
        for test_case in test_cases:
            features = np.array(test_case['features']).reshape(1, -1)
            prediction = self.model.predict(features)[0]
            confidence = np.max(self.model.predict_proba(features))
            predicted_label = self.label_encoder.inverse_transform([prediction])[0]
            
            logging.info(f"{test_case['name']}: {predicted_label} (confidence: {confidence:.3f})")
    
    def load_model(self):
        """Load the trained model"""
        try:
            with open('models/vuln_rf_model.pkl', 'rb') as f:
                self.model = pickle.load(f)
            
            with open('models/tfidf_vectorizer.pkl', 'rb') as f:
                self.vectorizer = pickle.load(f)
            
            with open('models/label_encoder.pkl', 'rb') as f:
                self.label_encoder = pickle.load(f)
            
            logging.info("Model loaded successfully")
            return True
        except FileNotFoundError:
            logging.warning("Model files not found. Please train the model first.")
            return False

def main():
    """Main training function"""
    trainer = ModelTrainer()
    
    # Check if model already exists
    if os.path.exists('models/vuln_rf_model.pkl'):
        logging.info("Model already exists. Loading for testing...")
        if trainer.load_model():
            trainer.test_predictions()
        else:
            logging.info("Training new model...")
            results = trainer.train_model()
            logging.info(f"Training completed with accuracy: {results['accuracy']:.3f}")
    else:
        logging.info("Training new model...")
        results = trainer.train_model()
        logging.info(f"Training completed with accuracy: {results['accuracy']:.3f}")

if __name__ == '__main__':
    main() 