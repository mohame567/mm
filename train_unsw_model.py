#!/usr/bin/env python3
"""
Train UNSW-NB15 Model
Trains a RandomForest classifier on UNSW-NB15 dataset
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
import joblib
import os

def train_unsw_model():
    """
    Train UNSW-NB15 model and save it
    """
    print("🔄 Starting UNSW-NB15 model training...")
    
    # Path to the dataset
    dataset_path = "ai_model/datasets/UNSW_NB15_training-set.csv"
    
    if not os.path.exists(dataset_path):
        print(f"❌ Dataset not found: {dataset_path}")
        return False
    
    try:
        # Load the dataset
        print("📊 Loading UNSW-NB15 dataset...")
        df = pd.read_csv(dataset_path)
        print(f"✅ Loaded {len(df)} samples")
        
        # Define feature columns (excluding id, attack_cat, label)
        feature_columns = [
            'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
            'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit',
            'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean', 'dmean',
            'trans_depth', 'response_body_len', 'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
            'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
            'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
        ]
        
        # Prepare features and labels
        X = df[feature_columns].copy()
        y = df['label'].copy()
        
        print(f"📈 Features shape: {X.shape}")
        print(f"📈 Labels shape: {y.shape}")
        
        # Handle categorical columns
        categorical_columns = ['proto', 'service', 'state']
        for col in categorical_columns:
            if col in X.columns:
                X[col] = X[col].astype(str)
                X[col] = pd.Categorical(X[col]).codes
        
        # Split the data
        print("🔄 Splitting data...")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        print(f"📊 Training set: {X_train.shape[0]} samples")
        print(f"📊 Test set: {X_test.shape[0]} samples")
        
        # Train the model
        print("🔄 Training RandomForest classifier...")
        model = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2
        )
        
        model.fit(X_train, y_train)
        
        # Evaluate the model
        print("🔄 Evaluating model...")
        y_pred = model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"✅ Model trained successfully!")
        print(f"📊 Accuracy: {accuracy:.4f}")
        
        # Print classification report
        print("\n📋 Classification Report:")
        print(classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))
        
        # Print confusion matrix
        print("\n📋 Confusion Matrix:")
        cm = confusion_matrix(y_test, y_pred)
        print(cm)
        
        # Save the model
        model_path = "ai_model/unsw_pipeline_rf.joblib"
        joblib.dump(model, model_path)
        print(f"💾 Model saved to: {model_path}")
        
        # Test the model
        print("\n🧪 Testing model with sample data...")
        sample_features = X_test.iloc[0:1]
        sample_prediction = model.predict(sample_features)[0]
        sample_proba = model.predict_proba(sample_features)[0]
        
        print(f"Sample prediction: {sample_prediction}")
        print(f"Sample probabilities: {sample_proba}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error training model: {e}")
        return False

if __name__ == "__main__":
    success = train_unsw_model()
    if success:
        print("\n🎉 UNSW-NB15 model training completed successfully!")
        print("💡 You can now use the unified classifier with both text and network models.")
    else:
        print("\n❌ Model training failed!")

