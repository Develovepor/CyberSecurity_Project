"""
Improved version of the training script with better error handling and debugging
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from hybrid_model import HybridMaliciousDetector
import pandas as pd
import numpy as np
import time

def debug_dataframe(df, name="DataFrame"):
    """Debug function to check dataframe for issues"""
    print(f"\n🔍 Debugging {name}:")
    print(f"Shape: {df.shape}")
    print(f"Columns: {df.columns.tolist()}")
    
    # Check for NaN values
    nan_cols = df.columns[df.isnull().any()].tolist()
    if nan_cols:
        print(f"❌ Columns with NaN values: {nan_cols}")
        for col in nan_cols:
            nan_count = df[col].isnull().sum()
            print(f"  {col}: {nan_count} NaN values")
    else:
        print("✅ No NaN values found")
    
    # Check for infinite values
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    inf_issues = []
    for col in numeric_cols:
        if np.any(np.isinf(df[col].values)):
            inf_count = np.sum(np.isinf(df[col].values))
            inf_issues.append(f"{col}: {inf_count}")
    
    if inf_issues:
        print(f"❌ Columns with infinite values: {inf_issues}")
    else:
        print("✅ No infinite values found")
    
    # Data types
    print(f"Data types: {df.dtypes.value_counts().to_dict()}")

def main():
    print("🛡️  Advanced Malicious URL/Email Detector (Debug Mode)")
    print("=" * 60)
    
    try:
        # Initialize detector
        print("🔄 Initializing detector...")
        detector = HybridMaliciousDetector()
        
        # Generate synthetic data with debugging
        print("🎓 Generating synthetic training data...")
        df = detector.generate_synthetic_data(n_samples=5000)  # Smaller sample for debugging
        
        # Debug the generated data
        debug_dataframe(df, "Generated Training Data")
        
        # Prepare features with debugging
        print("🔧 Preparing features...")
        X_features, X_text, X_type, y, feature_cols = detector.prepare_features(df)
        
        print(f"✅ Features prepared:")
        print(f"  Feature matrix shape: {X_features.shape}")
        print(f"  Number of feature columns: {len(feature_cols)}")
        print(f"  Text samples: {len(X_text)}")
        print(f"  Labels: {np.unique(y, return_counts=True)}")
        
        # Check for any issues in the feature matrix
        print("🔍 Checking feature matrix...")
        if np.any(np.isnan(X_features)):
            print("❌ Found NaN values in feature matrix!")
            nan_indices = np.where(np.isnan(X_features))
            print(f"  NaN positions: {len(nan_indices[0])} values")
        else:
            print("✅ No NaN values in feature matrix")
        
        if np.any(np.isinf(X_features)):
            print("❌ Found infinite values in feature matrix!")
            inf_indices = np.where(np.isinf(X_features))
            print(f"  Infinite positions: {len(inf_indices[0])} values")
        else:
            print("✅ No infinite values in feature matrix")
        
        # Train models
        print("🎓 Starting model training...")
        start_time = time.time()
        
        results = detector.train_all_models(df)
        
        training_time = time.time() - start_time
        print(f"✅ Training completed in {training_time:.2f} seconds")
        
        # Save models
        print("💾 Saving trained models...")
        detector.save_models("models")
        
        # Display training results
        print("\n" + "=" * 60)
        print("📊 TRAINING RESULTS")
        print("=" * 60)
        
        print("\n🤖 Individual Model Scores:")
        for model_name, score in results['ensemble_scores'].items():
            print(f"  {model_name.title()}: {score:.4f}")
        
        print(f"\n🏆 Final Model Scores:")
        print(f"  Ensemble Model: {results['ensemble_final']:.4f}")
        print(f"  Deep Learning: {results['dl_score']:.4f}")
        print(f"  Hybrid Model: {results['hybrid_score']:.4f}")
        
        # Test with simple examples
        print("\n" + "=" * 60)
        print("🧪 TESTING WITH SIMPLE EXAMPLES")
        print("=" * 60)
        
        # Simple test cases
        test_cases = [
            ("https://www.google.com", "url", False),
            ("test@gmail.com", "email", False),
            ("http://malicious.tk/phishing", "url", True),
            ("phishing@suspicious.tk", "email", True),
        ]
        
        print("\n📋 Test Results:")
        print("-" * 80)
        
        for test_input, input_type, expected_malicious in test_cases:
            try:
                result = detector.predict_single(test_input, input_type)
                
                is_correct = (result['prediction'] == 1) == expected_malicious
                status_color = "🔴" if result['prediction'] == 1 else "🟢"
                correct_mark = "✅" if is_correct else "❌"
                
                print(f"{status_color} {correct_mark} {test_input:<40} | "
                      f"Pred: {'MAL' if result['prediction'] == 1 else 'SAFE':<4} | "
                      f"Conf: {result['confidence']:.2f}")
                      
            except Exception as e:
                print(f"❌ Error testing {test_input}: {str(e)}")
        
        print("\n🎉 Training and testing completed successfully!")
        print("🌐 Run 'python app.py' to start the web interface.")
        
        return detector
        
    except Exception as e:
        print(f"\n❌ Error during training: {str(e)}")
        import traceback
        traceback.print_exc()
        
        # Additional debugging info
        print(f"\nDebugging info:")
        print(f"Python version: {sys.version}")
        print(f"NumPy version: {np.__version__}")
        print(f"Pandas version: {pd.__version__}")
        
        return None

if __name__ == "__main__":
    try:
        detector = main()
    except KeyboardInterrupt:
        print("\n\n⏹️  Training interrupted by user.")
    except Exception as e:
        print(f"\n❌ Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
