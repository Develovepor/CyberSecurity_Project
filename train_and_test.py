"""
Run this script to train models and test the complete system
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from hybrid_model import HybridMaliciousDetector
import pandas as pd
import time

def main():
    print("🛡️  Advanced Malicious URL/Email Detector")
    print("=" * 50)
    
    # Initialize detector
    print("🔄 Initializing detector...")
    detector = HybridMaliciousDetector()
    
    # Train models
    print("🎓 Starting model training...")
    start_time = time.time()
    
    results = detector.train_all_models()
    
    training_time = time.time() - start_time
    print(f"✅ Training completed in {training_time:.2f} seconds")
    
    # Save models
    print("💾 Saving trained models...")
    detector.save_models("models")
    
    # Display training results
    print("\n" + "=" * 50)
    print("📊 TRAINING RESULTS")
    print("=" * 50)
    
    print("\n🤖 Individual Model Scores:")
    for model_name, score in results['ensemble_scores'].items():
        print(f"  {model_name.title()}: {score:.4f}")
    
    print(f"\n🏆 Final Model Scores:")
    print(f"  Ensemble Model: {results['ensemble_final']:.4f}")
    print(f"  Deep Learning: {results['dl_score']:.4f}")
    print(f"  Hybrid Model: {results['hybrid_score']:.4f}")
    
    # Test with examples
    print("\n" + "=" * 50)
    print("🧪 TESTING WITH EXAMPLES")
    print("=" * 50)
    
    # Test URLs
    test_urls = [
        ("https://www.google.com", "url"),
        ("https://github.com/microsoft/vscode", "url"),
        ("http://suspicious-banking.tk/login/verify?user=123", "url"),
        ("https://paypaI-security.ml/account/suspended", "url"),  # Note: capital I instead of l
        ("http://free-money-winner.gq/claim/prize?winner=you", "url"),
        ("https://www.stackoverflow.com/questions", "url")
    ]
    
    # Test emails
    test_emails = [
        ("john.doe@gmail.com", "email"),
        ("support@microsoft.com", "email"),
        ("urgent-winner-123@suspicious-bank.tk", "email"),
        ("security-alert@paypaI-verify.ml", "email"),  # Note: capital I instead of l
        ("inheritance-claim@beneficiary.ga", "email"),
        ("info@university.edu", "email")
    ]
    
    all_tests = test_urls + test_emails
    
    print("\n📋 Test Results:")
    print("-" * 80)
    
    correct_predictions = 0
    total_predictions = len(all_tests)
    
    for test_input, input_type in all_tests:
        try:
            result = detector.predict_single(test_input, input_type)
            
            # Determine expected result (basic heuristic for our synthetic examples)
            expected_malicious = any(keyword in test_input.lower() for keyword in 
                                   ['suspicious', 'tk', 'ml', 'gq', 'ga', 'winner', 'urgent', 
                                    'paypal', 'inheritance', 'claim', 'verify', 'alert'])
            
            is_correct = (result['prediction'] == 1) == expected_malicious
            if is_correct:
                correct_predictions += 1
            
            status_color = "🔴" if result['prediction'] == 1 else "🟢"
            correct_mark = "✅" if is_correct else "❌"
            
            print(f"{status_color} {correct_mark} {test_input[:50]:<50} | "
                  f"Pred: {'MAL' if result['prediction'] == 1 else 'SAFE':<4} | "
                  f"Conf: {result['confidence']:.2f} | "
                  f"Prob: {result['probability']:.3f}")
                  
        except Exception as e:
            print(f"❌ Error testing {test_input}: {str(e)}")
    
    accuracy = correct_predictions / total_predictions
    print("-" * 80)
    print(f"📊 Test Accuracy: {correct_predictions}/{total_predictions} ({accuracy:.2%})")
    
    # Performance summary
    print("\n" + "=" * 50)
    print("⚡ PERFORMANCE SUMMARY")
    print("=" * 50)
    print(f"⏱️  Training Time: {training_time:.2f} seconds")
    print(f"🎯 Test Accuracy: {accuracy:.2%}")
    print(f"🧠 Models Trained: 3 (Ensemble, Deep Learning, Hybrid)")
    print(f"🔢 Features Used: {len(detector.feature_columns)}")
    print(f"📝 Vocab Size: {len(detector.tokenizer.word_index)}")
    
    print("\n🎉 System ready! Run 'python app.py' to start the web interface.")
    print("🌐 Web Interface: http://localhost:5000")
    
    return detector

if __name__ == "__main__":
    try:
        detector = main()
    except KeyboardInterrupt:
        print("\n\n⏹️  Training interrupted by user.")
    except Exception as e:
        print(f"\n❌ Error during training: {str(e)}")
        import traceback
        traceback.print_exc()
