from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import os
import sys
import json
from datetime import datetime
import logging

# Add the current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from hybrid_model import HybridMaliciousDetector

app = Flask(__name__)
CORS(app)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global detector instance
detector = None

def initialize_detector():
    """Initialize and load the detector models"""
    global detector
    try:
        detector = HybridMaliciousDetector()
        
        # Check if models exist, if not train them
        model_files = [
            'models/ensemble_model.pkl',
            'models/scaler.pkl',
            'models/tokenizer.pkl',
            'models/feature_columns.pkl',
            'models/dl_model.h5',
            'models/hybrid_model.h5'
        ]
        
        all_exist = all(os.path.exists(f) for f in model_files)
        
        if all_exist:
            logger.info("Loading existing models...")
            detector.load_models('models')
        else:
            logger.info("Training new models...")
            detector.train_all_models()
            detector.save_models('models')
        
        logger.info("Detector initialized successfully!")
        return True
        
    except Exception as e:
        logger.error(f"Error initializing detector: {str(e)}")
        return False

@app.route('/')
def index():
    """Serve the main page"""
    return render_template('index.html')

@app.route('/api/predict', methods=['POST'])
def predict():
    """API endpoint for predictions"""
    try:
        data = request.get_json()
        
        if not data or 'input' not in data or 'type' not in data:
            return jsonify({
                'error': 'Missing required fields: input and type'
            }), 400
        
        input_text = data['input'].strip()
        input_type = data['type'].lower()
        
        if not input_text:
            return jsonify({
                'error': 'Input text cannot be empty'
            }), 400
        
        if input_type not in ['url', 'email']:
            return jsonify({
                'error': 'Type must be either "url" or "email"'
            }), 400
        
        # Make prediction
        result = detector.predict_single(input_text, input_type)
        
        # Add timestamp and input info to result
        result['timestamp'] = datetime.now().isoformat()
        result['input'] = input_text
        result['type'] = input_type
        result['status'] = 'MALICIOUS' if result['prediction'] == 1 else 'LEGITIMATE'
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Error making prediction: {str(e)}")
        return jsonify({
            'error': f'Prediction failed: {str(e)}'
        }), 500

@app.route('/api/batch_predict', methods=['POST'])
def batch_predict():
    """API endpoint for batch predictions"""
    try:
        data = request.get_json()
        
        if not data or 'inputs' not in data:
            return jsonify({
                'error': 'Missing required field: inputs (list of {input, type} objects)'
            }), 400
        
        inputs = data['inputs']
        if not isinstance(inputs, list) or len(inputs) == 0:
            return jsonify({
                'error': 'Inputs must be a non-empty list'
            }), 400
        
        if len(inputs) > 100:  # Limit batch size
            return jsonify({
                'error': 'Batch size limited to 100 inputs'
            }), 400
        
        results = []
        
        for i, item in enumerate(inputs):
            try:
                if not isinstance(item, dict) or 'input' not in item or 'type' not in item:
                    results.append({
                        'index': i,
                        'error': 'Each item must have "input" and "type" fields'
                    })
                    continue
                
                input_text = item['input'].strip()
                input_type = item['type'].lower()
                
                if not input_text or input_type not in ['url', 'email']:
                    results.append({
                        'index': i,
                        'error': 'Invalid input or type'
                    })
                    continue
                
                result = detector.predict_single(input_text, input_type)
                result['index'] = i
                result['input'] = input_text
                result['type'] = input_type
                result['status'] = 'MALICIOUS' if result['prediction'] == 1 else 'LEGITIMATE'
                
                results.append(result)
                
            except Exception as e:
                results.append({
                    'index': i,
                    'error': str(e)
                })
        
        return jsonify({
            'results': results,
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Error in batch prediction: {str(e)}")
        return jsonify({
            'error': f'Batch prediction failed: {str(e)}'
        }), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get model statistics and information"""
    try:
        if not detector or not detector.is_trained:
            return jsonify({
                'error': 'Detector not initialized'
            }), 500
        
        stats = {
            'model_status': 'trained' if detector.is_trained else 'not_trained',
            'features_count': len(detector.feature_columns) if detector.feature_columns else 0,
            'vocab_size': len(detector.tokenizer.word_index) if detector.tokenizer else 0,
            'max_sequence_length': detector.max_length,
            'available_models': ['ensemble', 'deep_learning', 'hybrid'],
            'supported_types': ['url', 'email']
        }
        
        return jsonify(stats)
        
    except Exception as e:
        logger.error(f"Error getting stats: {str(e)}")
        return jsonify({
            'error': f'Failed to get stats: {str(e)}'
        }), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'detector_ready': detector is not None and detector.is_trained,
        'timestamp': datetime.now().isoformat()
    })

if __name__ == '__main__':
    print("Initializing Malicious URL/Email Detector...")
    
    if initialize_detector():
        print("✓ Detector initialized successfully!")
        print("Starting Flask server...")
        print("Navigate to http://localhost:5000 to use the web interface")
        print("API endpoints:")
        print("  POST /api/predict - Single prediction")
        print("  POST /api/batch_predict - Batch predictions")
        print("  GET /api/stats - Model statistics")
        print("  GET /api/health - Health check")
        
        app.run(debug=True, host='0.0.0.0', port=5000)
    else:
        print("✗ Failed to initialize detector. Check logs for details.")
