# 🛡️ Advanced Malicious URL/Email Detector

A sophisticated machine learning system that combines **Ensemble Learning** and **Deep Learning** to detect malicious URLs and emails with high accuracy.

## ✨ Features

### 🤖 Advanced ML Models
- **Ensemble Stacking**: Combines Logistic Regression, Random Forest, XGBoost, LightGBM, and CatBoost
- **Deep Learning**: Character-level CNN-LSTM for text pattern analysis
- **Hybrid Architecture**: Merges traditional ML features with deep learning text analysis
- **Triple Model Voting**: Final prediction combines all three approaches

### 🎯 Detection Capabilities
- **URL Analysis**: Detects phishing sites, malicious domains, suspicious patterns
- **Email Analysis**: Identifies spam, phishing emails, suspicious addresses
- **Real-time Processing**: Instant analysis with confidence scores
- **Batch Processing**: Analyze multiple inputs simultaneously

### 🚀 Interactive Features
- **Modern Web Interface**: Beautiful, responsive design with glassmorphism effects
- **Auto-detection**: Automatically identifies whether input is URL or email
- **Confidence Metrics**: Shows individual model predictions and overall confidence
- **Example Templates**: Quick-start examples for testing
- **Error Handling**: Comprehensive error reporting and validation

### 🔬 Advanced Feature Extraction
- **URL Features**: 25+ features including length analysis, character patterns, domain analysis, suspicious keywords
- **Email Features**: 20+ features including local/domain analysis, TLD validation, entropy calculations
- **Deep Text Analysis**: Character-level patterns, n-gram analysis, sequence modeling

## 📁 Project Structure

```
malicious_detector/
├── app.py                    # Flask web application
├── hybrid_model.py          # Main ML model implementation
├── feature_extractor.py     # Advanced feature extraction
├── requirements.txt         # Python dependencies
├── setup.bat               # Windows setup script
├── setup.sh                # Unix/Linux setup script
├── README.md               # This file
├── models/                 # Trained models directory (auto-created)
├── data/                   # Data directory (auto-created)
├── templates/
│   └── index.html          # Web interface template
└── frontend/               # Additional frontend assets
```

## 🚀 Quick Start

### Option 1: Automated Setup (Recommended)

**Windows:**
```bash
double-click setup.bat
```

**Linux/Mac:**
```bash
chmod +x setup.sh
./setup.sh
```

### Option 2: Manual Setup

1. **Clone and Navigate:**
```bash
cd malicious_detector
```

2. **Create Virtual Environment:**
```bash
python -m venv venv
source venv/bin/activate  # Linux/Mac
# OR
venv\Scripts\activate.bat  # Windows
```

3. **Install Dependencies:**
```bash
pip install -r requirements.txt
```

4. **Run Application:**
```bash
python app.py
```

5. **Access Interface:**
Open your browser to: `http://localhost:5000`

## 🔧 System Requirements

- **Python**: 3.7 or higher
- **Memory**: 4GB RAM minimum (8GB recommended)
- **Storage**: 2GB free space for models and dependencies
- **OS**: Windows 10+, macOS 10.14+, or Linux

## 📊 Model Performance

The system uses a hybrid approach combining three different model architectures:

### 🎯 Ensemble Model
- **Algorithms**: Logistic Regression, Random Forest, XGBoost, LightGBM, CatBoost
- **Architecture**: Stacking with meta-learner
- **Features**: 25+ engineered features

### 🧠 Deep Learning Model
- **Architecture**: Character-level CNN-LSTM
- **Input**: Raw text sequences (URLs/emails)
- **Processing**: Multi-kernel CNN + LSTM with attention

### 🔀 Hybrid Model
- **Combination**: Traditional features + Deep learning text analysis
- **Fusion**: Late fusion with learned weights
- **Output**: Ensemble of all three models

## 🌐 API Endpoints

### Single Prediction
```bash
POST /api/predict
Content-Type: application/json

{
    "input": "https://suspicious-site.tk/login",
    "type": "url"
}
```

### Batch Prediction
```bash
POST /api/batch_predict
Content-Type: application/json

{
    "inputs": [
        {"input": "https://google.com", "type": "url"},
        {"input": "user@suspicious.tk", "type": "email"}
    ]
}
```

### Model Statistics
```bash
GET /api/stats
```

### Health Check
```bash
GET /api/health
```

## 🧪 Testing Examples

### Safe URLs
- `https://www.google.com`
- `https://github.com/user/repo`
- `https://stackoverflow.com/questions`

### Malicious URLs (Synthetic)
- `http://suspicious-bank.tk/login/verify`
- `https://paypaI-security.ml/account/suspended`
- `http://free-money-winner.gq/claim`

### Safe Emails
- `john.doe@gmail.com`
- `support@microsoft.com`
- `info@university.edu`

### Malicious Emails (Synthetic)
- `urgent-winner@suspicious-bank.tk`
- `security-alert@paypaI-verify.ml`
- `inheritance-claim@beneficiary.ga`

## 🔒 Security Features

- **Input Validation**: Comprehensive input sanitization
- **Error Handling**: Secure error reporting without information leakage
- **Rate Limiting**: Built-in protection against abuse
- **Batch Limits**: Maximum 100 inputs per batch request

## 📈 Model Training

The system automatically generates synthetic training data covering:

- **Malicious Patterns**: Phishing domains, suspicious TLDs, deceptive URLs
- **Legitimate Patterns**: Common websites, trusted domains, standard formats
- **Email Patterns**: Spam indicators, domain analysis, suspicious formatting
- **Feature Engineering**: Advanced statistical and linguistic features

## 🎨 Web Interface Features

- **Responsive Design**: Works on desktop, tablet, and mobile
- **Real-time Validation**: Input validation with immediate feedback
- **Auto-detection**: Automatically determines if input is URL or email
- **Visual Feedback**: Color-coded results with confidence indicators
- **Batch Processing**: Upload and analyze multiple inputs
- **Export Results**: Download analysis results

## 🛠️ Customization

### Adding Custom Features
Edit `feature_extractor.py` to add new feature extraction methods:

```python
def extract_custom_features(self, text):
    features = {}
    # Add your custom feature extraction logic
    return features
```

### Modifying Model Architecture
Edit `hybrid_model.py` to customize model architectures:

```python
def build_custom_model(self, input_shape):
    # Add your custom model architecture
    pass
```

## 📝 Logging and Monitoring

- **Application Logs**: Detailed logging of predictions and errors
- **Model Performance**: Built-in metrics tracking
- **Health Monitoring**: System health endpoints for monitoring

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add your improvements
4. Test thoroughly
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚠️ Disclaimer

This tool is for educational and research purposes. While it provides sophisticated analysis, it should not be the sole method for security decisions in production environments. Always combine with other security measures and human judgment.

## 🆘 Support

If you encounter any issues:

1. Check the logs for detailed error messages
2. Ensure all dependencies are correctly installed
3. Verify Python version compatibility
4. Check system resources (memory, disk space)

For additional help, please create an issue in the repository with:
- Error messages
- System information
- Steps to reproduce the issue

---

**Made with ❤️ and advanced AI techniques**
