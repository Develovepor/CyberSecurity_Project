import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.ensemble import RandomForestClassifier, VotingClassifier, StackingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
from sklearn.metrics import classification_report, confusion_matrix
import xgboost as xgb
import lightgbm as lgb
from catboost import CatBoostClassifier
import tensorflow as tf
from tensorflow.keras.models import Sequential, Model
from tensorflow.keras.layers import Dense, Dropout, LSTM, Conv1D, GlobalMaxPooling1D, Embedding, Input, concatenate
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences
from tensorflow.keras.callbacks import EarlyStopping, ReduceLROnPlateau
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from feature_extractor import AdvancedFeatureExtractor
import warnings
warnings.filterwarnings('ignore')

class HybridMaliciousDetector:
    """Hybrid ML + Deep Learning model for detecting malicious URLs and emails"""
    
    def __init__(self):
        self.feature_extractor = AdvancedFeatureExtractor()
        self.scaler = StandardScaler()
        self.tokenizer = Tokenizer(char_level=True, oov_token='<UNK>')
        self.max_length = 200
        self.ensemble_model = None
        self.dl_model = None
        self.hybrid_model = None
        self.is_trained = False
        self.feature_columns = None
        
        # Initialize base models
        self.base_models = {
            'logistic': LogisticRegression(random_state=42, max_iter=1000),
            'random_forest': RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
            'xgboost': xgb.XGBClassifier(random_state=42, eval_metric='logloss'),
            'lightgbm': lgb.LGBMClassifier(random_state=42, verbose=-1),
            'catboost': CatBoostClassifier(random_state=42, verbose=False)
        }
    
    def generate_synthetic_data(self, n_samples=10000):
        """Generate synthetic training data for URLs and emails"""
        print("Generating synthetic training data...")
        
        # Generate malicious URLs
        malicious_urls = []
        legitimate_urls = []
        
        # Malicious URL patterns
        malicious_patterns = [
            "http://suspicious-{}.tk/login/account/verify?user={}&token={}",
            "https://{}-secure.ml/update/payment?id={}&redirect={}",
            "http://www.{}-bank.info/confirm/details?session={}&auth={}",
            "https://paypaI-{}.cc/security/verify-account?user={}&code={}",
            "http://{}.{}/urgent/action-required?account={}&verify={}",
            "https://amaz0n-{}.pw/account/suspended?user={}&unlock={}",
            "http://192.168.{}.{}/phishing/data?target={}&payload={}",
            "https://bit.ly/{}-malicious-redirect?to={}&from={}",
            "http://free-{}-winner.gq/claim/prize?lottery={}&winner={}",
            "https://{}-inheritance.ga/claim/money?beneficiary={}&amount={}"
        ]
        
        # Generate malicious URLs
        for _ in range(n_samples // 4):
            pattern = np.random.choice(malicious_patterns)
            url = pattern.format(
                np.random.choice(['banking', 'secure', 'login', 'account', 'verify', 'update']),
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 8)),
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 16)),
                np.random.randint(1, 255),
                np.random.randint(1, 255),
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 12))
            )
            malicious_urls.append(url)
        
        # Legitimate URL patterns
        legitimate_patterns = [
            "https://www.{}.com/about/company",
            "https://{}.org/research/publications",
            "https://docs.{}.edu/academic/resources",
            "https://www.{}.gov/services/citizens",
            "https://support.{}.com/help/contact",
            "https://blog.{}.net/articles/technology",
            "https://shop.{}.com/products/electronics",
            "https://news.{}.org/world/politics",
            "https://www.{}.edu/departments/computer-science",
            "https://api.{}.com/v1/documentation"
        ]
        
        # Generate legitimate URLs
        legitimate_domains = ['google', 'microsoft', 'apple', 'amazon', 'facebook', 'twitter', 
                             'linkedin', 'github', 'stackoverflow', 'wikipedia', 'reddit', 'youtube']
        
        for _ in range(n_samples // 4):
            pattern = np.random.choice(legitimate_patterns)
            domain = np.random.choice(legitimate_domains)
            url = pattern.format(domain)
            legitimate_urls.append(url)
        
        # Generate malicious emails
        malicious_emails = []
        malicious_email_patterns = [
            "urgent-{}-{}@suspicious-bank.tk",
            "security-{}-alert@paypaI-verify.ml",
            "winner-{}-lottery@free-money.gq",
            "inheritance-{}-claim@beneficiary.ga",
            "account-{}-suspended@amaz0n-security.cc",
            "verify-{}-payment@secure-{}.info",
            "update-{}-details@{}-banking.pw",
            "confirm-{}-identity@legal-{}.cf",
            "claim-{}-prize@lottery-{}.ws",
            "urgent-{}-action@security-{}.biz"
        ]
        
        for _ in range(n_samples // 4):
            pattern = np.random.choice(malicious_email_patterns)
            email = pattern.format(
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 6)),
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz0123456789'), 8)),
                ''.join(np.random.choice(list('abcdefghijklmnopqrstuvwxyz'), 5))
            )
            malicious_emails.append(email)
        
        # Generate legitimate emails
        legitimate_emails = []
        legitimate_email_patterns = [
            "{}.{}@gmail.com",
            "{}.{}@yahoo.com",
            "{}@{}.edu",
            "{}@{}.org",
            "{}.{}@company.com",
            "{}@research.gov",
            "{}.{}@university.edu",
            "{}@nonprofit.org",
            "{}.{}@tech-corp.com",
            "{}@government.gov"
        ]
        
        names = ['john', 'sarah', 'michael', 'emma', 'david', 'lisa', 'robert', 'maria', 'james', 'anna']
        surnames = ['smith', 'johnson', 'williams', 'brown', 'jones', 'garcia', 'miller', 'davis', 'rodriguez', 'martinez']
        domains = ['university', 'research', 'technology', 'company', 'corporation', 'institute', 'foundation']
        
        for _ in range(n_samples // 4):
            pattern = np.random.choice(legitimate_email_patterns)
            if '{}@{}.edu' in pattern or '{}@{}.org' in pattern:
                email = pattern.format(
                    np.random.choice(names),
                    np.random.choice(domains)
                )
            else:
                email = pattern.format(
                    np.random.choice(names),
                    np.random.choice(surnames)
                )
            legitimate_emails.append(email)
        
        # Combine all data
        all_data = []
        
        # Process URLs
        for url in malicious_urls:
            features = self.feature_extractor.extract_url_features(url)
            features['text'] = url
            features['type'] = 'url'
            features['label'] = 1
            all_data.append(features)
        
        for url in legitimate_urls:
            features = self.feature_extractor.extract_url_features(url)
            features['text'] = url
            features['type'] = 'url'
            features['label'] = 0
            all_data.append(features)
        
        # Process emails
        for email in malicious_emails:
            features = self.feature_extractor.extract_email_features(email)
            features['text'] = email
            features['type'] = 'email'
            features['label'] = 1
            all_data.append(features)
        
        for email in legitimate_emails:
            features = self.feature_extractor.extract_email_features(email)
            features['text'] = email
            features['type'] = 'email'
            features['label'] = 0
            all_data.append(features)
        
        df = pd.DataFrame(all_data)
        return df
    
    def prepare_features(self, df):
        """Prepare features for training"""
        text_col = df['text'].values
        type_col = df['type'].values
        label_col = df['label'].values
        
        feature_cols = [col for col in df.columns if col not in ['text', 'type', 'label']]
        
        # Clean the feature matrix from NaN values
        df_features = df[feature_cols].copy()
        
        # Replace NaN, inf, and None values with 0
        df_features = df_features.fillna(0)
        df_features = df_features.replace([np.inf, -np.inf], 0)
        
        # Ensure all values are numeric
        for col in feature_cols:
            df_features[col] = pd.to_numeric(df_features[col], errors='coerce').fillna(0)
        
        feature_matrix = df_features.values
        
        # Final check for any remaining NaN values
        if np.any(np.isnan(feature_matrix)):
            print("Warning: Found NaN values after cleaning, replacing with 0...")
            feature_matrix = np.nan_to_num(feature_matrix, nan=0.0, posinf=0.0, neginf=0.0)
        
        return feature_matrix, text_col, type_col, label_col, feature_cols
    
    def build_deep_learning_model(self, vocab_size, max_length):
        """Build character-level CNN-LSTM model for text analysis"""
        text_input = Input(shape=(max_length,), name='text_input')
        
        embedding = Embedding(vocab_size, 64, input_length=max_length)(text_input)
        
        conv1 = Conv1D(128, 3, activation='relu')(embedding)
        conv2 = Conv1D(128, 4, activation='relu')(embedding)
        conv3 = Conv1D(128, 5, activation='relu')(embedding)
        
        pool1 = GlobalMaxPooling1D()(conv1)
        pool2 = GlobalMaxPooling1D()(conv2)
        pool3 = GlobalMaxPooling1D()(conv3)
        
        cnn_output = concatenate([pool1, pool2, pool3])
        
        lstm_output = LSTM(64, dropout=0.3, recurrent_dropout=0.3)(embedding)
        
        combined = concatenate([cnn_output, lstm_output])
        dense1 = Dense(256, activation='relu')(combined)
        dropout1 = Dropout(0.5)(dense1)
        dense2 = Dense(128, activation='relu')(dropout1)
        dropout2 = Dropout(0.3)(dense2)
        
        output = Dense(1, activation='sigmoid', name='text_output')(dropout2)
        
        model = Model(inputs=text_input, outputs=output)
        model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
        
        return model
    
    def build_hybrid_model(self, feature_dim, vocab_size, max_length):
        """Build hybrid model combining traditional ML features and deep learning"""
        feature_input = Input(shape=(feature_dim,), name='feature_input')
        feature_dense1 = Dense(128, activation='relu')(feature_input)
        feature_dropout1 = Dropout(0.3)(feature_dense1)
        feature_dense2 = Dense(64, activation='relu')(feature_dropout1)
        
        text_input = Input(shape=(max_length,), name='text_input')
        embedding = Embedding(vocab_size, 64, input_length=max_length)(text_input)
        
        conv1 = Conv1D(64, 3, activation='relu')(embedding)
        conv2 = Conv1D(64, 4, activation='relu')(embedding)
        conv3 = Conv1D(64, 5, activation='relu')(embedding)
        
        pool1 = GlobalMaxPooling1D()(conv1)
        pool2 = GlobalMaxPooling1D()(conv2)
        pool3 = GlobalMaxPooling1D()(conv3)
        
        cnn_output = concatenate([pool1, pool2, pool3])
        
        lstm_output = LSTM(32, dropout=0.3)(embedding)
        
        text_combined = concatenate([cnn_output, lstm_output])
        text_dense = Dense(64, activation='relu')(text_combined)
        
        final_combined = concatenate([feature_dense2, text_dense])
        final_dense1 = Dense(128, activation='relu')(final_combined)
        final_dropout = Dropout(0.4)(final_dense1)
        final_dense2 = Dense(64, activation='relu')(final_dropout)
        
        output = Dense(1, activation='sigmoid')(final_dense2)
        
        model = Model(inputs=[feature_input, text_input], outputs=output)
        model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
        
        return model
    
    def train_ensemble_models(self, X_features, y):
        """Train ensemble of traditional ML models"""
        print("Training ensemble models...")
        
        # Clean input data
        X_clean = np.nan_to_num(X_features, nan=0.0, posinf=0.0, neginf=0.0)
        
        # Check for any remaining issues
        if np.any(np.isnan(X_clean)):
            raise ValueError("NaN values found in features after cleaning")
        if np.any(np.isinf(X_clean)):
            raise ValueError("Infinite values found in features after cleaning")
        
        X_scaled = self.scaler.fit_transform(X_clean)
        
        trained_models = {}
        scores = {}
        
        for name, model in self.base_models.items():
            print(f"Training {name}...")
            model.fit(X_scaled, y)
            
            cv_scores = cross_val_score(model, X_scaled, y, cv=5, scoring='roc_auc')
            scores[name] = cv_scores.mean()
            trained_models[name] = model
            
            print(f"{name} - CV AUC: {scores[name]:.4f}")
        
        base_learners = [(name, model) for name, model in trained_models.items()]
        meta_learner = LogisticRegression(random_state=42)
        
        self.ensemble_model = StackingClassifier(
            estimators=base_learners,
            final_estimator=meta_learner,
            cv=5,
            n_jobs=-1
        )
        
        self.ensemble_model.fit(X_scaled, y)
        
        ensemble_score = cross_val_score(self.ensemble_model, X_scaled, y, cv=5, scoring='roc_auc').mean()
        print(f"Ensemble Model - CV AUC: {ensemble_score:.4f}")
        
        return scores, ensemble_score
    
    def train_deep_learning_model(self, X_text, y):
        """Train deep learning model on text data"""
        print("Training deep learning model...")
        
        self.tokenizer.fit_on_texts(X_text)
        sequences = self.tokenizer.texts_to_sequences(X_text)
        X_padded = pad_sequences(sequences, maxlen=self.max_length, padding='post', truncating='post')
        
        X_train, X_val, y_train, y_val = train_test_split(X_padded, y, test_size=0.2, random_state=42, stratify=y)
        
        vocab_size = len(self.tokenizer.word_index) + 1
        self.dl_model = self.build_deep_learning_model(vocab_size, self.max_length)
        
        early_stopping = EarlyStopping(monitor='val_loss', patience=10, restore_best_weights=True)
        reduce_lr = ReduceLROnPlateau(monitor='val_loss', factor=0.2, patience=5, min_lr=1e-6)
        
        history = self.dl_model.fit(
            X_train, y_train,
            validation_data=(X_val, y_val),
            epochs=50,
            batch_size=32,
            callbacks=[early_stopping, reduce_lr],
            verbose=1
        )
        
        val_loss, val_acc = self.dl_model.evaluate(X_val, y_val, verbose=0)
        print(f"Deep Learning Model - Validation Accuracy: {val_acc:.4f}")
        
        return history, val_acc
    
    def train_hybrid_model(self, X_features, X_text, y):
        """Train hybrid model combining features and text"""
        print("Training hybrid model...")
        
        X_scaled = self.scaler.transform(X_features)
        
        sequences = self.tokenizer.texts_to_sequences(X_text)
        X_padded = pad_sequences(sequences, maxlen=self.max_length, padding='post', truncating='post')
        
        X_feat_train, X_feat_val, X_text_train, X_text_val, y_train, y_val = train_test_split(
            X_scaled, X_padded, y, test_size=0.2, random_state=42, stratify=y
        )
        
        vocab_size = len(self.tokenizer.word_index) + 1
        feature_dim = X_features.shape[1]
        
        self.hybrid_model = self.build_hybrid_model(feature_dim, vocab_size, self.max_length)
        
        early_stopping = EarlyStopping(monitor='val_loss', patience=15, restore_best_weights=True)
        reduce_lr = ReduceLROnPlateau(monitor='val_loss', factor=0.2, patience=7, min_lr=1e-6)
        
        history = self.hybrid_model.fit(
            [X_feat_train, X_text_train], y_train,
            validation_data=([X_feat_val, X_text_val], y_val),
            epochs=100,
            batch_size=32,
            callbacks=[early_stopping, reduce_lr],
            verbose=1
        )
        
        val_loss, val_acc = self.hybrid_model.evaluate([X_feat_val, X_text_val], y_val, verbose=0)
        print(f"Hybrid Model - Validation Accuracy: {val_acc:.4f}")
        
        return history, val_acc
    
    def train_all_models(self, df=None):
        """Train all models"""
        if df is None:
            df = self.generate_synthetic_data()
        
        X_features, X_text, X_type, y, feature_cols = self.prepare_features(df)
        self.feature_columns = feature_cols
        
        print(f"Training on {len(df)} samples with {len(feature_cols)} features")
        
        # Train ensemble models
        ensemble_scores, ensemble_final_score = self.train_ensemble_models(X_features, y)
        
        # Train deep learning model
        dl_history, dl_score = self.train_deep_learning_model(X_text, y)
        
        # Train hybrid model
        hybrid_history, hybrid_score = self.train_hybrid_model(X_features, X_text, y)
        
        self.is_trained = True
        
        print("\n" + "="*50)
        print("TRAINING SUMMARY")
        print("="*50)
        print(f"Ensemble Model Score: {ensemble_final_score:.4f}")
        print(f"Deep Learning Model Score: {dl_score:.4f}")
        print(f"Hybrid Model Score: {hybrid_score:.4f}")
        print("="*50)
        
        return {
            'ensemble_scores': ensemble_scores,
            'ensemble_final': ensemble_final_score,
            'dl_score': dl_score,
            'hybrid_score': hybrid_score
        }
    
    def predict_single(self, text, input_type):
        """Predict single URL or email"""
        if not self.is_trained:
            raise ValueError("Models not trained yet. Call train_all_models() first.")
        
        if input_type == 'url':
            features = self.feature_extractor.extract_url_features(text)
        elif input_type == 'email':
            features = self.feature_extractor.extract_email_features(text)
        else:
            raise ValueError("input_type must be 'url' or 'email'")
        
        # Ensure feature vector has no missing values
        feature_vector = np.array([features.get(col, 0) for col in self.feature_columns]).reshape(1, -1)
        feature_vector = np.nan_to_num(feature_vector, nan=0.0, posinf=0.0, neginf=0.0)
        
        X_scaled = self.scaler.transform(feature_vector)
        
        # Ensemble prediction
        ensemble_prob = self.ensemble_model.predict_proba(X_scaled)[0, 1]
        
        # Deep learning prediction
        sequence = self.tokenizer.texts_to_sequences([text])
        X_padded = pad_sequences(sequence, maxlen=self.max_length, padding='post', truncating='post')
        dl_prob = self.dl_model.predict(X_padded)[0, 0]
        
        # Hybrid prediction
        hybrid_prob = self.hybrid_model.predict([X_scaled, X_padded])[0, 0]
        
        # Final ensemble of all three
        final_prob = (ensemble_prob + dl_prob + hybrid_prob) / 3
        final_prediction = 1 if final_prob > 0.5 else 0
        
        return {
            'prediction': final_prediction,
            'probability': float(final_prob),
            'ensemble_prob': float(ensemble_prob),
            'dl_prob': float(dl_prob),
            'hybrid_prob': float(hybrid_prob),
            'confidence': float(abs(final_prob - 0.5) * 2)
        }
    
    def save_models(self, model_dir):
        """Save all trained models"""
        joblib.dump(self.ensemble_model, f"{model_dir}/ensemble_model.pkl")
        joblib.dump(self.scaler, f"{model_dir}/scaler.pkl")
        joblib.dump(self.tokenizer, f"{model_dir}/tokenizer.pkl")
        joblib.dump(self.feature_columns, f"{model_dir}/feature_columns.pkl")
        
        self.dl_model.save(f"{model_dir}/dl_model.h5")
        self.hybrid_model.save(f"{model_dir}/hybrid_model.h5")
        
        print(f"All models saved to {model_dir}/")
    
    def load_models(self, model_dir):
        """Load all trained models"""
        self.ensemble_model = joblib.load(f"{model_dir}/ensemble_model.pkl")
        self.scaler = joblib.load(f"{model_dir}/scaler.pkl")
        self.tokenizer = joblib.load(f"{model_dir}/tokenizer.pkl")
        self.feature_columns = joblib.load(f"{model_dir}/feature_columns.pkl")
        
        self.dl_model = tf.keras.models.load_model(f"{model_dir}/dl_model.h5")
        self.hybrid_model = tf.keras.models.load_model(f"{model_dir}/hybrid_model.h5")
        
        self.is_trained = True
        print(f"All models loaded from {model_dir}/")

if __name__ == "__main__":
    # Example usage
    detector = HybridMaliciousDetector()
    
    # Train models
    print("Starting training process...")
    results = detector.train_all_models()
    
    # Save models
    detector.save_models("models")
    
    # Test predictions
    test_urls = [
        "https://www.google.com",
        "http://suspicious-bank.tk/login/verify?user=123&token=abc",
        "https://github.com/user/repo",
        "http://free-money-winner.gq/claim/prize"
    ]
    
    test_emails = [
        "john.doe@gmail.com",
        "urgent-winner-123@suspicious-bank.tk",
        "support@microsoft.com",
        "security-alert@paypaI-verify.ml"
    ]
    
    print("\n" + "="*50)
    print("TESTING PREDICTIONS")
    print("="*50)
    
    print("\nURL Tests:")
    for url in test_urls:
        result = detector.predict_single(url, 'url')
        status = "MALICIOUS" if result['prediction'] == 1 else "LEGITIMATE"
        print(f"URL: {url}")
        print(f"Prediction: {status} (Confidence: {result['confidence']:.2f})")
        print("-" * 50)
    
    print("\nEmail Tests:")
    for email in test_emails:
        result = detector.predict_single(email, 'email')
        status = "MALICIOUS" if result['prediction'] == 1 else "LEGITIMATE"
        print(f"Email: {email}")
        print(f"Prediction: {status} (Confidence: {result['confidence']:.2f})")
        print("-" * 50)
