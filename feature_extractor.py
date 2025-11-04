import pandas as pd
import numpy as np
import re
import urllib.parse
import tldextract
import socket
import requests
from urllib.parse import urlparse
import dns.resolver
import ipaddress
from collections import Counter
import ssl
import warnings
warnings.filterwarnings('ignore')

# Ensure pandas and numpy are available for NaN checking
try:
    from pandas import isna
except ImportError:
    def isna(x):
        return x is None or (isinstance(x, float) and np.isnan(x))

class AdvancedFeatureExtractor:
    """Advanced feature extraction for URLs and emails"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'secure', 'account', 'update', 'verify', 'confirm', 
            'click', 'urgent', 'suspended', 'limited', 'expires', 'winner',
            'free', 'prize', 'congratulations', 'inheritance', 'lottery',
            'paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook',
            'bank', 'credit', 'debit', 'card', 'password', 'ssn'
        ]
        
        self.malicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.info',
            '.biz', '.ws', '.mobi', '.name'
        ]
        
        self.safe_tlds = [
            '.com', '.org', '.net', '.edu', '.gov', '.mil', '.int'
        ]
    
    def extract_url_features(self, url):
        """Extract comprehensive features from URL"""
        features = {}
        
        try:
            # Basic URL parsing
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            
            # Length features
            features['url_length'] = len(url)
            features['domain_length'] = len(parsed.netloc)
            features['path_length'] = len(parsed.path)
            features['query_length'] = len(parsed.query)
            
            # Character analysis
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_questionmarks'] = url.count('?')
            features['num_equal_signs'] = url.count('=')
            features['num_at_signs'] = url.count('@')
            features['num_and_signs'] = url.count('&')
            features['num_digits'] = sum(c.isdigit() for c in url)
            features['num_special_chars'] = sum(not c.isalnum() and c not in '.-_/' for c in url)
            
            # Suspicious patterns
            features['has_ip_address'] = int(self._has_ip_address(parsed.netloc))
            features['url_shortener'] = int(self._is_url_shortener(extracted.domain))
            features['suspicious_tld'] = int(extracted.suffix in self.malicious_tlds)
            features['safe_tld'] = int(extracted.suffix in self.safe_tlds)
            
            # Content analysis
            features['suspicious_keywords_count'] = sum(1 for keyword in self.suspicious_keywords if keyword in url.lower())
            features['has_suspicious_keywords'] = int(features['suspicious_keywords_count'] > 0)
            
            # Domain analysis
            features['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
            features['domain_has_digits'] = int(any(c.isdigit() for c in extracted.domain))
            features['domain_entropy'] = self._calculate_entropy(extracted.domain)
            
            # Protocol analysis
            features['is_https'] = int(parsed.scheme == 'https')
            features['has_port'] = int(':' in parsed.netloc and not parsed.netloc.startswith('['))
            
            # Path analysis
            features['path_depth'] = len([p for p in parsed.path.split('/') if p])
            features['has_file_extension'] = int('.' in parsed.path.split('/')[-1] if parsed.path else 0)
            
            # Query analysis
            features['num_params'] = len(parsed.query.split('&')) if parsed.query else 0
            features['has_redirect_param'] = int(any(param in parsed.query.lower() 
                                                   for param in ['redirect', 'url', 'link', 'goto', 'target']))
            
            # Advanced features
            features['char_continuation_rate'] = self._char_continuation_rate(url)
            features['vowel_consonant_ratio'] = self._vowel_consonant_ratio(extracted.domain)
            features['longest_word_length'] = self._longest_word_length(extracted.domain)
            features['avg_word_length'] = self._avg_word_length(extracted.domain)
            
        except Exception as e:
            # Fill with default values if parsing fails
            for key in ['url_length', 'domain_length', 'path_length', 'query_length',
                       'num_dots', 'num_hyphens', 'num_underscores', 'num_slashes',
                       'num_questionmarks', 'num_equal_signs', 'num_at_signs',
                       'num_and_signs', 'num_digits', 'num_special_chars',
                       'has_ip_address', 'url_shortener', 'suspicious_tld', 'safe_tld',
                       'suspicious_keywords_count', 'has_suspicious_keywords',
                       'subdomain_count', 'domain_has_digits', 'domain_entropy',
                       'is_https', 'has_port', 'path_depth', 'has_file_extension',
                       'num_params', 'has_redirect_param', 'char_continuation_rate',
                       'vowel_consonant_ratio', 'longest_word_length', 'avg_word_length']:
                features[key] = 0
        
        # Ensure no NaN values
        for key, value in features.items():
            if value is None or (isinstance(value, float) and (np.isnan(value) or np.isinf(value))):
                features[key] = 0
            elif hasattr(pd, 'isna') and pd.isna(value):
                features[key] = 0
        
        return features
    
    def extract_email_features(self, email):
        """Extract comprehensive features from email"""
        features = {}
        
        try:
            # Basic email parsing
            local, domain = email.split('@')
            
            # Length features
            features['email_length'] = len(email)
            features['local_length'] = len(local)
            features['domain_length'] = len(domain)
            
            # Character analysis
            features['num_dots'] = email.count('.')
            features['num_hyphens'] = email.count('-')
            features['num_underscores'] = email.count('_')
            features['num_digits'] = sum(c.isdigit() for c in email)
            features['num_special_chars'] = sum(not c.isalnum() and c not in '.-_@' for c in email)
            
            # Local part analysis
            features['local_has_digits'] = int(any(c.isdigit() for c in local))
            features['local_has_special'] = int(any(c in '.-_+' for c in local))
            features['local_entropy'] = self._calculate_entropy(local)
            features['local_char_continuation'] = self._char_continuation_rate(local)
            
            # Domain analysis
            extracted = tldextract.extract(f"http://{domain}")
            features['suspicious_tld'] = int(extracted.suffix in self.malicious_tlds)
            features['safe_tld'] = int(extracted.suffix in self.safe_tlds)
            features['domain_has_digits'] = int(any(c.isdigit() for c in extracted.domain))
            features['domain_entropy'] = self._calculate_entropy(extracted.domain)
            features['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
            
            # Suspicious patterns
            features['suspicious_keywords_count'] = sum(1 for keyword in self.suspicious_keywords if keyword in email.lower())
            features['has_suspicious_keywords'] = int(features['suspicious_keywords_count'] > 0)
            features['has_numbers_in_domain'] = int(any(c.isdigit() for c in domain))
            features['free_email_provider'] = int(any(provider in domain.lower() 
                                                    for provider in ['gmail', 'yahoo', 'hotmail', 'outlook', 'aol']))
            
            # Advanced features
            features['vowel_consonant_ratio_local'] = self._vowel_consonant_ratio(local)
            features['vowel_consonant_ratio_domain'] = self._vowel_consonant_ratio(extracted.domain)
            features['longest_word_length'] = self._longest_word_length(extracted.domain)
            features['avg_word_length'] = self._avg_word_length(extracted.domain)
            
        except Exception as e:
            # Fill with default values if parsing fails
            for key in ['email_length', 'local_length', 'domain_length',
                       'num_dots', 'num_hyphens', 'num_underscores', 'num_digits',
                       'num_special_chars', 'local_has_digits', 'local_has_special',
                       'local_entropy', 'local_char_continuation', 'suspicious_tld',
                       'safe_tld', 'domain_has_digits', 'domain_entropy',
                       'subdomain_count', 'suspicious_keywords_count',
                       'has_suspicious_keywords', 'has_numbers_in_domain',
                       'free_email_provider', 'vowel_consonant_ratio_local',
                       'vowel_consonant_ratio_domain', 'longest_word_length',
                       'avg_word_length']:
                features[key] = 0
        
        # Ensure no NaN values
        for key, value in features.items():
            if value is None or (isinstance(value, float) and (np.isnan(value) or np.isinf(value))):
                features[key] = 0
            elif hasattr(pd, 'isna') and pd.isna(value):
                features[key] = 0
        
        return features
    
    def _has_ip_address(self, netloc):
        """Check if netloc contains IP address"""
        try:
            # Remove port if present
            host = netloc.split(':')[0]
            ipaddress.ip_address(host)
            return True
        except:
            return False
    
    def _is_url_shortener(self, domain):
        """Check if domain is a URL shortener"""
        shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 
                     'short.link', 'tiny.cc', 'is.gd', 'buff.ly', 'adf.ly']
        return domain in shorteners
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text or len(text) == 0:
            return 0.0
        try:
            counter = Counter(text)
            length = len(text)
            if length == 0:
                return 0.0
            entropy = -sum((count/length) * np.log2(count/length) for count in counter.values() if count > 0)
            return float(entropy) if not np.isnan(entropy) and not np.isinf(entropy) else 0.0
        except:
            return 0.0
    
    def _char_continuation_rate(self, text):
        """Calculate rate of character continuation (same char repeated)"""
        if not text or len(text) < 2:
            return 0.0
        try:
            continuations = sum(1 for i in range(len(text)-1) if text[i] == text[i+1])
            rate = continuations / (len(text) - 1)
            return float(rate) if not np.isnan(rate) and not np.isinf(rate) else 0.0
        except:
            return 0.0
    
    def _vowel_consonant_ratio(self, text):
        """Calculate vowel to consonant ratio"""
        if not text:
            return 0.0
        try:
            vowels = sum(1 for c in text.lower() if c in 'aeiou')
            consonants = sum(1 for c in text.lower() if c.isalpha() and c not in 'aeiou')
            ratio = vowels / (consonants + 1)  # +1 to avoid division by zero
            return float(ratio) if not np.isnan(ratio) and not np.isinf(ratio) else 0.0
        except:
            return 0.0
    
    def _longest_word_length(self, text):
        """Find longest word length in text"""
        if not text:
            return 0
        try:
            words = re.findall(r'[a-zA-Z]+', text)
            return max(len(word) for word in words) if words else 0
        except:
            return 0
    
    def _avg_word_length(self, text):
        """Calculate average word length"""
        if not text:
            return 0.0
        try:
            words = re.findall(r'[a-zA-Z]+', text)
            if not words:
                return 0.0
            avg = np.mean([len(word) for word in words])
            return float(avg) if not np.isnan(avg) and not np.isinf(avg) else 0.0
        except:
            return 0.0
