#!/usr/bin/env python3
"""
NLP Pattern Extractor for Web Vulnerability Scanner
"""

import re
import json
import logging
from collections import defaultdict
import nltk
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer

# Download required NLTK data
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt')

try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords')

try:
    nltk.data.find('corpora/wordnet')
except LookupError:
    nltk.download('wordnet')

class NLPPatternExtractor:
    def __init__(self):
        self.lemmatizer = WordNetLemmatizer()
        self.stop_words = set(stopwords.words('english'))
        
        # Error patterns for different vulnerability types
        self.error_patterns = {
            'sql_injection': [
                r'sql syntax.*mysql',
                r'warning.*mysql',
                r'mysql.*error',
                r'oracle.*error',
                r'postgresql.*error',
                r'sql server.*error',
                r'microsoft.*database.*error',
                r'oracle.*exception',
                r'sql.*syntax.*error',
                r'mysql.*exception',
                r'postgresql.*exception',
                r'sql.*error.*line',
                r'database.*error',
                r'query.*failed',
                r'sql.*statement.*error'
            ],
            'xss': [
                r'<script.*?>',
                r'javascript:',
                r'onload=',
                r'onerror=',
                r'onclick=',
                r'alert\(',
                r'confirm\(',
                r'prompt\(',
                r'<iframe',
                r'<object',
                r'<embed',
                r'<applet',
                r'<meta.*refresh',
                r'<link.*javascript'
            ],
            'path_traversal': [
                r'\.\./',
                r'\.\.\\',
                r'%2e%2e%2f',
                r'%2e%2e%5c',
                r'\.\.%2f',
                r'\.\.%5c',
                r'file://',
                r'c:\\',
                r'/etc/',
                r'/var/',
                r'/usr/',
                r'windows\\',
                r'system32'
            ],
            'command_injection': [
                r'cmd\.exe',
                r'command\.com',
                r'/bin/sh',
                r'/bin/bash',
                r'powershell',
                r'exec\(',
                r'system\(',
                r'shell_exec',
                r'passthru',
                r'proc_open',
                r'popen'
            ],
            'file_inclusion': [
                r'include\(',
                r'require\(',
                r'include_once',
                r'require_once',
                r'file_get_contents',
                r'file_put_contents',
                r'fopen\(',
                r'readfile\(',
                r'file\(',
                r'file_exists'
            ]
        }
        
        # Common error keywords
        self.error_keywords = [
            'error', 'exception', 'warning', 'failed', 'failure',
            'invalid', 'incorrect', 'wrong', 'denied', 'forbidden',
            'unauthorized', 'not found', 'missing', 'undefined',
            'null', 'empty', 'timeout', 'connection', 'database',
            'syntax', 'parse', 'compile', 'runtime', 'fatal'
        ]
        
        # Stack trace patterns
        self.stack_trace_patterns = [
            r'stack trace',
            r'at\s+\w+\.\w+',
            r'line\s+\d+',
            r'file\s+.*\.php',
            r'file\s+.*\.java',
            r'file\s+.*\.py',
            r'caused by',
            r'exception in thread'
        ]
    
    def extract_patterns(self, scan_results):
        """Extract patterns from scan results"""
        patterns = {
            'error_signatures': [],
            'vulnerability_patterns': [],
            'stack_traces': [],
            'database_errors': [],
            'security_indicators': [],
            'pattern_summary': {}
        }
        
        try:
            # Extract from vulnerability scan results
            if 'vulnerability_scan' in scan_results:
                vuln_results = scan_results['vulnerability_scan']
                patterns.update(self.analyze_vulnerability_responses(vuln_results))
            
            # Extract from brute force results
            if 'brute_force' in scan_results:
                brute_results = scan_results['brute_force']
                patterns.update(self.analyze_brute_force_responses(brute_results))
            
            # Extract from port scan results
            if 'port_scan' in scan_results:
                port_results = scan_results['port_scan']
                patterns.update(self.analyze_port_scan_results(port_results))
            
            # Generate pattern summary
            patterns['pattern_summary'] = self.generate_pattern_summary(patterns)
            
            logging.info(f"NLP pattern extraction completed: {patterns['pattern_summary']}")
            
        except Exception as e:
            logging.error(f"Error in NLP pattern extraction: {e}")
            patterns['error'] = str(e)
        
        return patterns
    
    def analyze_vulnerability_responses(self, vuln_results):
        """Analyze vulnerability scan responses"""
        patterns = {
            'sql_injection_patterns': [],
            'xss_patterns': [],
            'other_vulnerability_patterns': []
        }
        
        if 'vulnerabilities' in vuln_results:
            for vuln in vuln_results['vulnerabilities']:
                if 'features' in vuln:
                    features = vuln['features']
                    
                    # Check for SQL injection patterns
                    if features.get('has_sql_error', False):
                        patterns['sql_injection_patterns'].append({
                            'type': 'SQL Injection',
                            'confidence': vuln.get('confidence', 0),
                            'payload': vuln.get('payload', ''),
                            'response_code': vuln.get('response_code', 0)
                        })
                    
                    # Check for XSS patterns
                    if features.get('has_xss_pattern', False):
                        patterns['xss_patterns'].append({
                            'type': 'XSS',
                            'confidence': vuln.get('confidence', 0),
                            'payload': vuln.get('payload', ''),
                            'response_code': vuln.get('response_code', 0)
                        })
                    
                    # Check for other patterns
                    if features.get('has_error_keywords', False):
                        patterns['other_vulnerability_patterns'].append({
                            'type': vuln.get('type', 'Unknown'),
                            'confidence': vuln.get('confidence', 0),
                            'payload': vuln.get('payload', ''),
                            'response_code': vuln.get('response_code', 0)
                        })
        
        return patterns
    
    def analyze_brute_force_responses(self, brute_results):
        """Analyze brute force responses"""
        patterns = {
            'authentication_patterns': [],
            'login_error_patterns': []
        }
        
        if 'successful_logins' in brute_results:
            for login in brute_results['successful_logins']:
                patterns['authentication_patterns'].append({
                    'type': 'Successful Login',
                    'username': login.get('username', ''),
                    'confidence': login.get('confidence', 0),
                    'response_length': login.get('response_length', 0)
                })
        
        return patterns
    
    def analyze_port_scan_results(self, port_results):
        """Analyze port scan results"""
        patterns = {
            'service_patterns': [],
            'banner_patterns': []
        }
        
        if 'open_ports' in port_results:
            for port_info in port_results['open_ports']:
                service = port_info.get('service', '')
                banner = port_info.get('banner', '')
                
                if service:
                    patterns['service_patterns'].append({
                        'port': port_info.get('port', 0),
                        'service': service,
                        'risk_level': self.assess_service_risk(service)
                    })
                
                if banner and banner != 'No banner':
                    patterns['banner_patterns'].append({
                        'port': port_info.get('port', 0),
                        'banner': banner,
                        'version_info': self.extract_version_info(banner)
                    })
        
        return patterns
    
    def assess_service_risk(self, service):
        """Assess risk level of detected service"""
        high_risk_services = ['Telnet', 'FTP', 'RDP']
        medium_risk_services = ['MySQL', 'MSSQL', 'PostgreSQL', 'Redis']
        low_risk_services = ['HTTP', 'HTTPS', 'SSH', 'DNS']
        
        if service in high_risk_services:
            return 'High'
        elif service in medium_risk_services:
            return 'Medium'
        elif service in low_risk_services:
            return 'Low'
        else:
            return 'Unknown'
    
    def extract_version_info(self, banner):
        """Extract version information from banner"""
        version_patterns = [
            r'version\s+[\d\.]+',
            r'v[\d\.]+',
            r'[\d\.]+\s+version',
            r'build\s+[\d\.]+',
            r'release\s+[\d\.]+'
        ]
        
        versions = []
        for pattern in version_patterns:
            matches = re.findall(pattern, banner, re.IGNORECASE)
            versions.extend(matches)
        
        return versions
    
    def extract_error_signatures(self, text):
        """Extract error signatures from text"""
        signatures = []
        
        # Check for each vulnerability type
        for vuln_type, patterns in self.error_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, text, re.IGNORECASE)
                if matches:
                    signatures.append({
                        'type': vuln_type,
                        'pattern': pattern,
                        'matches': matches,
                        'severity': self.get_pattern_severity(vuln_type)
                    })
        
        return signatures
    
    def get_pattern_severity(self, vuln_type):
        """Get severity level for vulnerability type"""
        severity_map = {
            'sql_injection': 'High',
            'xss': 'Medium',
            'path_traversal': 'High',
            'command_injection': 'Critical',
            'file_inclusion': 'High'
        }
        return severity_map.get(vuln_type, 'Medium')
    
    def extract_stack_traces(self, text):
        """Extract stack traces from text"""
        stack_traces = []
        
        for pattern in self.stack_trace_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                stack_traces.append({
                    'pattern': pattern,
                    'matches': matches,
                    'technology': self.identify_technology(text)
                })
        
        return stack_traces
    
    def identify_technology(self, text):
        """Identify technology from error text"""
        tech_indicators = {
            'PHP': ['php', 'fatal error', 'parse error', 'notice'],
            'Java': ['java', 'exception', 'stacktrace', 'nullpointer'],
            'Python': ['python', 'traceback', 'syntaxerror', 'nameerror'],
            'ASP.NET': ['asp.net', 'system.web', 'microsoft'],
            'Node.js': ['node', 'v8', 'javascript', 'ecmascript'],
            'Ruby': ['ruby', 'rails', 'rack', 'sinatra']
        }
        
        text_lower = text.lower()
        for tech, indicators in tech_indicators.items():
            if any(indicator in text_lower for indicator in indicators):
                return tech
        
        return 'Unknown'
    
    def generate_pattern_summary(self, patterns):
        """Generate summary of extracted patterns"""
        summary = {
            'total_patterns_found': 0,
            'vulnerability_types': set(),
            'risk_levels': defaultdict(int),
            'technologies_detected': set(),
            'recommendations': []
        }
        
        # Count patterns
        for pattern_type, pattern_list in patterns.items():
            if isinstance(pattern_list, list):
                summary['total_patterns_found'] += len(pattern_list)
                
                for pattern in pattern_list:
                    if 'type' in pattern:
                        summary['vulnerability_types'].add(pattern['type'])
                    
                    if 'severity' in pattern:
                        summary['risk_levels'][pattern['severity']] += 1
                    
                    if 'technology' in pattern:
                        summary['technologies_detected'].add(pattern['technology'])
        
        # Convert sets to lists for JSON serialization
        summary['vulnerability_types'] = list(summary['vulnerability_types'])
        summary['technologies_detected'] = list(summary['technologies_detected'])
        summary['risk_levels'] = dict(summary['risk_levels'])
        
        # Generate recommendations
        if summary['total_patterns_found'] > 0:
            summary['recommendations'].extend([
                'Implement input validation and sanitization',
                'Use parameterized queries for database operations',
                'Enable proper error handling and logging',
                'Implement security headers (CSP, X-Frame-Options)',
                'Regular security assessments recommended'
            ])
        
        return summary
    
    def tokenize_and_analyze(self, text):
        """Tokenize and analyze text for patterns"""
        tokens = word_tokenize(text.lower())
        
        # Remove stop words and lemmatize
        filtered_tokens = [
            self.lemmatizer.lemmatize(token) 
            for token in tokens 
            if token.isalnum() and token not in self.stop_words
        ]
        
        # Find error keywords
        error_tokens = [token for token in filtered_tokens if token in self.error_keywords]
        
        return {
            'tokens': filtered_tokens,
            'error_tokens': error_tokens,
            'error_density': len(error_tokens) / max(len(filtered_tokens), 1)
        }

if __name__ == '__main__':
    # Test the NLP pattern extractor
    extractor = NLPPatternExtractor()
    
    # Sample scan results
    sample_results = {
        'vulnerability_scan': {
            'vulnerabilities': [
                {
                    'type': 'SQL Injection',
                    'confidence': 0.8,
                    'payload': "' OR 1=1--",
                    'response_code': 200,
                    'features': {'has_sql_error': True, 'has_error_keywords': True}
                }
            ]
        }
    }
    
    patterns = extractor.extract_patterns(sample_results)
    print(json.dumps(patterns, indent=2)) 