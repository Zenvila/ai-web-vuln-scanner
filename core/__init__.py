"""
AI-Powered Web Vulnerability Scanner Core Modules
"""

__version__ = "1.0.0"
__author__ = "AI Security Team"

# Import main classes for easier access
try:
    from .scan_and_predict import VulnerabilityScanner
    from .port_scan import PortScanner
    from .brute_force import BruteForceTester
    from .llm_analysis import LLMAnalyzer
    from .nlp_patterns import NLPPatternExtractor
    from .pdf_report import PDFReportGenerator
except ImportError:
    # Allow partial imports for development
    pass

__all__ = [
    'VulnerabilityScanner',
    'PortScanner', 
    'BruteForceTester',
    'LLMAnalyzer',
    'NLPPatternExtractor',
    'PDFReportGenerator'
] 