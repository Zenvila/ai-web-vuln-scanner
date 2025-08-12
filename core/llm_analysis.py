#!/usr/bin/env python3
"""
LLM Analysis Module for Web Vulnerability Scanner
"""

import json
import logging
import os
from datetime import datetime

class LLMAnalyzer:
    def __init__(self):
        self.api_key = os.getenv('OPENAI_API_KEY', '')
        self.use_local_llm = os.getenv('USE_LOCAL_LLM', 'false').lower() == 'true'
        
        # Analysis templates
        self.analysis_templates = {
            'vulnerability_summary': """
Based on the vulnerability scan results, here's my analysis:

**Overall Risk Assessment:**
- Total vulnerabilities found: {vuln_count}
- SQL Injection vulnerabilities: {sql_count}
- XSS vulnerabilities: {xss_count}
- Other vulnerabilities: {other_count}

**Key Findings:**
{vuln_details}

**Risk Level: {risk_level}**
**Confidence: {confidence}%**

**Immediate Actions Required:**
{immediate_actions}

**Long-term Recommendations:**
{long_term_recommendations}
""",
            
            'port_analysis': """
**Port Scan Analysis:**

**Open Services:**
{open_services}

**Security Assessment:**
- High-risk services: {high_risk_count}
- Medium-risk services: {medium_risk_count}
- Low-risk services: {low_risk_count}

**Service-specific Recommendations:**
{service_recommendations}
""",
            
            'brute_force_analysis': """
**Authentication Security Analysis:**

**Login Form Assessment:**
- Forms tested: {forms_tested}
- Successful logins: {successful_logins}
- Failed attempts: {failed_attempts}
- Success rate: {success_rate}

**Authentication Vulnerabilities:**
{auth_vulnerabilities}

**Security Recommendations:**
{auth_recommendations}
""",
            
            'nlp_pattern_analysis': """
**NLP Pattern Analysis:**

**Error Patterns Detected:**
{error_patterns}

**Technology Stack Identified:**
{technologies}

**Security Indicators:**
{security_indicators}

**Pattern-based Recommendations:**
{pattern_recommendations}
"""
        }
    
    def analyze_results(self, scan_results):
        """Main analysis function"""
        try:
            analysis = {
                'summary': '',
                'detailed_analysis': {},
                'risk_assessment': {},
                'remediation': [],
                'confidence_scores': {},
                'timestamp': datetime.now().isoformat()
            }
            
            # Analyze each component
            if 'vulnerability_scan' in scan_results:
                vuln_analysis = self.analyze_vulnerabilities(scan_results['vulnerability_scan'])
                analysis['detailed_analysis']['vulnerabilities'] = vuln_analysis
            
            if 'port_scan' in scan_results:
                port_analysis = self.analyze_port_scan(scan_results['port_scan'])
                analysis['detailed_analysis']['port_scan'] = port_analysis
            
            if 'brute_force' in scan_results:
                brute_analysis = self.analyze_brute_force(scan_results['brute_force'])
                analysis['detailed_analysis']['brute_force'] = brute_analysis
            
            if 'nlp_analysis' in scan_results:
                nlp_analysis = self.analyze_nlp_patterns(scan_results['nlp_analysis'])
                analysis['detailed_analysis']['nlp_patterns'] = nlp_analysis
            
            # Generate overall summary
            analysis['summary'] = self.generate_overall_summary(analysis['detailed_analysis'])
            
            # Calculate risk assessment
            analysis['risk_assessment'] = self.calculate_risk_assessment(analysis['detailed_analysis'])
            
            # Generate remediation plan
            analysis['remediation'] = self.generate_remediation_plan(analysis['detailed_analysis'])
            
            # Calculate confidence scores
            analysis['confidence_scores'] = self.calculate_confidence_scores(analysis['detailed_analysis'])
            
            logging.info("LLM analysis completed successfully")
            
            return analysis
            
        except Exception as e:
            logging.error(f"Error in LLM analysis: {e}")
            return {
                'error': str(e),
                'summary': 'Analysis failed due to error',
                'timestamp': datetime.now().isoformat()
            }
    
    def analyze_vulnerabilities(self, vuln_results):
        """Analyze vulnerability scan results"""
        vuln_count = len(vuln_results.get('vulnerabilities', []))
        sql_count = len([v for v in vuln_results.get('vulnerabilities', []) 
                        if v.get('type') == 'SQL Injection'])
        xss_count = len([v for v in vuln_results.get('vulnerabilities', []) 
                        if v.get('type') == 'XSS'])
        other_count = vuln_count - sql_count - xss_count
        
        # Determine risk level
        if vuln_count == 0:
            risk_level = "Low"
            confidence = 95
        elif vuln_count <= 2:
            risk_level = "Medium"
            confidence = 80
        elif vuln_count <= 5:
            risk_level = "High"
            confidence = 85
        else:
            risk_level = "Critical"
            confidence = 90
        
        # Generate vulnerability details
        vuln_details = []
        for vuln in vuln_results.get('vulnerabilities', []):
            vuln_details.append(f"- {vuln.get('type', 'Unknown')} (Confidence: {vuln.get('confidence', 0):.1%})")
        
        vuln_details_text = "\n".join(vuln_details) if vuln_details else "No vulnerabilities detected"
        
        # Generate immediate actions
        immediate_actions = []
        if sql_count > 0:
            immediate_actions.append("• Immediately patch SQL injection vulnerabilities")
            immediate_actions.append("• Implement parameterized queries")
        if xss_count > 0:
            immediate_actions.append("• Fix XSS vulnerabilities with proper input sanitization")
            immediate_actions.append("• Implement Content Security Policy (CSP)")
        if vuln_count > 0:
            immediate_actions.append("• Conduct thorough code review")
            immediate_actions.append("• Implement Web Application Firewall (WAF)")
        
        immediate_actions_text = "\n".join(immediate_actions) if immediate_actions else "• Continue monitoring for new vulnerabilities"
        
        # Long-term recommendations
        long_term_recommendations = [
            "• Implement secure coding practices",
            "• Regular security training for developers",
            "• Automated security testing in CI/CD pipeline",
            "• Regular penetration testing",
            "• Security code review process",
            "• Incident response plan"
        ]
        
        return {
            'risk_level': risk_level,
            'confidence': confidence,
            'vuln_count': vuln_count,
            'sql_count': sql_count,
            'xss_count': xss_count,
            'other_count': other_count,
            'vuln_details': vuln_details_text,
            'immediate_actions': immediate_actions_text,
            'long_term_recommendations': "\n".join(long_term_recommendations)
        }
    
    def analyze_port_scan(self, port_results):
        """Analyze port scan results"""
        open_ports = port_results.get('open_ports', [])
        
        # Categorize services by risk
        high_risk = []
        medium_risk = []
        low_risk = []
        
        for port_info in open_ports:
            service = port_info.get('service', '')
            port = port_info.get('port', 0)
            
            if service in ['Telnet', 'FTP', 'RDP']:
                high_risk.append(f"{service} (Port {port})")
            elif service in ['MySQL', 'MSSQL', 'PostgreSQL', 'Redis']:
                medium_risk.append(f"{service} (Port {port})")
            elif service in ['HTTP', 'HTTPS', 'SSH', 'DNS']:
                low_risk.append(f"{service} (Port {port})")
            else:
                medium_risk.append(f"{service} (Port {port})")
        
        # Generate service recommendations
        service_recommendations = []
        if high_risk:
            service_recommendations.append("• Disable high-risk services (Telnet, FTP, RDP)")
        if medium_risk:
            service_recommendations.append("• Restrict database access to specific IPs")
            service_recommendations.append("• Use strong authentication for database services")
        if low_risk:
            service_recommendations.append("• Ensure SSH uses key-based authentication")
            service_recommendations.append("• Use HTTPS for web services")
        
        return {
            'open_services': "\n".join([f"• {service}" for service in open_ports]),
            'high_risk_count': len(high_risk),
            'medium_risk_count': len(medium_risk),
            'low_risk_count': len(low_risk),
            'service_recommendations': "\n".join(service_recommendations)
        }
    
    def analyze_brute_force(self, brute_results):
        """Analyze brute force results"""
        successful_logins = brute_results.get('successful_logins', [])
        failed_attempts = brute_results.get('failed_attempts', 0)
        forms_tested = brute_results.get('scan_summary', {}).get('total_forms_tested', 0)
        
        success_rate = len(successful_logins) / max(failed_attempts, 1) * 100
        
        # Generate authentication vulnerabilities
        auth_vulnerabilities = []
        if successful_logins:
            auth_vulnerabilities.append("• Weak default credentials detected")
            auth_vulnerabilities.append("• No account lockout mechanism")
            auth_vulnerabilities.append("• Insufficient password complexity requirements")
        else:
            auth_vulnerabilities.append("• No successful logins found - good security")
        
        # Generate recommendations
        auth_recommendations = [
            "• Implement strong password policies",
            "• Enable account lockout after failed attempts",
            "• Use CAPTCHA for login forms",
            "• Implement two-factor authentication",
            "• Monitor login attempts and suspicious activity",
            "• Use HTTPS for all authentication",
            "• Consider implementing OAuth or SSO"
        ]
        
        return {
            'forms_tested': forms_tested,
            'successful_logins': len(successful_logins),
            'failed_attempts': failed_attempts,
            'success_rate': f"{success_rate:.2f}%",
            'auth_vulnerabilities': "\n".join(auth_vulnerabilities),
            'auth_recommendations': "\n".join(auth_recommendations)
        }
    
    def analyze_nlp_patterns(self, nlp_results):
        """Analyze NLP pattern results"""
        pattern_summary = nlp_results.get('pattern_summary', {})
        
        error_patterns = []
        if 'sql_injection_patterns' in nlp_results:
            error_patterns.extend([f"• SQL Injection: {len(nlp_results['sql_injection_patterns'])} patterns"])
        if 'xss_patterns' in nlp_results:
            error_patterns.extend([f"• XSS: {len(nlp_results['xss_patterns'])} patterns"])
        
        technologies = pattern_summary.get('technologies_detected', [])
        technologies_text = "\n".join([f"• {tech}" for tech in technologies]) if technologies else "• No specific technologies identified"
        
        security_indicators = []
        risk_levels = pattern_summary.get('risk_levels', {})
        for level, count in risk_levels.items():
            security_indicators.append(f"• {level} risk: {count} indicators")
        
        pattern_recommendations = pattern_summary.get('recommendations', [])
        
        return {
            'error_patterns': "\n".join(error_patterns) if error_patterns else "• No error patterns detected",
            'technologies': technologies_text,
            'security_indicators': "\n".join(security_indicators) if security_indicators else "• No security indicators found",
            'pattern_recommendations': "\n".join(pattern_recommendations) if pattern_recommendations else "• Continue monitoring"
        }
    
    def generate_overall_summary(self, detailed_analysis):
        """Generate overall summary"""
        summary_parts = []
        
        if 'vulnerabilities' in detailed_analysis:
            vuln = detailed_analysis['vulnerabilities']
            summary_parts.append(f"Vulnerability Assessment: {vuln['risk_level']} risk level with {vuln['vuln_count']} vulnerabilities detected.")
        
        if 'port_scan' in detailed_analysis:
            port = detailed_analysis['port_scan']
            summary_parts.append(f"Port Analysis: {port['high_risk_count']} high-risk, {port['medium_risk_count']} medium-risk services found.")
        
        if 'brute_force' in detailed_analysis:
            brute = detailed_analysis['brute_force']
            summary_parts.append(f"Authentication: {brute['successful_logins']} successful logins out of {brute['failed_attempts']} attempts.")
        
        if 'nlp_patterns' in detailed_analysis:
            nlp = detailed_analysis['nlp_patterns']
            summary_parts.append("NLP analysis completed with pattern detection.")
        
        return " ".join(summary_parts) if summary_parts else "Analysis completed with no significant findings."
    
    def calculate_risk_assessment(self, detailed_analysis):
        """Calculate overall risk assessment"""
        risk_score = 0
        max_score = 0
        
        if 'vulnerabilities' in detailed_analysis:
            vuln = detailed_analysis['vulnerabilities']
            risk_levels = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
            risk_score += risk_levels.get(vuln['risk_level'], 0) * 10
            max_score += 40
        
        if 'port_scan' in detailed_analysis:
            port = detailed_analysis['port_scan']
            risk_score += port['high_risk_count'] * 5
            risk_score += port['medium_risk_count'] * 2
            max_score += 50
        
        if 'brute_force' in detailed_analysis:
            brute = detailed_analysis['brute_force']
            if brute['successful_logins'] > 0:
                risk_score += 20
            max_score += 20
        
        overall_risk = (risk_score / max_score) * 100 if max_score > 0 else 0
        
        if overall_risk >= 80:
            risk_level = "Critical"
        elif overall_risk >= 60:
            risk_level = "High"
        elif overall_risk >= 40:
            risk_level = "Medium"
        elif overall_risk >= 20:
            risk_level = "Low"
        else:
            risk_level = "Minimal"
        
        return {
            'overall_risk_score': overall_risk,
            'risk_level': risk_level,
            'risk_factors': {
                'vulnerabilities': detailed_analysis.get('vulnerabilities', {}).get('risk_level', 'Unknown'),
                'port_scan': f"{detailed_analysis.get('port_scan', {}).get('high_risk_count', 0)} high-risk services",
                'authentication': f"{detailed_analysis.get('brute_force', {}).get('successful_logins', 0)} successful logins"
            }
        }
    
    def generate_remediation_plan(self, detailed_analysis):
        """Generate remediation plan"""
        remediation = []
        
        if 'vulnerabilities' in detailed_analysis:
            vuln = detailed_analysis['vulnerabilities']
            remediation.extend(vuln['immediate_actions'].split('\n'))
            remediation.extend(vuln['long_term_recommendations'].split('\n'))
        
        if 'port_scan' in detailed_analysis:
            port = detailed_analysis['port_scan']
            remediation.extend(port['service_recommendations'].split('\n'))
        
        if 'brute_force' in detailed_analysis:
            brute = detailed_analysis['brute_force']
            remediation.extend(brute['auth_recommendations'].split('\n'))
        
        if 'nlp_patterns' in detailed_analysis:
            nlp = detailed_analysis['nlp_patterns']
            remediation.extend(nlp['pattern_recommendations'].split('\n'))
        
        # Remove empty items and duplicates
        remediation = list(set([item.strip() for item in remediation if item.strip()]))
        
        return remediation
    
    def calculate_confidence_scores(self, detailed_analysis):
        """Calculate confidence scores for each analysis component"""
        confidence_scores = {}
        
        if 'vulnerabilities' in detailed_analysis:
            confidence_scores['vulnerability_analysis'] = detailed_analysis['vulnerabilities']['confidence']
        
        if 'port_scan' in detailed_analysis:
            # Port scan confidence based on number of ports scanned
            port_count = len(detailed_analysis['port_scan'].get('open_services', '').split('\n'))
            confidence_scores['port_scan_analysis'] = min(95, 70 + port_count * 2)
        
        if 'brute_force' in detailed_analysis:
            # Brute force confidence based on number of attempts
            attempts = detailed_analysis['brute_force']['failed_attempts']
            confidence_scores['brute_force_analysis'] = min(90, 60 + attempts * 0.5)
        
        if 'nlp_patterns' in detailed_analysis:
            # NLP confidence based on patterns found
            pattern_count = len(detailed_analysis['nlp_patterns'].get('error_patterns', '').split('\n'))
            confidence_scores['nlp_analysis'] = min(85, 50 + pattern_count * 5)
        
        return confidence_scores

if __name__ == '__main__':
    # Test the LLM analyzer
    analyzer = LLMAnalyzer()
    
    # Sample scan results
    sample_results = {
        'vulnerability_scan': {
            'vulnerabilities': [
                {'type': 'SQL Injection', 'confidence': 0.8},
                {'type': 'XSS', 'confidence': 0.6}
            ]
        },
        'port_scan': {
            'open_ports': [
                {'port': 80, 'service': 'HTTP'},
                {'port': 22, 'service': 'SSH'}
            ]
        }
    }
    
    analysis = analyzer.analyze_results(sample_results)
    print(json.dumps(analysis, indent=2)) 
