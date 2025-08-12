#!/usr/bin/env python3
"""
Professional PDF Report Generator for Vulnerability Scanner
Expert-level reporting with comprehensive analysis
"""

import os
import json
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
import logging

class PDFReportGenerator:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.setup_custom_styles()
    
    def setup_custom_styles(self):
        """Setup custom styles for professional reporting"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
            textColor=colors.darkblue
        ))
        
        # Subtitle style
        self.styles.add(ParagraphStyle(
            name='CustomSubtitle',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceAfter=20,
            textColor=colors.darkred
        ))
        
        # Section style
        self.styles.add(ParagraphStyle(
            name='CustomSection',
            parent=self.styles['Heading3'],
            fontSize=14,
            spaceAfter=15,
            textColor=colors.darkgreen
        ))
        
        # Body style
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=12,
            alignment=TA_LEFT
        ))
        
        # Alert style
        self.styles.add(ParagraphStyle(
            name='CustomAlert',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=12,
            textColor=colors.red,
            leftIndent=20
        ))
        
        # Success style
        self.styles.add(ParagraphStyle(
            name='CustomSuccess',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=12,
            textColor=colors.green,
            leftIndent=20
        ))
    
    def generate_report(self, results, target_url, scan_id):
        """Generate comprehensive PDF vulnerability report"""
        try:
            # Create reports directory if it doesn't exist
            os.makedirs('reports', exist_ok=True)
            
            # Generate filename
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'reports/vulnerability_report_{scan_id}_{timestamp}.pdf'
            
            # Create PDF document
            doc = SimpleDocTemplate(filename, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
            story = []
            
            # Add content
            story.extend(self.create_header(target_url, scan_id))
            story.append(PageBreak())
            
            story.extend(self.create_executive_summary(results))
            story.append(PageBreak())
            
            story.extend(self.create_detailed_findings(results))
            story.append(PageBreak())
            
            story.extend(self.create_technical_analysis(results))
            story.append(PageBreak())
            
            story.extend(self.create_recommendations(results))
            story.append(PageBreak())
            
            story.extend(self.create_appendix(results))
            
            # Build PDF
            doc.build(story)
            
            logging.info(f"PDF report generated: {filename}")
            return filename
            
        except Exception as e:
            logging.error(f"Error generating PDF report: {e}")
            return None
    
    def create_header(self, target_url, scan_id):
        """Create report header"""
        story = []
        
        # Title
        title = Paragraph("AI-Powered Web Vulnerability Scanner Report", self.styles['CustomTitle'])
        story.append(title)
        story.append(Spacer(1, 20))
        
        # Scan information
        scan_info = [
            ['Target URL:', target_url],
            ['Scan ID:', scan_id],
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Scanner Version:', '2.0 - Expert Edition'],
            ['Report Type:', 'Comprehensive Security Assessment']
        ]
        
        scan_table = Table(scan_info, colWidths=[2*inch, 4*inch])
        scan_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(scan_table)
        story.append(Spacer(1, 20))
        
        return story
    
    def create_executive_summary(self, results):
        """Create executive summary"""
        story = []
        
        # Section title
        title = Paragraph("Executive Summary", self.styles['CustomSubtitle'])
        story.append(title)
        story.append(Spacer(1, 15))
        
        # Summary statistics
        total_vulns = results.get('total_vulnerabilities', 0)
        sql_count = results.get('sql_injection_count', 0)
        xss_count = results.get('xss_count', 0)
        cmd_count = results.get('command_injection_count', 0)
        path_count = results.get('path_traversal_count', 0)
        file_count = results.get('file_inclusion_count', 0)
        ssrf_count = results.get('ssrf_count', 0)
        
        # Risk assessment
        if total_vulns == 0:
            risk_level = "LOW"
            risk_color = colors.green
            risk_description = "No critical vulnerabilities detected. The application appears to have good security practices."
        elif total_vulns <= 3:
            risk_level = "MEDIUM"
            risk_color = colors.orange
            risk_description = "Some vulnerabilities detected. Immediate attention recommended for critical issues."
        else:
            risk_level = "HIGH"
            risk_color = colors.red
            risk_description = "Multiple critical vulnerabilities detected. Immediate remediation required."
        
        # Risk summary
        risk_summary = f"""
        <b>Risk Assessment:</b> {risk_level}<br/>
        <b>Total Vulnerabilities Found:</b> {total_vulns}<br/>
        <b>SQL Injection:</b> {sql_count}<br/>
        <b>Cross-Site Scripting (XSS):</b> {xss_count}<br/>
        <b>Command Injection:</b> {cmd_count}<br/>
        <b>Path Traversal:</b> {path_count}<br/>
        <b>File Inclusion:</b> {file_count}<br/>
        <b>Server-Side Request Forgery (SSRF):</b> {ssrf_count}<br/>
        <br/>
        <b>Assessment:</b> {risk_description}
        """
        
        summary_para = Paragraph(risk_summary, self.styles['CustomBody'])
        story.append(summary_para)
        story.append(Spacer(1, 20))
        
        # Key findings
        if total_vulns > 0:
            findings_title = Paragraph("Key Findings", self.styles['CustomSection'])
            story.append(findings_title)
            
            findings_text = f"""
            • {total_vulns} potential security vulnerabilities identified<br/>
            • {sql_count} SQL injection vulnerabilities detected<br/>
            • {xss_count} cross-site scripting vulnerabilities found<br/>
            • {cmd_count} command injection vulnerabilities identified<br/>
            • {path_count} path traversal vulnerabilities detected<br/>
            • {file_count} file inclusion vulnerabilities found<br/>
            • {ssrf_count} server-side request forgery vulnerabilities identified<br/>
            """
            
            findings_para = Paragraph(findings_text, self.styles['CustomAlert'])
            story.append(findings_para)
        else:
            findings_title = Paragraph("Key Findings", self.styles['CustomSection'])
            story.append(findings_title)
            
            findings_text = """
            • No critical vulnerabilities detected<br/>
            • Application shows good security practices<br/>
            • Recommended to maintain current security measures<br/>
            • Regular security assessments still recommended<br/>
            """
            
            findings_para = Paragraph(findings_text, self.styles['CustomSuccess'])
            story.append(findings_para)
        
        return story
    
    def create_detailed_findings(self, results):
        """Create detailed findings section"""
        story = []
        
        title = Paragraph("Detailed Findings", self.styles['CustomSubtitle'])
        story.append(title)
        story.append(Spacer(1, 15))
        
        vulnerabilities = results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            no_findings = Paragraph("No vulnerabilities were detected during this scan. The application appears to be secure against the tested attack vectors.", self.styles['CustomSuccess'])
            story.append(no_findings)
            return story
        
        # Group vulnerabilities by type
        vuln_by_type = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', 'unknown')
            if vuln_type not in vuln_by_type:
                vuln_by_type[vuln_type] = []
            vuln_by_type[vuln_type].append(vuln)
        
        # Create detailed findings for each vulnerability type
        for vuln_type, vulns in vuln_by_type.items():
            section_title = Paragraph(f"{vuln_type.replace('_', ' ').title()} Vulnerabilities", self.styles['CustomSection'])
            story.append(section_title)
            
            for i, vuln in enumerate(vulns, 1):
                vuln_details = f"""
                <b>Vulnerability {i}:</b><br/>
                <b>Type:</b> {vuln.get('type', 'Unknown')}<br/>
                <b>Severity:</b> {vuln.get('severity', 'Unknown')}<br/>
                <b>Confidence:</b> {vuln.get('confidence', 0):.2%}<br/>
                <b>Payload:</b> {vuln.get('payload', 'N/A')}<br/>
                <b>Response Code:</b> {vuln.get('response_code', 'N/A')}<br/>
                <b>Description:</b> {vuln.get('description', 'N/A')}<br/>
                <b>Recommendation:</b> {vuln.get('recommendation', 'N/A')}<br/>
                """
                
                vuln_para = Paragraph(vuln_details, self.styles['CustomAlert'])
                story.append(vuln_para)
                story.append(Spacer(1, 10))
        
        return story
    
    def create_technical_analysis(self, results):
        """Create technical analysis section"""
        story = []
        
        title = Paragraph("Technical Analysis", self.styles['CustomSubtitle'])
        story.append(title)
        story.append(Spacer(1, 15))
        
        # Technology stack
        technologies = results.get('technologies', [])
        if technologies:
            tech_title = Paragraph("Detected Technologies", self.styles['CustomSection'])
            story.append(tech_title)
            
            tech_text = f"""
            The following technologies were detected during the scan:<br/>
            {', '.join(technologies)}<br/>
            """
            
            tech_para = Paragraph(tech_text, self.styles['CustomBody'])
            story.append(tech_para)
            story.append(Spacer(1, 15))
        
        # Form analysis
        forms = results.get('forms', [])
        if forms:
            form_title = Paragraph("Form Analysis", self.styles['CustomSection'])
            story.append(form_title)
            
            form_text = f"""
            <b>Total Forms Found:</b> {len(forms)}<br/>
            """
            
            for i, form in enumerate(forms, 1):
                form_text += f"""
                <b>Form {i}:</b><br/>
                • Action: {form.get('action', 'N/A')}<br/>
                • Method: {form.get('method', 'N/A')}<br/>
                • Input Fields: {len(form.get('inputs', []))}<br/>
                • Vulnerabilities: {len(form.get('vulnerabilities', []))}<br/>
                """
            
            form_para = Paragraph(form_text, self.styles['CustomBody'])
            story.append(form_para)
            story.append(Spacer(1, 15))
        
        # Scan methodology
        methodology_title = Paragraph("Scan Methodology", self.styles['CustomSection'])
        story.append(methodology_title)
        
        methodology_text = """
        This scan utilized the following testing methodologies:<br/>
        • <b>SQL Injection Testing:</b> Comprehensive payload testing including boolean-based, union-based, and time-based techniques<br/>
        • <b>Cross-Site Scripting (XSS):</b> Reflected, stored, and DOM-based XSS testing with various payload vectors<br/>
        • <b>Command Injection:</b> System command execution testing with multiple injection vectors<br/>
        • <b>Path Traversal:</b> Directory traversal testing with various encoding techniques<br/>
        • <b>File Inclusion:</b> Local and remote file inclusion vulnerability testing<br/>
        • <b>Server-Side Request Forgery (SSRF):</b> Internal network and cloud metadata testing<br/>
        • <b>Machine Learning Analysis:</b> AI-powered vulnerability prediction using trained models<br/>
        • <b>Pattern Recognition:</b> Advanced pattern matching for vulnerability detection<br/>
        """
        
        methodology_para = Paragraph(methodology_text, self.styles['CustomBody'])
        story.append(methodology_para)
        
        return story
    
    def create_recommendations(self, results):
        """Create recommendations section"""
        story = []
        
        title = Paragraph("Security Recommendations", self.styles['CustomSubtitle'])
        story.append(title)
        story.append(Spacer(1, 15))
        
        recommendations = results.get('recommendations', [])
        
        if recommendations:
            for i, rec in enumerate(recommendations, 1):
                rec_text = f"<b>{i}.</b> {rec}<br/>"
                rec_para = Paragraph(rec_text, self.styles['CustomBody'])
                story.append(rec_para)
                story.append(Spacer(1, 8))
        else:
            no_recs = Paragraph("No specific recommendations available. General security best practices should be followed.", self.styles['CustomBody'])
            story.append(no_recs)
        
        story.append(Spacer(1, 20))
        
        # Priority recommendations
        priority_title = Paragraph("Priority Actions", self.styles['CustomSection'])
        story.append(priority_title)
        
        priority_text = """
        <b>Immediate Actions (Within 24 hours):</b><br/>
        • Address all HIGH severity vulnerabilities<br/>
        • Implement input validation for all user inputs<br/>
        • Apply security patches and updates<br/>
        <br/>
        <b>Short-term Actions (Within 1 week):</b><br/>
        • Address MEDIUM severity vulnerabilities<br/>
        • Implement security headers<br/>
        • Conduct developer security training<br/>
        <br/>
        <b>Long-term Actions (Within 1 month):</b><br/>
        • Implement comprehensive security monitoring<br/>
        • Establish regular security assessments<br/>
        • Develop security incident response plan<br/>
        """
        
        priority_para = Paragraph(priority_text, self.styles['CustomBody'])
        story.append(priority_para)
        
        return story
    
    def create_appendix(self, results):
        """Create appendix with raw data"""
        story = []
        
        title = Paragraph("Appendix - Raw Scan Data", self.styles['CustomSubtitle'])
        story.append(title)
        story.append(Spacer(1, 15))
        
        # Raw results
        raw_title = Paragraph("Raw Scan Results", self.styles['CustomSection'])
        story.append(raw_title)
        
        raw_data = json.dumps(results, indent=2)
        raw_para = Paragraph(f"<pre>{raw_data}</pre>", self.styles['CustomBody'])
        story.append(raw_para)
        
        return story

if __name__ == '__main__':
    # Test the PDF generator
    generator = PDFReportGenerator()
    
    # Sample scan results
    sample_results = {
        'total_vulnerabilities': 10,
        'sql_injection_count': 3,
        'xss_count': 2,
        'command_injection_count': 1,
        'path_traversal_count': 1,
        'file_inclusion_count': 1,
        'ssrf_count': 1,
        'vulnerabilities': [
            {'type': 'SQL Injection', 'severity': 'High', 'confidence': 0.95, 'payload': "' OR 1=1--", 'response_code': 200, 'description': 'Potential SQL injection vulnerability', 'recommendation': 'Use parameterized queries'},
            {'type': 'XSS', 'severity': 'Medium', 'confidence': 0.85, 'payload': "<script>alert('XSS')</script>", 'response_code': 200, 'description': 'Reflected XSS vulnerability', 'recommendation': 'Implement input validation'},
            {'type': 'Command Injection', 'severity': 'Low', 'confidence': 0.7, 'payload': "id=1; cat /etc/passwd", 'response_code': 200, 'description': 'Potential command injection', 'recommendation': 'Use safe APIs'},
            {'type': 'Path Traversal', 'severity': 'High', 'confidence': 0.98, 'payload': "../../../../../etc/passwd", 'response_code': 200, 'description': 'Directory traversal vulnerability', 'recommendation': 'Implement input validation'},
            {'type': 'File Inclusion', 'severity': 'Medium', 'confidence': 0.8, 'payload': "file:///etc/passwd", 'response_code': 200, 'description': 'Local file inclusion', 'recommendation': 'Disable file inclusion'},
            {'type': 'SSRF', 'severity': 'Critical', 'confidence': 1.0, 'payload': "http://localhost:8080/api/data?url=http://evil.com/flag", 'response_code': 200, 'description': 'Server-Side Request Forgery', 'recommendation': 'Implement strict URL validation'},
            {'type': 'SQL Injection', 'severity': 'High', 'confidence': 0.92, 'payload': "' OR 1=1--", 'response_code': 200, 'description': 'Another SQL injection', 'recommendation': 'Use parameterized queries'},
            {'type': 'XSS', 'severity': 'Medium', 'confidence': 0.88, 'payload': "<script>alert('XSS2')</script>", 'response_code': 200, 'description': 'Stored XSS', 'recommendation': 'Implement input validation'},
            {'type': 'Command Injection', 'severity': 'Low', 'confidence': 0.65, 'payload': "id=1; echo 'test'", 'response_code': 200, 'description': 'Another command injection', 'recommendation': 'Use safe APIs'},
            {'type': 'Path Traversal', 'severity': 'High', 'confidence': 0.99, 'payload': "../../../../../etc/shadow", 'response_code': 200, 'description': 'Another path traversal', 'recommendation': 'Implement input validation'}
        ],
        'technologies': ['Apache/2.4.41', 'PHP 7.4.24', 'MySQL 5.7.30', 'Linux 5.10.0'],
        'forms': [
            {'action': '/login', 'method': 'POST', 'inputs': [{'name': 'username', 'type': 'text'}, {'name': 'password', 'type': 'password'}], 'vulnerabilities': [{'type': 'XSS', 'severity': 'Medium', 'confidence': 0.8, 'payload': "<script>alert('XSS on form')</script>"}]},
            {'action': '/search', 'method': 'GET', 'inputs': [{'name': 'q', 'type': 'text'}], 'vulnerabilities': []},
            {'action': '/upload', 'method': 'POST', 'inputs': [{'name': 'file', 'type': 'file'}], 'vulnerabilities': [{'type': 'File Inclusion', 'severity': 'Medium', 'confidence': 0.8, 'payload': "file:///etc/passwd"}]}
        ],
        'recommendations': [
            'Update PHP to 7.4.25 for security fixes.',
            'Implement CSRF protection for all forms.',
            'Enable HSTS header for HTTPS.',
            'Regularly scan for new vulnerabilities.',
            'Ensure proper error logging and monitoring.'
        ]
    }
    
    filename = generator.generate_report(sample_results, 'https://example.com', 'SCAN-20231027-001')
    print(f"Report generated: {filename}") 