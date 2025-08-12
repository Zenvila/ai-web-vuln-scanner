#!/usr/bin/env python3
"""
AI-Powered Web Vulnerability Scanner
Flask Backend with Cyberpunk UI
"""

import os
import json
import logging
import sys
import threading
import time
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS

# Add the project root directory to Python path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

# Now import the core modules
try:
    from core.scan_and_predict import VulnerabilityScanner
    from core.port_scan import PortScanner
    from core.brute_force import BruteForceTester
    from core.llm_analysis import LLMAnalyzer
    from core.nlp_patterns import NLPPatternExtractor
    from core.pdf_report import PDFReportGenerator
except ImportError as e:
    print(f"❌ Error importing core modules: {e}")
    print(f"📁 Current working directory: {os.getcwd()}")
    print(f"📁 Project root: {project_root}")
    print(f"📁 Python path: {sys.path}")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/scan_logs.json'),
        logging.StreamHandler()
    ]
)

app = Flask(__name__)
CORS(app)

# Global scan state
active_scans = {}

# Initialize components
try:
    scanner = VulnerabilityScanner()
    port_scanner = PortScanner()
    brute_scanner = BruteForceTester()
    llm_analyzer = LLMAnalyzer()
    nlp_extractor = NLPPatternExtractor()
    pdf_generator = PDFReportGenerator()
    print("✅ All scanner components initialized successfully")
except Exception as e:
    print(f"❌ Error initializing scanner components: {e}")
    sys.exit(1)

def run_scan_thread(scan_id, target_url):
    """Run the full vulnerability scan in a separate thread"""
    try:
        logging.info(f"🚀 Starting comprehensive scan for: {target_url}")
        
        # Initialize scan results
        results = {
            'target_url': target_url,
            'start_time': datetime.now().isoformat(),
            'scan_id': scan_id,
            'status': 'running',
            'progress': 0,
            'results': {},
            'logs': []
        }
        
        def update_progress(progress, message):
            results['progress'] = progress
            results['logs'].append({
                'timestamp': datetime.now().isoformat(),
                'message': message,
                'progress': progress
            })
            active_scans[scan_id] = results.copy()
            logging.info(f"📊 Progress {progress}%: {message}")
        
        # Step 1: Port Scan (10%)
        update_progress(10, "🔍 Starting port scan...")
        try:
            port_results = port_scanner.scan_ports(target_url)
            results['results']['port_scan'] = port_results
            update_progress(20, f"✅ Port scan completed. Found {len(port_results.get('open_ports', []))} open ports")
        except Exception as e:
            logging.error(f"❌ Port scan error: {e}")
            results['results']['port_scan'] = {'error': str(e)}
        
        # Step 2: Vulnerability Scanner (40%)
        update_progress(30, "🤖 Starting AI-powered vulnerability analysis...")
        try:
            vuln_results = scanner.scan_target(target_url)
            results['results']['vulnerability_scan'] = vuln_results
            vuln_count = len(vuln_results.get('vulnerabilities', []))
            update_progress(50, f"✅ Vulnerability scan completed. Found {vuln_count} potential vulnerabilities")
        except Exception as e:
            logging.error(f"❌ Vulnerability scan error: {e}")
            results['results']['vulnerability_scan'] = {'error': str(e)}
        
        # Step 3: Brute Force Testing (60%)
        update_progress(60, "🔐 Starting brute force testing...")
        try:
            brute_results = brute_scanner.run_brute_force_scan(target_url)
            results['results']['brute_force'] = brute_results
            update_progress(70, f"✅ Brute force testing completed. Tested {brute_results.get('attempts', 0)} combinations")
        except Exception as e:
            logging.error(f"❌ Brute force error: {e}")
            results['results']['brute_force'] = {'error': str(e)}
        
        # Step 4: NLP Pattern Analysis (80%)
        update_progress(75, "🧠 Starting NLP pattern analysis...")
        try:
            nlp_results = nlp_extractor.extract_patterns(results['results'])
            results['results']['nlp_analysis'] = nlp_results
            update_progress(85, "✅ NLP pattern analysis completed")
        except Exception as e:
            logging.error(f"❌ NLP analysis error: {e}")
            results['results']['nlp_analysis'] = {'error': str(e)}
        
        # Step 5: LLM Analysis (90%)
        update_progress(87, "🤖 Starting AI analysis and recommendations...")
        try:
            llm_results = llm_analyzer.analyze_results(results['results'])
            results['results']['llm_analysis'] = llm_results
            update_progress(95, "✅ AI analysis completed")
        except Exception as e:
            logging.error(f"❌ LLM analysis error: {e}")
            results['results']['llm_analysis'] = {'error': str(e)}
        
        # Step 6: Generate Report (100%)
        update_progress(98, "📝 Generating comprehensive PDF report...")
        try:
            pdf_path = pdf_generator.generate_report(results['results'], target_url, scan_id)
            results['results']['pdf_report'] = pdf_path
            update_progress(100, "✅ PDF report generated successfully")
        except Exception as e:
            logging.error(f"❌ PDF generation error: {e}")
            results['results']['pdf_report'] = {'error': str(e)}
        
        # Finalize scan
        results['status'] = 'completed'
        results['end_time'] = datetime.now().isoformat()
        results['duration'] = (datetime.now() - datetime.fromisoformat(results['start_time'])).total_seconds()
        
        active_scans[scan_id] = results
        logging.info(f"🎉 Scan {scan_id} completed successfully!")
        
        # Update README with results
        update_readme(results, target_url)
        
    except Exception as e:
        logging.error(f"❌ Critical scan error: {e}")
        results['status'] = 'error'
        results['error'] = str(e)
        results['end_time'] = datetime.now().isoformat()
        active_scans[scan_id] = results

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def start_scan():
    """Start vulnerability scan"""
    try:
        data = request.get_json()
        target_url = data.get('url')
        
        if not target_url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Validate URL format
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        # Generate scan ID
        scan_id = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        logging.info(f"🚀 Starting scan for: {target_url}")
        
        # Initialize scan state
        active_scans[scan_id] = {
            'target_url': target_url,
            'start_time': datetime.now().isoformat(),
            'scan_id': scan_id,
            'status': 'running',
            'progress': 0,
            'results': {},
            'logs': []
        }
        
        # Start scan in background thread
        scan_thread = threading.Thread(
            target=run_scan_thread,
            args=(scan_id, target_url),
            daemon=True
        )
        scan_thread.start()
        
        return jsonify({
            'status': 'success',
            'message': 'Scan started successfully',
            'scan_id': scan_id
        })
        
    except Exception as e:
        logging.error(f"Error starting scan: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/scan/status/<scan_id>')
def get_scan_status(scan_id):
    """Get current scan status and results"""
    try:
        if scan_id not in active_scans:
            return jsonify({'status': 'not_found', 'error': 'Scan not found'})
        
        scan_data = active_scans[scan_id]
        return jsonify(scan_data)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/scan/logs/<scan_id>')
def get_scan_logs(scan_id):
    """Get detailed scan logs"""
    try:
        if scan_id not in active_scans:
            return jsonify({'error': 'Scan not found'}), 404
        
        scan_data = active_scans[scan_id]
        return jsonify({
            'logs': scan_data.get('logs', []),
            'progress': scan_data.get('progress', 0),
            'status': scan_data.get('status', 'unknown')
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/scan/cancel/<scan_id>')
def cancel_scan(scan_id):
    """Cancel an active scan"""
    try:
        if scan_id not in active_scans:
            return jsonify({'error': 'Scan not found'}), 404
        
        scan_data = active_scans[scan_id]
        if scan_data['status'] == 'running':
            scan_data['status'] = 'cancelled'
            scan_data['end_time'] = datetime.now().isoformat()
            active_scans[scan_id] = scan_data
            logging.info(f"Scan {scan_id} cancelled by user")
            return jsonify({'status': 'cancelled'})
        else:
            return jsonify({'error': 'Scan is not running'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/report/<scan_id>')
def download_report(scan_id):
    """Download the generated PDF report"""
    try:
        if scan_id not in active_scans:
            return jsonify({'error': 'Scan not found'}), 404
        
        scan_data = active_scans[scan_id]
        pdf_path = scan_data.get('results', {}).get('pdf_report', '')
        
        if isinstance(pdf_path, dict) and 'error' in pdf_path:
            return jsonify({'error': 'PDF report generation failed'}), 500
        
        if os.path.exists(pdf_path):
            return send_file(pdf_path, as_attachment=True, download_name=f'vulnerability_report_{scan_id}.pdf')
        else:
            return jsonify({'error': 'Report file not found'}), 404
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/scans/list')
def list_scans():
    """List all scans"""
    try:
        scans = []
        for scan_id, scan_data in active_scans.items():
            scans.append({
                'scan_id': scan_id,
                'target_url': scan_data.get('target_url'),
                'status': scan_data.get('status'),
                'progress': scan_data.get('progress', 0),
                'start_time': scan_data.get('start_time'),
                'end_time': scan_data.get('end_time'),
                'duration': scan_data.get('duration')
            })
        
        return jsonify({'scans': scans})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/stats')
def get_stats():
    """Get scanner statistics"""
    try:
        total_scans = len(active_scans)
        completed_scans = len([s for s in active_scans.values() if s.get('status') == 'completed'])
        running_scans = len([s for s in active_scans.values() if s.get('status') == 'running'])
        error_scans = len([s for s in active_scans.values() if s.get('status') == 'error'])
        
        total_vulnerabilities = 0
        total_ports = 0
        
        for scan_data in active_scans.values():
            if scan_data.get('status') == 'completed':
                vuln_scan = scan_data.get('results', {}).get('vulnerability_scan', {})
                port_scan = scan_data.get('results', {}).get('port_scan', {})
                
                total_vulnerabilities += len(vuln_scan.get('vulnerabilities', []))
                total_ports += len(port_scan.get('open_ports', []))
        
        return jsonify({
            'total_scans': total_scans,
            'completed_scans': completed_scans,
            'running_scans': running_scans,
            'error_scans': error_scans,
            'total_vulnerabilities_found': total_vulnerabilities,
            'total_ports_scanned': total_ports,
            'success_rate': (completed_scans / total_scans * 100) if total_scans > 0 else 0
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def update_readme(results, target_url):
    """Update README.md with scan results"""
    try:
        vuln_count = len(results.get('results', {}).get('vulnerability_scan', {}).get('vulnerabilities', []))
        port_count = len(results.get('results', {}).get('port_scan', {}).get('open_ports', []))
        
        readme_content = f"""# AI-Powered Web Vulnerability Scanner

## Latest Scan Results - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

### Target URL
{target_url}

### Scan Summary
- **Scan ID**: {results.get('scan_id', 'N/A')}
- **Status**: {results.get('status', 'Unknown')}
- **Duration**: {results.get('duration', 0):.2f} seconds
- **Total Vulnerabilities Found**: {vuln_count}
- **Open Ports Detected**: {port_count}
- **Brute Force Attempts**: {results.get('results', {}).get('brute_force', {}).get('attempts', 0)}

### AI Analysis
{results.get('results', {}).get('llm_analysis', {}).get('summary', 'No LLM analysis available')}

### NLP Patterns Found
{results.get('results', {}).get('nlp_analysis', {}).get('patterns', [])}

### Confidence Scores
{results.get('results', {}).get('vulnerability_scan', {}).get('confidence_scores', {})}

### Remediation Suggestions
{results.get('results', {}).get('llm_analysis', {}).get('remediation', 'No suggestions available')}

### Scan Logs
{chr(10).join([f"- {log['timestamp']}: {log['message']}" for log in results.get('logs', [])])}

---
*Generated by AI-Powered Web Vulnerability Scanner*
"""
        
        with open('README.md', 'w') as f:
            f.write(readme_content)
            
    except Exception as e:
        logging.error(f"Error updating README: {str(e)}")

if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('logs', exist_ok=True)
    os.makedirs('reports', exist_ok=True)
    os.makedirs('models', exist_ok=True)
    
    print("🚀 AI-Powered Web Vulnerability Scanner Starting...")
    print("📍 Dashboard: http://localhost:5000")
    print("🔒 Cyberpunk UI Ready!")
    print("📊 Industry-grade features enabled:")
    print("   • Real-time scan execution")
    print("   • Multi-threaded scanning")
    print("   • Comprehensive error handling")
    print("   • Detailed logging and reporting")
    print("   • AI-powered analysis")
    print("   • PDF report generation")
    
    app.run(debug=True, host='0.0.0.0', port=5000) 