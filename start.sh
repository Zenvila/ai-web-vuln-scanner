#!/bin/bash

# AI-Powered Web Vulnerability Scanner Startup Script

echo "🚀 AI-Powered Web Vulnerability Scanner"
echo "======================================"
echo ""

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Error: Python 3 is required but not installed."
    echo "Please install Python 3.8 or higher."
    exit 1
fi

# Check Python version
python_version=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
required_version="3.8"

if [ "$(printf '%s\n' "$required_version" "$python_version" | sort -V | head -n1)" != "$required_version" ]; then
    echo "❌ Error: Python 3.8 or higher is required. Current version: $python_version"
    exit 1
fi

echo "✅ Python version: $python_version"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
echo "⬆️  Upgrading pip..."
pip install --upgrade pip

# Install dependencies
echo "📚 Installing dependencies..."
pip install -r requirements.txt

# Create necessary directories
echo "📁 Creating directories..."
mkdir -p logs
mkdir -p reports
mkdir -p models
mkdir -p data

# Create sample data files if they don't exist
if [ ! -f "data/creds.txt" ]; then
    echo "📝 Creating sample credentials file..."
    cat > data/creds.txt << EOF
# Sample credentials for testing
# Format: username:password
admin:admin
admin:password
admin:123456
user:user
test:test
guest:guest
demo:demo
EOF
fi

if [ ! -f "data/extended_test_payloads.csv" ]; then
    echo "📝 Creating sample payloads file..."
    cat > data/extended_test_payloads.csv << EOF
payload,type,description
"' OR '1'='1",sql_injection,Basic SQL injection
"' OR 1=1--",sql_injection,SQL injection with comment
"'; DROP TABLE users--",sql_injection,Destructive SQL injection
"<script>alert('XSS')</script>",xss,Basic XSS
"javascript:alert('XSS')",xss,JavaScript XSS
"'; EXEC xp_cmdshell('dir')--",sql_injection,Command injection
"' UNION SELECT NULL--",sql_injection,Union-based SQL injection
"'; WAITFOR DELAY '00:00:05'--",sql_injection,Time-based SQL injection
EOF
fi

# Check if models directory has required files
if [ ! -f "models/vuln_rf_model.pkl" ]; then
    echo "🤖 Initializing ML model..."
    python3 -c "
import sys
sys.path.insert(0, '.')
from core.scan_and_predict import VulnerabilityScanner
scanner = VulnerabilityScanner()
print('✅ ML model initialized')
"
fi

# Set environment variables
export FLASK_ENV=development
export FLASK_DEBUG=1
export PYTHONPATH="${PYTHONPATH}:$(pwd)"

# Display startup information
echo ""
echo "🎯 Scanner Configuration:"
echo "   • Target URL: Enter in web interface"
echo "   • Port: 5000"
echo "   • Interface: http://localhost:5000"
echo ""

# Check if port 5000 is available
if lsof -Pi :5000 -sTCP:LISTEN -t >/dev/null ; then
    echo "⚠️  Warning: Port 5000 is already in use."
    echo "   The scanner will try to use the next available port."
fi

echo "🚀 Starting AI-Powered Web Vulnerability Scanner..."
echo "📍 Dashboard: http://localhost:5000"
echo "🔒 Cyberpunk UI Ready!"
echo ""
echo "Press Ctrl+C to stop the scanner"
echo ""

# Start the Flask application from the project root directory
cd "$(dirname "$0")"
python3 app/app.py 