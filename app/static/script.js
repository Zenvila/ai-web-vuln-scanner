// AI-Powered Web Vulnerability Scanner - Frontend JavaScript

class VulnerabilityScannerUI {
    constructor() {
        this.currentScanId = null;
        this.statusInterval = null;
        this.terminalOutput = document.getElementById('terminalOutput');
        this.progressContainer = document.getElementById('progressContainer');
        this.progressFill = document.getElementById('progressFill');
        this.progressText = document.getElementById('progressText');
        this.resultsContainer = document.getElementById('resultsContainer');
        this.resultsGrid = document.getElementById('resultsGrid');
        this.scanBtn = document.getElementById('scanBtn');
        this.cancelBtn = document.getElementById('cancelBtn');
        this.targetUrlInput = document.getElementById('targetUrl');
        this.statsContainer = document.getElementById('statsContainer');
        
        this.initMatrixBackground();
        this.addTerminalLine('🚀 AI-Powered Web Vulnerability Scanner initialized...', 'info');
        this.addTerminalLine('📍 Ready to scan target URLs', 'success');
        this.loadStats();
    }
    
    initMatrixBackground() {
        const matrixBg = document.getElementById('matrixBg');
        const chars = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン';
        
        setInterval(() => {
            const char = document.createElement('div');
            char.className = 'matrix-char';
            char.textContent = chars[Math.floor(Math.random() * chars.length)];
            char.style.left = Math.random() * 100 + '%';
            char.style.animationDuration = (Math.random() * 3 + 2) + 's';
            matrixBg.appendChild(char);
            
            setTimeout(() => {
                char.remove();
            }, 5000);
        }, 100);
    }
    
    addTerminalLine(message, type = 'info') {
        const line = document.createElement('div');
        line.className = 'terminal-line';
        
        const timestamp = new Date().toLocaleTimeString();
        let color = '#00ff41';
        
        switch(type) {
            case 'error':
                color = '#ff0040';
                break;
            case 'warning':
                color = '#ffaa00';
                break;
            case 'success':
                color = '#00ff41';
                break;
            case 'info':
                color = '#00d4ff';
                break;
        }
        
        line.innerHTML = `<span style="color: #666;">[${timestamp}]</span> <span style="color: ${color};">${message}</span>`;
        this.terminalOutput.appendChild(line);
        this.terminalOutput.scrollTop = this.terminalOutput.scrollHeight;
    }
    
    async loadStats() {
        try {
            const response = await fetch('/stats');
            const stats = await response.json();
            
            if (this.statsContainer) {
                this.statsContainer.innerHTML = `
                    <div class="stat-card">
                        <h3>📊 Scanner Statistics</h3>
                        <div class="stat-grid">
                            <div class="stat-item">
                                <span class="stat-number">${stats.total_scans || 0}</span>
                                <span class="stat-label">Total Scans</span>
                            </div>
                            <div class="stat-item">
                                <span class="stat-number">${stats.completed_scans || 0}</span>
                                <span class="stat-label">Completed</span>
                            </div>
                            <div class="stat-item">
                                <span class="stat-number">${stats.total_vulnerabilities_found || 0}</span>
                                <span class="stat-label">Vulnerabilities Found</span>
                            </div>
                            <div class="stat-item">
                                <span class="stat-number">${stats.success_rate?.toFixed(1) || 0}%</span>
                                <span class="stat-label">Success Rate</span>
                            </div>
                        </div>
                    </div>
                `;
            }
        } catch (error) {
            console.error('Error loading stats:', error);
        }
    }
    
    async startScan() {
        const targetUrl = this.targetUrlInput.value.trim();
        
        if (!targetUrl) {
            this.addTerminalLine('❌ Error: Please enter a target URL', 'error');
            return;
        }
        
        this.scanBtn.disabled = true;
        this.scanBtn.textContent = '🔄 SCANNING...';
        this.cancelBtn.style.display = 'block';
        this.progressContainer.style.display = 'block';
        this.resultsContainer.style.display = 'none';
        
        this.addTerminalLine(`🎯 Starting comprehensive scan for: ${targetUrl}`, 'info');
        
        try {
            // Start the scan
            const response = await fetch('/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ url: targetUrl })
            });
            
            const data = await response.json();
            
            if (data.status === 'success') {
                this.currentScanId = data.scan_id;
                this.addTerminalLine(`✅ Scan initiated with ID: ${this.currentScanId}`, 'success');
                this.addTerminalLine('🔄 Starting real-time monitoring...', 'info');
                this.startStatusPolling();
            } else {
                throw new Error(data.error || 'Failed to start scan');
            }
            
        } catch (error) {
            this.addTerminalLine(`❌ Error starting scan: ${error.message}`, 'error');
            this.resetUI();
        }
    }
    
    async cancelScan() {
        if (!this.currentScanId) {
            this.addTerminalLine('❌ No active scan to cancel', 'error');
            return;
        }
        
        try {
            const response = await fetch(`/scan/cancel/${this.currentScanId}`);
            const data = await response.json();
            
            if (data.status === 'cancelled') {
                this.addTerminalLine('⏹️ Scan cancelled by user', 'warning');
                this.stopStatusPolling();
                this.resetUI();
            } else {
                throw new Error(data.error || 'Failed to cancel scan');
            }
        } catch (error) {
            this.addTerminalLine(`❌ Error cancelling scan: ${error.message}`, 'error');
        }
    }
    
    startStatusPolling() {
        this.statusInterval = setInterval(async () => {
            try {
                const response = await fetch(`/scan/status/${this.currentScanId}`);
                const data = await response.json();
                
                if (data.status === 'running') {
                    this.updateProgress(data.progress);
                    
                    // Show detailed logs
                    if (data.logs && data.logs.length > 0) {
                        const latestLog = data.logs[data.logs.length - 1];
                        this.addTerminalLine(`📊 ${latestLog.message} (${data.progress}%)`, 'info');
                    }
                    
                    if (data.progress >= 100) {
                        this.addTerminalLine('🎉 Scan completed!', 'success');
                        this.displayResults(data.results);
                        this.stopStatusPolling();
                        this.resetUI();
                        this.loadStats(); // Refresh stats
                    }
                } else if (data.status === 'completed') {
                    this.addTerminalLine('🎉 Scan completed successfully!', 'success');
                    this.displayResults(data.results);
                    this.stopStatusPolling();
                    this.resetUI();
                    this.loadStats(); // Refresh stats
                } else if (data.status === 'error') {
                    this.addTerminalLine(`❌ Scan failed: ${data.error}`, 'error');
                    this.stopStatusPolling();
                    this.resetUI();
                } else if (data.status === 'cancelled') {
                    this.addTerminalLine('⏹️ Scan was cancelled', 'warning');
                    this.stopStatusPolling();
                    this.resetUI();
                }
                
            } catch (error) {
                this.addTerminalLine(`❌ Error checking status: ${error.message}`, 'error');
            }
        }, 2000);
    }
    
    stopStatusPolling() {
        if (this.statusInterval) {
            clearInterval(this.statusInterval);
            this.statusInterval = null;
        }
    }
    
    updateProgress(progress) {
        this.progressFill.style.width = progress + '%';
        
        let statusText = 'Initializing...';
        let statusIcon = '⚡';
        
        if (progress >= 10 && progress < 30) {
            statusText = '🔍 Port scanning...';
            statusIcon = '🔍';
        } else if (progress >= 30 && progress < 50) {
            statusText = '🤖 AI vulnerability analysis...';
            statusIcon = '🤖';
        } else if (progress >= 50 && progress < 70) {
            statusText = '🔐 Brute force testing...';
            statusIcon = '🔐';
        } else if (progress >= 70 && progress < 85) {
            statusText = '🧠 NLP pattern analysis...';
            statusIcon = '🧠';
        } else if (progress >= 85 && progress < 95) {
            statusText = '🤖 AI analysis and recommendations...';
            statusIcon = '🤖';
        } else if (progress >= 95 && progress < 100) {
            statusText = '📝 Generating comprehensive report...';
            statusIcon = '📝';
        } else if (progress >= 100) {
            statusText = '✅ Scan completed!';
            statusIcon = '✅';
        }
        
        this.progressText.innerHTML = `${statusIcon} ${statusText}`;
    }
    
    displayResults(results) {
        this.resultsContainer.style.display = 'block';
        this.resultsGrid.innerHTML = '';
        
        // Port Scan Results
        if (results.port_scan) {
            this.createResultCard('Port Scan', results.port_scan, '🔌');
        }
        
        // Vulnerability Scan Results
        if (results.vulnerability_scan) {
            this.createResultCard('Vulnerability Analysis', results.vulnerability_scan, '🛡️');
        }
        
        // Brute Force Results
        if (results.brute_force) {
            this.createResultCard('Brute Force Testing', results.brute_force, '🔐');
        }
        
        // NLP Analysis Results
        if (results.nlp_analysis) {
            this.createResultCard('NLP Pattern Analysis', results.nlp_analysis, '🧠');
        }
        
        // LLM Analysis Results
        if (results.llm_analysis) {
            this.createResultCard('AI Analysis', results.llm_analysis, '🤖');
        }
        
        // Add download report button
        this.addDownloadButton();
        
        this.addTerminalLine('📊 Results displayed in dashboard', 'success');
    }
    
    addDownloadButton() {
        const downloadBtn = document.createElement('button');
        downloadBtn.className = 'download-btn';
        downloadBtn.innerHTML = '📄 Download PDF Report';
        downloadBtn.onclick = () => this.downloadReport();
        this.resultsContainer.appendChild(downloadBtn);
    }
    
    async downloadReport() {
        if (!this.currentScanId) {
            this.addTerminalLine('❌ No report available for download', 'error');
            return;
        }
        
        try {
            this.addTerminalLine('📄 Downloading PDF report...', 'info');
            window.open(`/report/${this.currentScanId}`, '_blank');
            this.addTerminalLine('✅ Report download initiated', 'success');
        } catch (error) {
            this.addTerminalLine(`❌ Error downloading report: ${error.message}`, 'error');
        }
    }
    
    createResultCard(title, data, icon) {
        const card = document.createElement('div');
        card.className = 'result-card';
        
        let content = `<h3>${icon} ${title}</h3>`;
        
        if (typeof data === 'object') {
            for (const [key, value] of Object.entries(data)) {
                if (key === 'error') {
                    content += `<div class="result-item error"><strong>Error:</strong> ${value}</div>`;
                } else if (Array.isArray(value)) {
                    content += `<div class="result-item"><strong>${key}:</strong> ${value.length} items</div>`;
                    value.forEach(item => {
                        content += `<div class="result-item" style="margin-left: 20px;">• ${item}</div>`;
                    });
                } else if (typeof value === 'object') {
                    content += `<div class="result-item"><strong>${key}:</strong></div>`;
                    for (const [subKey, subValue] of Object.entries(value)) {
                        content += `<div class="result-item" style="margin-left: 20px;">• ${subKey}: ${subValue}</div>`;
                    }
                } else {
                    content += `<div class="result-item"><strong>${key}:</strong> ${value}</div>`;
                }
            }
        } else {
            content += `<div class="result-item">${data}</div>`;
        }
        
        card.innerHTML = content;
        this.resultsGrid.appendChild(card);
    }
    
    resetUI() {
        this.scanBtn.disabled = false;
        this.scanBtn.textContent = '🚀 START VULNERABILITY SCAN';
        this.cancelBtn.style.display = 'none';
        this.progressContainer.style.display = 'none';
        this.progressFill.style.width = '0%';
        this.currentScanId = null;
    }
}

// Initialize the UI when the page loads
document.addEventListener('DOMContentLoaded', () => {
    window.scannerUI = new VulnerabilityScannerUI();
});

// Global function for the scan button
function startScan() {
    if (window.scannerUI) {
        window.scannerUI.startScan();
    }
}

// Global function for cancelling scan
function cancelScan() {
    if (window.scannerUI) {
        window.scannerUI.cancelScan();
    }
}

// Add some cool effects
document.addEventListener('keypress', (e) => {
    if (e.key === 'Enter' && document.activeElement === document.getElementById('targetUrl')) {
        startScan();
    }
});

// Add typing effect to terminal
function typeWriter(element, text, speed = 50) {
    let i = 0;
    element.innerHTML = '';
    
    function type() {
        if (i < text.length) {
            element.innerHTML += text.charAt(i);
            i++;
            setTimeout(type, speed);
        }
    }
    type();
} 