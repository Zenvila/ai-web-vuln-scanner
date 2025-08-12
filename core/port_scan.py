#!/usr/bin/env python3
"""
Port Scanner Module for Web Vulnerability Scanner
"""

import socket
import threading
import time
from urllib.parse import urlparse
import logging
import json

class PortScanner:
    def __init__(self):
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAP SSL',
            995: 'POP3 SSL',
            1433: 'MSSQL',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            6379: 'Redis',
            8080: 'HTTP Proxy',
            8443: 'HTTPS Alt',
            9000: 'Web Alternative'
        }
        
        self.open_ports = []
        self.scan_results = {}
    
    def scan_ports(self, target_url):
        """Main port scanning function"""
        try:
            # Parse URL to get hostname
            parsed_url = urlparse(target_url)
            hostname = parsed_url.hostname
            
            if not hostname:
                hostname = target_url.replace('http://', '').replace('https://', '').split('/')[0]
            
            logging.info(f"Starting port scan for {hostname}")
            
            # Get IP address
            try:
                ip_address = socket.gethostbyname(hostname)
            except socket.gaierror:
                logging.error(f"Could not resolve hostname: {hostname}")
                return {'error': f'Could not resolve hostname: {hostname}'}
            
            self.scan_results = {
                'target_host': hostname,
                'ip_address': ip_address,
                'open_ports': [],
                'scan_summary': {},
                'scan_time': 0
            }
            
            start_time = time.time()
            
            # Create threads for concurrent scanning
            threads = []
            for port in self.common_ports.keys():
                thread = threading.Thread(target=self.scan_port, args=(ip_address, port))
                threads.append(thread)
                thread.start()
            
            # Wait for all threads to complete
            for thread in threads:
                thread.join()
            
            scan_time = time.time() - start_time
            
            # Sort results by port number
            self.scan_results['open_ports'] = sorted(self.open_ports, key=lambda x: x['port'])
            self.scan_results['scan_time'] = scan_time
            self.scan_results['scan_summary'] = {
                'total_ports_scanned': len(self.common_ports),
                'open_ports_found': len(self.open_ports),
                'scan_duration': f"{scan_time:.2f}s",
                'ports_by_service': self.group_ports_by_service()
            }
            
            logging.info(f"Port scan completed for {hostname}: {len(self.open_ports)} open ports found")
            
            return self.scan_results
            
        except Exception as e:
            logging.error(f"Error during port scan: {e}")
            return {'error': str(e)}
    
    def scan_port(self, ip_address, port):
        """Scan individual port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)  # 2 second timeout
            
            result = sock.connect_ex((ip_address, port))
            
            if result == 0:
                service_name = self.common_ports.get(port, 'Unknown')
                port_info = {
                    'port': port,
                    'service': service_name,
                    'state': 'open',
                    'banner': self.get_banner(sock)
                }
                self.open_ports.append(port_info)
                logging.info(f"Open port found: {port} ({service_name})")
            
            sock.close()
            
        except Exception as e:
            logging.debug(f"Error scanning port {port}: {e}")
    
    def get_banner(self, sock):
        """Attempt to get service banner"""
        try:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            return banner.strip()
        except:
            return "No banner"
    
    def group_ports_by_service(self):
        """Group open ports by service type"""
        service_groups = {}
        
        for port_info in self.open_ports:
            service = port_info['service']
            if service not in service_groups:
                service_groups[service] = []
            service_groups[service].append(port_info['port'])
        
        return service_groups
    
    def scan_custom_ports(self, target_url, custom_ports):
        """Scan custom port list"""
        try:
            parsed_url = urlparse(target_url)
            hostname = parsed_url.hostname
            
            if not hostname:
                hostname = target_url.replace('http://', '').replace('https://', '').split('/')[0]
            
            ip_address = socket.gethostbyname(hostname)
            
            results = {
                'target_host': hostname,
                'ip_address': ip_address,
                'custom_ports': custom_ports,
                'open_ports': [],
                'scan_time': 0
            }
            
            start_time = time.time()
            
            for port in custom_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    
                    result = sock.connect_ex((ip_address, port))
                    
                    if result == 0:
                        port_info = {
                            'port': port,
                            'service': 'Custom',
                            'state': 'open',
                            'banner': self.get_banner(sock)
                        }
                        results['open_ports'].append(port_info)
                    
                    sock.close()
                    
                except Exception as e:
                    logging.debug(f"Error scanning custom port {port}: {e}")
            
            results['scan_time'] = time.time() - start_time
            results['scan_summary'] = {
                'total_ports_scanned': len(custom_ports),
                'open_ports_found': len(results['open_ports'])
            }
            
            return results
            
        except Exception as e:
            logging.error(f"Error during custom port scan: {e}")
            return {'error': str(e)}
    
    def get_vulnerability_assessment(self, open_ports):
        """Assess potential vulnerabilities based on open ports"""
        vulnerabilities = []
        
        for port_info in open_ports:
            port = port_info['port']
            service = port_info['service']
            
            # Common vulnerable services
            if port == 21 and service == 'FTP':
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'risk': 'Medium',
                    'description': 'FTP service detected - consider using SFTP for secure file transfer',
                    'recommendation': 'Disable FTP or use SFTP/FTPS'
                })
            
            elif port == 23 and service == 'Telnet':
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'risk': 'High',
                    'description': 'Telnet service detected - transmits data in plain text',
                    'recommendation': 'Disable Telnet and use SSH instead'
                })
            
            elif port == 22 and service == 'SSH':
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'risk': 'Low',
                    'description': 'SSH service detected - ensure strong authentication is configured',
                    'recommendation': 'Use key-based authentication and disable root login'
                })
            
            elif port == 3306 and service == 'MySQL':
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'risk': 'Medium',
                    'description': 'MySQL database service detected - ensure proper access controls',
                    'recommendation': 'Restrict database access to specific IPs and use strong passwords'
                })
            
            elif port == 1433 and service == 'MSSQL':
                vulnerabilities.append({
                    'port': port,
                    'service': service,
                    'risk': 'Medium',
                    'description': 'MSSQL database service detected - ensure proper access controls',
                    'recommendation': 'Restrict database access and use Windows Authentication when possible'
                })
        
        return vulnerabilities

if __name__ == '__main__':
    # Test the port scanner
    scanner = PortScanner()
    results = scanner.scan_ports('https://example.com')
    print(json.dumps(results, indent=2)) 