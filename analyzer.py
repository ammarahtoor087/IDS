#!/usr/bin/env python3
"""
THREAT ANALYZER v3.0
Detects threats and asks user: "Do you want to block X.X.X.X? (Y/N)"
"""

import subprocess
import json
import ipaddress
from collections import Counter, defaultdict
import os
from datetime import datetime
import sys

class ThreatAnalyzer:
    def __init__(self):
        self.threats_detected = []
        self.blocks_performed = []
        
    def scan_for_threats(self, pcap_file="traffic.pcap"):
        """Main threat scan with user interaction"""
        if not os.path.exists(pcap_file):
            print(f"❌ File not found: {pcap_file}")
            return False
        
        print(f"\n{'='*80}")
        print(f"🚨 THREAT SCAN: {pcap_file}")
        print(f"{'='*80}")
        
        # Step 1: Detect threats
        threats = self.detect_threats(pcap_file)
        
        if not threats:
            print(f"\n✅ No threats detected!")
            return True
        
        # Step 2: Display threats
        print(f"\n⚠️  DETECTED THREATS: {len(threats)}")
        print(f"{'─'*80}")
        
        for i, threat in enumerate(threats, 1):
            print(f"\n{i}. {threat['ip']}")
            print(f"   Type: {threat['type']}")
            print(f"   Reason: {threat['reason']}")
            print(f"   Severity: {threat['severity']}")
            print(f"   Packets: {threat['packet_count']}")
        
        # Step 3: Interactive handling
        blocked = self.interactive_threat_handling(threats)
        
        # Step 4: Summary
        self.show_summary(threats, blocked)
        
        return True
    
    def detect_threats(self, pcap_file):
        """Detect suspicious and critical activity"""
        threats = []
        
        try:
            # Get basic packet info
            src_ips, ip_counts, ip_ports = self.extract_traffic_info(pcap_file)
            
            if not ip_counts:
                return threats
            
            # Analyze each IP
            for ip, count in ip_counts.items():
                if not ip or ip in ["0.0.0.0", "255.255.255.255"]:
                    continue
                
                threat = None
                
                # CRITICAL: Flood attack (very high packets)
                if count > 1000:
                    threat = {
                        'ip': ip,
                        'type': 'FLOOD_ATTACK',
                        'reason': f'Extremely high traffic ({count} packets)',
                        'severity': 'CRITICAL',
                        'packet_count': count
                    }
                
                # CRITICAL: Port scanning
                elif ip in ip_ports and len(ip_ports[ip]) > 15:
                    threat = {
                        'ip': ip,
                        'type': 'PORT_SCAN',
                        'reason': f'Scanning {len(ip_ports[ip])} different ports',
                        'severity': 'CRITICAL',
                        'packet_count': count
                    }
                
                # SUSPICIOUS: High traffic
                elif count > 200:
                    threat = {
                        'ip': ip,
                        'type': 'HIGH_TRAFFIC',
                        'reason': f'High packet volume ({count} packets)',
                        'severity': 'SUSPICIOUS',
                        'packet_count': count
                    }
                
                # SUSPICIOUS: Known malicious ports
                elif self.check_suspicious_ports(ip, pcap_file):
                    threat = {
                        'ip': ip,
                        'type': 'SUSPICIOUS_PORTS',
                        'reason': 'Accessing potentially malicious ports',
                        'severity': 'SUSPICIOUS',
                        'packet_count': count
                    }
                
                # SUSPICIOUS: Multiple protocols
                elif self.check_multiple_protocols(ip, pcap_file):
                    threat = {
                        'ip': ip,
                        'type': 'MULTI_PROTOCOL',
                        'reason': 'Using multiple different protocols',
                        'severity': 'SUSPICIOUS',
                        'packet_count': count
                    }
                
                if threat:
                    threats.append(threat)
            
            return threats
            
        except Exception as e:
            print(f"❌ Threat detection error: {str(e)}")
            return threats
    
    def extract_traffic_info(self, pcap_file):
        """Extract traffic information from pcap"""
        try:
            # Get source IPs and counts
            cmd = ['tshark', '-r', pcap_file, '-T', 'fields', '-e', 'ip.src']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            src_ips = [ip.strip() for ip in result.stdout.split('\n') if ip.strip()]
            ip_counts = Counter(src_ips)
            
            # Get IP port mapping
            ip_ports = defaultdict(set)
            cmd_ports = ['tshark', '-r', pcap_file, '-T', 'fields', 
                        '-e', 'ip.src', '-e', 'tcp.dstport', '-e', 'udp.dstport']
            result_ports = subprocess.run(cmd_ports, capture_output=True, text=True, timeout=30)
            
            for line in result_ports.stdout.split('\n'):
                parts = line.split('\t')
                if len(parts) >= 2 and parts[0]:
                    ip = parts[0].strip()
                    if len(parts) > 1 and parts[1]:
                        ip_ports[ip].add(parts[1])
                    if len(parts) > 2 and parts[2]:
                        ip_ports[ip].add(parts[2])
            
            return src_ips, ip_counts, ip_ports
            
        except Exception as e:
            print(f"❌ Traffic extraction error: {str(e)}")
            return [], {}, {}
    
    def check_suspicious_ports(self, ip, pcap_file):
        """Check for suspicious port access"""
        suspicious_ports = {
            '22', '23', '445', '1433', '3306', '3389', 
            '5900', '8080', '8443', '31337', '666', '999'
        }
        
        try:
            cmd = ['tshark', '-r', pcap_file, '-Y', f'ip.src=={ip}', 
                   '-T', 'fields', '-e', 'tcp.dstport', '-e', 'udp.dstport']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            for line in result.stdout.split('\n'):
                for port in line.split('\t'):
                    if port.strip() in suspicious_ports:
                        return True
        except:
            pass
        
        return False
    
    def check_multiple_protocols(self, ip, pcap_file):
        """Check if IP uses multiple protocols"""
        try:
            cmd = ['tshark', '-r', pcap_file, '-Y', f'ip.src=={ip}', 
                   '-T', 'fields', '-e', 'ip.proto']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            protocols = set()
            for line in result.stdout.split('\n'):
                if line.strip():
                    protocols.add(line.strip())
            
            return len(protocols) > 2
        except:
            return False
    
    def interactive_threat_handling(self, threats):
        """Interactive threat handling with user prompts"""
        print(f"\n{'═'*80}")
        print(f"🛡️  THREAT RESPONSE - USER PROMPTS")
        print(f"{'═'*80}")
        
        blocked_ips = []
        ignored_ips = []
        
        for i, threat in enumerate(threats, 1):
            ip = threat['ip']
            severity = threat['severity']
            
            print(f"\n{i}/{len(threats)}: {severity} THREAT DETECTED")
            print(f"{'─'*40}")
            print(f"IP Address: {ip}")
            print(f"Threat Type: {threat['type']}")
            print(f"Reason: {threat['reason']}")
            print(f"Packets: {threat['packet_count']}")
            
            # Ask user
            while True:
                print(f"\n❓ Do you want to block {ip}?")
                response = input("   Enter Y (Yes), N (No), I (Ignore all), or S (Skip all): ").strip().upper()
                
                if response == 'Y':
                    # Block the IP
                    if self.block_ip(ip):
                        blocked_ips.append(ip)
                        print(f"   ✅ Blocked: {ip}")
                    else:
                        print(f"   ❌ Failed to block: {ip}")
                    break
                
                elif response == 'N':
                    # Skip this IP
                    print(f"   ⏭️  Skipped: {ip}")
                    ignored_ips.append(ip)
                    break
                
                elif response == 'I':
                    # Ignore all remaining threats
                    print(f"   ⏹️  Ignoring all remaining threats")
                    return blocked_ips
                
                elif response == 'S':
                    # Skip all remaining
                    print(f"   ⏭️  Skipping all remaining threats")
                    break
                
                else:
                    print("   ❌ Invalid input! Please enter Y, N, I, or S")
            
            if response == 'S':
                break
        
        return blocked_ips
    
    def block_ip(self, ip_address):
        """Block an IP using iptables"""
        try:
            # Check if already blocked
            cmd_check = ['iptables', '-L', 'INPUT', '-n']
            result = subprocess.run(cmd_check, capture_output=True, text=True)
            
            if ip_address in result.stdout:
                print(f"   ⚠️  {ip_address} is already blocked")
                return True
            
            # Block the IP
            cmd_block = ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(cmd_block, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Log the action
                self.log_action(ip_address, "BLOCKED")
                return True
        except Exception as e:
            print(f"   ❌ Blocking error: {str(e)}")
        
        return False
    
    def log_action(self, ip_address, action):
        """Log security actions"""
        try:
            with open('security_log.txt', 'a') as f:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"{timestamp} - {action}: {ip_address}\n")
        except:
            pass
    
    def show_summary(self, threats, blocked_ips):
        """Show threat handling summary"""
        print(f"\n{'═'*80}")
        print(f"📋 THREAT HANDLING SUMMARY")
        print(f"{'═'*80}")
        
        print(f"\n📊 Statistics:")
        print(f"   Total threats detected: {len(threats)}")
        print(f"   IPs blocked: {len(blocked_ips)}")
        print(f"   IPs ignored: {len(threats) - len(blocked_ips)}")
        
        if blocked_ips:
            print(f"\n✅ Blocked IPs:")
            for ip in blocked_ips:
                print(f"   • {ip}")
        
        print(f"\n💡 Recommendations:")
        print(f"   1. Review blocked IPs: sudo iptables -L -n")
        print(f"   2. Monitor logs: tail -f security_log.txt")
        print(f"   3. Regular scans: sudo python3 main.py -ts")
        
        print(f"\n📄 Log file: security_log.txt")
