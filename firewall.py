#!/usr/bin/env python3
"""
Firewall Manager
"""

import subprocess
import re

class FirewallManager:
    def __init__(self):
        self.chain = "LOG_ANALYZER"
        self.setup_chain()
    
    def setup_chain(self):
        """Setup iptables chain"""
        try:
            # Check if chain exists
            cmd = ['iptables', '-L', self.chain]
            result = subprocess.run(cmd, capture_output=True)
            
            if result.returncode != 0:
                # Create chain
                subprocess.run(['iptables', '-N', self.chain], check=True)
                # Link to INPUT
                subprocess.run(['iptables', '-I', 'INPUT', '-j', self.chain], check=True)
        except:
            pass
    
    def block_ip(self, ip_address):
        """Block IP address"""
        try:
            # Validate IP
            import ipaddress
            ipaddress.ip_address(ip_address)
            
            # Check if already blocked
            if self.is_blocked(ip_address):
                return True
            
            # Block
            cmd = ['iptables', '-A', self.chain, '-s', ip_address, '-j', 'DROP']
            subprocess.run(cmd, check=True)
            
            # Log
            log_cmd = ['iptables', '-A', self.chain, '-s', ip_address,
                      '-j', 'LOG', '--log-prefix', 'LOG_ANALYZER_BLOCK: ']
            subprocess.run(log_cmd, check=True)
            
            return True
            
        except ValueError:
            return False
        except subprocess.CalledProcessError:
            return False
    
    def unblock_ip(self, ip_address):
        """Unblock IP address"""
        try:
            # Find and remove rules
            cmd = ['iptables', '-L', self.chain, '--line-numbers', '-n']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            rules_to_delete = []
            for line in result.stdout.split('\n'):
                if ip_address in line:
                    match = re.match(r'^(\d+)', line.strip())
                    if match:
                        rules_to_delete.append(int(match.group(1)))
            
            # Delete in reverse order
            for rule_num in sorted(rules_to_delete, reverse=True):
                subprocess.run(['iptables', '-D', self.chain, str(rule_num)], check=True)
            
            return True
            
        except subprocess.CalledProcessError:
            return False
    
    def is_blocked(self, ip_address):
        """Check if IP is blocked"""
        cmd = ['iptables', '-L', self.chain, '-n']
        result = subprocess.run(cmd, capture_output=True, text=True)
        return ip_address in result.stdout
    
    def list_blocked(self):
        """List all blocked IPs"""
        blocked = []
        cmd = ['iptables', '-L', self.chain, '-n']
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        for line in result.stdout.split('\n'):
            if 'DROP' in line:
                parts = line.split()
                if len(parts) > 3 and parts[3] != '0.0.0.0/0':
                    blocked.append(parts[3])
        
        return blocked
