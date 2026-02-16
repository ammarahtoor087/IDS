#!/usr/bin/env python3
"""
Network Interface Manager
"""

import subprocess
import re

class InterfaceManager:
    def __init__(self):
        self.interfaces = self.detect_interfaces()
    
    def detect_interfaces(self):
        """Detect network interfaces"""
        interfaces = []
        
        try:
            # Use ip command
            cmd = ['ip', 'link', 'show']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            for line in result.stdout.split('\n'):
                if ': ' in line and not 'lo:' in line:
                    parts = line.split(':')
                    if len(parts) > 1:
                        iface = parts[1].strip()
                        if iface:
                            interfaces.append(iface)
        except:
            # Fallback
            interfaces = ['eth0', 'wlan0']
        
        return interfaces
    
    def get_all(self):
        """Get all interfaces"""
        return self.interfaces
    
    def get_active(self):
        """Get active interfaces"""
        active = []
        for iface in self.interfaces:
            if self.is_active(iface):
                active.append(iface)
        return active
    
    def is_active(self, interface):
        """Check if interface is up"""
        try:
            cmd = ['ip', 'link', 'show', interface]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return 'state UP' in result.stdout
        except:
            return False
    
    def get_default(self):
        """Get default interface"""
        active = self.get_active()
        if not active:
            return None
        
        # Prefer wired
        for iface in active:
            if iface.startswith('eth') or iface.startswith('en'):
                return iface
        
        # Then wireless
        for iface in active:
            if iface.startswith('wlan') or iface.startswith('wl'):
                return iface
        
        return active[0]
