#!/usr/bin/env python3
"""
Packet Capture Module
"""

import subprocess
import os
import time

class PacketCapture:
    def __init__(self, interface="eth0", output_file="traffic.pcap"):
        self.interface = interface
        self.output_file = output_file
        self.process = None
    
    def start_capture(self, duration=30):
        """Start packet capture"""
        print(f"📡 Interface: {self.interface}")
        print(f"⏱️  Duration: {duration} seconds")
        print(f"💾 Output: {self.output_file}")
        
        try:
            # Remove old file
            if os.path.exists(self.output_file):
                os.remove(self.output_file)
            
            # Build command
            cmd = [
                'timeout', str(duration),
                'tcpdump', '-i', self.interface,
                '-w', self.output_file,
                '-n',           # No name resolution
                '-s', '0',      # Full packet capture
                '-q',           # Quiet
                'ip'            # Only IP packets
            ]
            
            # Start capture
            self.process = subprocess.Popen(cmd, 
                                          stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE)
            
            # Show progress
            print(f"\n⏳ Capturing", end='', flush=True)
            for i in range(duration):
                if self.process.poll() is not None:
                    break
                time.sleep(1)
                if (i + 1) % 5 == 0:
                    print(f".{i+1}", end='', flush=True)
            
            print("\n")
            
            # Wait for completion
            if self.process.poll() is None:
                self.process.terminate()
                self.process.wait()
            
            # Check result
            if os.path.exists(self.output_file):
                size = os.path.getsize(self.output_file)
                return size > 0
            else:
                return False
                
        except KeyboardInterrupt:
            print("\n\n⏹️  Capture interrupted")
            if self.process:
                self.process.terminate()
            return False
        except Exception as e:
            print(f"\n❌ Capture error: {str(e)}")
            return False
    
    def quick_capture(self, interface="eth0", packet_count=10):
        """Quick test capture"""
        output = "quick_test.pcap"
        
        cmd = [
            'tcpdump', '-i', interface,
            '-w', output,
            '-c', str(packet_count),
            '-n', '-q', 'ip'
        ]
        
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
            return output if os.path.exists(output) else None
        except:
            return None

