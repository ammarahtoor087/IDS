#!/usr/bin/env python3
"""
LOG ANALYZER v3.0
Complete Threat Detection System with User Prompts
"""

import argparse
import sys
import os
import time
from datetime import datetime

# Check root privileges
if os.geteuid() != 0:
    print("""
╔══════════════════════════════════════════════╗
║           PERMISSION ERROR                   ║
╚══════════════════════════════════════════════╝
❌ This tool requires root privileges!
💡 Use: sudo python3 main.py [options]
""")
    sys.exit(1)

print("""
╔══════════════════════════════════════════════╗
║          LOG ANALYZER v3.0                  ║
║    Threat Detection & Response System       ║
╚══════════════════════════════════════════════╝
""")

# Import modules
try:
    from capture import PacketCapture
    from analyzer import ThreatAnalyzer
    from firewall import FirewallManager
    from interfaces import InterfaceManager
    print("✅ Modules loaded successfully")
except ImportError as e:
    print(f"❌ Import error: {e}")
    print("💡 Make sure all module files exist:")
    print("   capture.py, analyzer.py, firewall.py, interfaces.py")
    sys.exit(1)

class LogAnalyzer:
    def __init__(self):
        self.capture = PacketCapture()
        self.analyzer = ThreatAnalyzer()
        self.firewall = FirewallManager()
        self.interfaces = InterfaceManager()
    
    def start_capture(self, interface, duration=60):
        """Start packet capture"""
        print(f"\n🎯 STARTING CAPTURE")
        print(f"{'─'*60}")
        
        self.capture.interface = interface
        self.capture.output_file = "traffic.pcap"
        
        success = self.capture.start_capture(duration)
        
        if success:
            print(f"\n✅ Capture completed!")
            print(f"📁 File saved: traffic.pcap")
            
            size = os.path.getsize("traffic.pcap") if os.path.exists("traffic.pcap") else 0
            print(f"📦 File size: {size:,} bytes")
            
            if size > 0:
                print("\n💡 Analyze threats: sudo python3 main.py -ts")
            else:
                print("\n⚠️  Capture file is empty")
                print("   Try generating traffic during capture")
        else:
            print(f"\n❌ Capture failed!")
            print("💡 Check interface: sudo python3 main.py -li")
        
        return success
    
    def threat_scan(self, pcap_file="traffic.pcap"):
        """Scan for threats with user prompts"""
        print(f"\n🔍 THREAT SCAN MODE")
        print(f"{'═'*60}")
        
        if not os.path.exists(pcap_file):
            print(f"❌ File '{pcap_file}' not found!")
            print("💡 First capture: sudo python3 main.py -c eth0")
            return False
        
        print(f"Scanning: {pcap_file}")
        print(f"{'─'*60}")
        
        return self.analyzer.scan_for_threats(pcap_file)
    
    def threat_monitor(self, interface, duration=300, auto_block=False):
        """Real-time threat monitoring"""
        print(f"\n🚨 REAL-TIME THREAT MONITOR")
        print(f"{'═'*60}")
        print(f"Interface: {interface}")
        print(f"Duration: {duration} seconds")
        print(f"Auto-block critical: {'✅ ON' if auto_block else '❌ OFF'}")
        print(f"\n⚠️  Monitoring for threats... (Press Ctrl+C to stop)")
        print(f"{'─'*60}")
        
        try:
            start_time = time.time()
            scan_count = 0
            
            while (time.time() - start_time) < duration:
                scan_count += 1
                print(f"\n📡 Scan #{scan_count}")
                print(f"{'─'*40}")
                
                # Capture for 30 seconds
                temp_file = f"monitor_scan_{scan_count}.pcap"
                self.capture.interface = interface
                self.capture.output_file = temp_file
                
                print(f"Capturing for 30 seconds...")
                success = self.capture.start_capture(30)
                
                if success and os.path.exists(temp_file):
                    # Check for threats
                    print(f"Analyzing for threats...")
                    
                    if auto_block:
                        # Auto-block mode
                        threats = self.analyzer.detect_threats(temp_file)
                        for threat in threats:
                            if threat['severity'] == 'CRITICAL':
                                print(f"\n🚨 AUTO-BLOCKING: {threat['ip']}")
                                print(f"   Reason: {threat['reason']}")
                                self.firewall.block_ip(threat['ip'])
                    else:
                        # Interactive mode
                        self.analyzer.scan_for_threats(temp_file)
                    
                    # Cleanup
                    os.remove(temp_file)
                else:
                    print(f"⚠️  No traffic captured in this scan")
                
                # Check time
                time_remaining = duration - (time.time() - start_time)
                if time_remaining > 10:
                    wait_time = min(10, time_remaining)
                    print(f"\n⏳ Next scan in {wait_time} seconds...")
                    time.sleep(wait_time)
                else:
                    break
            
            print(f"\n✅ Monitoring completed!")
            print(f"   Total scans: {scan_count}")
            
        except KeyboardInterrupt:
            print(f"\n\n⏹️  Monitoring stopped by user")
        except Exception as e:
            print(f"\n❌ Monitoring error: {e}")
    
    def list_interfaces(self):
        """List network interfaces"""
        print(f"\n📡 NETWORK INTERFACES")
        print(f"{'─'*60}")
        
        all_ifaces = self.interfaces.get_all()
        active_ifaces = self.interfaces.get_active()
        
        print(f"Found {len(all_ifaces)} interface(s):")
        
        for iface in all_ifaces:
            status = "✅ ACTIVE" if iface in active_ifaces else "❌ INACTIVE"
            print(f"  {iface:<10} - {status}")
        
        default = self.interfaces.get_default()
        if default:
            print(f"\n💡 Suggested: {default}")
        
        print(f"\n💡 Usage: sudo python3 main.py -c {default if default else 'INTERFACE'}")
    
    def block_ip(self, ip_address):
        """Block an IP"""
        print(f"\n🛡️  BLOCKING IP")
        print(f"{'─'*60}")
        
        if self.firewall.block_ip(ip_address):
            print(f"✅ Blocked: {ip_address}")
            return True
        else:
            print(f"❌ Failed to block: {ip_address}")
            return False
    
    def unblock_ip(self, ip_address):
        """Unblock an IP"""
        print(f"\n🔓 UNBLOCKING IP")
        print(f"{'─'*60}")
        
        if self.firewall.unblock_ip(ip_address):
            print(f"✅ Unblocked: {ip_address}")
            return True
        else:
            print(f"❌ Failed to unblock: {ip_address}")
            return False
    
    def list_blocked(self):
        """List blocked IPs"""
        blocked = self.firewall.list_blocked()
        
        print(f"\n📋 BLOCKED IPs")
        print(f"{'─'*60}")
        
        if blocked:
            print(f"Found {len(blocked)} blocked IP(s):")
            for ip in blocked:
                print(f"  • {ip}")
        else:
            print("No IPs currently blocked")
        
        return blocked
    
    def quick_test(self):
        """Quick system test"""
        print(f"\n🧪 SYSTEM TEST")
        print(f"{'─'*60}")
        
        # Test interfaces
        print("\n1. Network Interfaces:")
        ifaces = self.interfaces.get_all()
        if ifaces:
            print(f"   ✅ Found {len(ifaces)} interface(s)")
        else:
            print("   ❌ No interfaces found")
        
        # Test capture
        print("\n2. Capture Test:")
        test_file = self.capture.quick_capture(packet_count=5)
        if test_file and os.path.exists(test_file):
            print(f"   ✅ Capture test passed")
            os.remove(test_file)
        else:
            print("   ⚠️  Capture test skipped (no traffic)")
        
        # Test firewall
        print("\n3. Firewall Test:")
        try:
            subprocess.run(['iptables', '--version'], capture_output=True)
            print("   ✅ iptables available")
        except:
            print("   ❌ iptables not found")
        
        print(f"\n💡 Run full test: sudo python3 main.py -c eth0 -d 10")

def main():
    parser = argparse.ArgumentParser(
        description="LOG ANALYZER v3.0 - Threat Detection with User Prompts",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  sudo python3 main.py -li                # List interfaces
  sudo python3 main.py -c eth0 -d 60      # Capture on eth0 for 60s
  
  # THREAT DETECTION:
  sudo python3 main.py -ts                # Scan traffic.pcap for threats
  sudo python3 main.py -ts file.pcap      # Scan specific file
  
  # REAL-TIME MONITORING:
  sudo python3 main.py -tm eth0           # Monitor with user prompts
  sudo python3 main.py -tm wlan0 -d 120   # Monitor for 120s
  sudo python3 main.py -tm eth0 -ab       # Auto-block critical threats
  
  # IP MANAGEMENT:
  sudo python3 main.py -b 192.168.1.100   # Block IP
  sudo python3 main.py -u 192.168.1.100   # Unblock IP
  sudo python3 main.py -lb                # List blocked IPs
  
  sudo python3 main.py -t                 # System test
        """
    )
    
    # Basic commands
    parser.add_argument("-li", "--list-interfaces",
                       action="store_true",
                       help="List available network interfaces")
    
    # Capture commands
    parser.add_argument("-c", "--capture",
                       metavar="INTERFACE",
                       help="Start packet capture")
    parser.add_argument("-d", "--duration",
                       type=int,
                       default=60,
                       help="Capture duration in seconds (default: 60)")
    
    # Threat detection commands
    parser.add_argument("-ts", "--threat-scan",
                       nargs="?",
                       const="traffic.pcap",
                       metavar="PCAP_FILE",
                       help="Scan PCAP file for threats with user prompts")
    
    parser.add_argument("-tm", "--threat-monitor",
                       metavar="INTERFACE",
                       help="Real-time threat monitoring")
    
    parser.add_argument("-ab", "--auto-block",
                       action="store_true",
                       help="Auto-block critical threats (use with -tm)")
    
    # Firewall commands
    parser.add_argument("-b", "--block",
                       metavar="IP_ADDRESS",
                       help="Block an IP address")
    parser.add_argument("-u", "--unblock",
                       metavar="IP_ADDRESS",
                       help="Unblock an IP address")
    parser.add_argument("-lb", "--list-blocked",
                       action="store_true",
                       help="List all blocked IPs")
    
    # System commands
    parser.add_argument("-t", "--test",
                       action="store_true",
                       help="Run system test")
    
    # Display help if no arguments
    if len(sys.argv) == 1:
        parser.print_help()
        print(f"\n{'═'*60}")
        print("💡 Quick start: sudo python3 main.py -c eth0 -d 30")
        print("💡 Threat scan: sudo python3 main.py -ts")
        sys.exit(0)
    
    args = parser.parse_args()
    
    # Initialize analyzer
    analyzer = LogAnalyzer()
    
    # Execute commands
    try:
        if args.list_interfaces:
            analyzer.list_interfaces()
            
        elif args.capture:
            analyzer.start_capture(args.capture, args.duration)
            
        elif args.threat_scan:
            analyzer.threat_scan(args.threat_scan)
            
        elif args.threat_monitor:
            analyzer.threat_monitor(args.threat_monitor, args.duration, args.auto_block)
            
        elif args.block:
            analyzer.block_ip(args.block)
            
        elif args.unblock:
            analyzer.unblock_ip(args.unblock)
            
        elif args.list_blocked:
            analyzer.list_blocked()
            
        elif args.test:
            analyzer.quick_test()
            
        else:
            parser.print_help()
            
    except KeyboardInterrupt:
        print(f"\n\n⏹️  Operation cancelled by user")
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        print("💡 Try: sudo python3 main.py -t  (for system test)")

if __name__ == "__main__":
    main()
