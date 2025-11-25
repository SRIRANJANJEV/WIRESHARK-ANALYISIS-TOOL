import sys
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR
from collections import Counter, defaultdict
import json
from datetime import datetime

class PacketAnalyzer:
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'protocols': Counter(),
            'ip_src': Counter(),
            'ip_dst': Counter(),
            'ports': Counter(),
            'tcp_flags': Counter(),
            'packet_sizes': [],
            'conversations': defaultdict(int),
            'dns_queries': [],
            'suspicious_activity': []
        }
    
    def load_pcap(self):
        """Load PCAP file"""
        try:
            print(f"[+] Loading PCAP file: {self.pcap_file}")
            self.packets = rdpcap(self.pcap_file)
            self.stats['total_packets'] = len(self.packets)
            print(f"[+] Loaded {self.stats['total_packets']} packets")
            return True
        except Exception as e:
            print(f"[-] Error loading PCAP: {e}")
            return False
    
    def analyze_packet(self, pkt):
        """Analyze individual packet"""
        # Packet size
        self.stats['packet_sizes'].append(len(pkt))
        
        # Protocol analysis
        if IP in pkt:
            self.stats['protocols']['IP'] += 1
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            
            self.stats['ip_src'][src_ip] += 1
            self.stats['ip_dst'][dst_ip] += 1
            
            # Track conversations
            conv = f"{src_ip} -> {dst_ip}"
            self.stats['conversations'][conv] += 1
            
            # TCP Analysis
            if TCP in pkt:
                self.stats['protocols']['TCP'] += 1
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
                self.stats['ports'][dport] += 1
                
                # TCP Flags
                flags = pkt[TCP].flags
                self.stats['tcp_flags'][str(flags)] += 1
                
                # Detect potential port scans
                if self.stats['ip_src'][src_ip] > 100:
                    self.detect_port_scan(src_ip, dport)
            
            # UDP Analysis
            elif UDP in pkt:
                self.stats['protocols']['UDP'] += 1
                dport = pkt[UDP].dport
                self.stats['ports'][dport] += 1
                
                # DNS Analysis
                if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                    query = pkt[DNSQR].qname.decode('utf-8', errors='ignore')
                    self.stats['dns_queries'].append({
                        'query': query,
                        'src': src_ip,
                        'time': float(pkt.time)
                    })
            
            # ICMP Analysis
            elif ICMP in pkt:
                self.stats['protocols']['ICMP'] += 1
        
        # ARP Analysis
        elif ARP in pkt:
            self.stats['protocols']['ARP'] += 1
    
    def detect_port_scan(self, src_ip, port):
        """Detect potential port scanning activity"""
        alert = f"Possible port scan detected from {src_ip}"
        if alert not in self.stats['suspicious_activity']:
            self.stats['suspicious_activity'].append(alert)
    
    def analyze_all(self):
        """Analyze all packets"""
        print("[+] Analyzing packets...")
        for i, pkt in enumerate(self.packets):
            self.analyze_packet(pkt)
            if (i + 1) % 1000 == 0:
                print(f"[+] Processed {i + 1} packets...")
        print("[+] Analysis complete!")
    
    def generate_report(self):
        """Generate comprehensive analysis report"""
        report = []
        report.append("=" * 60)
        report.append("WIRESHARK TRAFFIC ANALYSIS REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"PCAP File: {self.pcap_file}")
        report.append("")
        
        # Summary Statistics
        report.append("=" * 60)
        report.append("SUMMARY STATISTICS")
        report.append("=" * 60)
        report.append(f"Total Packets: {self.stats['total_packets']}")
        
        if self.stats['packet_sizes']:
            avg_size = sum(self.stats['packet_sizes']) / len(self.stats['packet_sizes'])
            report.append(f"Average Packet Size: {avg_size:.2f} bytes")
            report.append(f"Min Packet Size: {min(self.stats['packet_sizes'])} bytes")
            report.append(f"Max Packet Size: {max(self.stats['packet_sizes'])} bytes")
        report.append("")
        
        # Protocol Distribution
        report.append("=" * 60)
        report.append("PROTOCOL DISTRIBUTION")
        report.append("=" * 60)
        for proto, count in self.stats['protocols'].most_common():
            percentage = (count / self.stats['total_packets']) * 100
            report.append(f"{proto:10} : {count:6} packets ({percentage:5.2f}%)")
        report.append("")
        
        # Top Talkers (Source IPs)
        report.append("=" * 60)
        report.append("TOP 10 SOURCE IP ADDRESSES")
        report.append("=" * 60)
        for ip, count in self.stats['ip_src'].most_common(10):
            report.append(f"{ip:20} : {count:6} packets")
        report.append("")
        
        # Top Destinations
        report.append("=" * 60)
        report.append("TOP 10 DESTINATION IP ADDRESSES")
        report.append("=" * 60)
        for ip, count in self.stats['ip_dst'].most_common(10):
            report.append(f"{ip:20} : {count:6} packets")
        report.append("")
        
        # Top Ports
        report.append("=" * 60)
        report.append("TOP 10 DESTINATION PORTS")
        report.append("=" * 60)
        for port, count in self.stats['ports'].most_common(10):
            service = self.get_service_name(port)
            report.append(f"Port {port:5} ({service:10}) : {count:6} packets")
        report.append("")
        
        # TCP Flags
        if self.stats['tcp_flags']:
            report.append("=" * 60)
            report.append("TCP FLAGS DISTRIBUTION")
            report.append("=" * 60)
            for flags, count in self.stats['tcp_flags'].most_common(10):
                report.append(f"{flags:10} : {count:6} packets")
            report.append("")
        
        # Top Conversations
        report.append("=" * 60)
        report.append("TOP 10 CONVERSATIONS")
        report.append("=" * 60)
        for conv, count in sorted(self.stats['conversations'].items(), 
                                  key=lambda x: x[1], reverse=True)[:10]:
            report.append(f"{conv:40} : {count:6} packets")
        report.append("")
        
        # DNS Queries
        if self.stats['dns_queries']:
            report.append("=" * 60)
            report.append("DNS QUERIES (Last 20)")
            report.append("=" * 60)
            for dns in self.stats['dns_queries'][-20:]:
                report.append(f"{dns['src']:20} -> {dns['query']}")
            report.append("")
        
        # Suspicious Activity
        if self.stats['suspicious_activity']:
            report.append("=" * 60)
            report.append("SUSPICIOUS ACTIVITY DETECTED")
            report.append("=" * 60)
            for alert in self.stats['suspicious_activity']:
                report.append(f"[!] {alert}")
            report.append("")
        
        return "\n".join(report)
    
    def get_service_name(self, port):
        """Get common service name for port"""
        services = {
            20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET',
            25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
            445: 'SMB', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
            8080: 'HTTP-ALT', 8443: 'HTTPS-ALT'
        }
        return services.get(port, 'Unknown')
    
    def export_json(self, output_file):
        """Export analysis results to JSON"""
        data = {
            'pcap_file': self.pcap_file,
            'timestamp': datetime.now().isoformat(),
            'total_packets': self.stats['total_packets'],
            'protocols': dict(self.stats['protocols']),
            'top_sources': dict(self.stats['ip_src'].most_common(10)),
            'top_destinations': dict(self.stats['ip_dst'].most_common(10)),
            'top_ports': dict(self.stats['ports'].most_common(10)),
            'tcp_flags': dict(self.stats['tcp_flags']),
            'dns_queries': self.stats['dns_queries'],
            'suspicious_activity': self.stats['suspicious_activity']
        }
        
        with open(output_file, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"[+] JSON report saved to: {output_file}")


def main():
    """Main function"""
    if len(sys.argv) < 2:
        print("Usage: python wireshark_analyzer.py <pcap_file> [output.json]")
        print("Example: python wireshark_analyzer.py capture.pcap report.json")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    json_output = sys.argv[2] if len(sys.argv) > 2 else None
    
    # Create analyzer
    analyzer = PacketAnalyzer(pcap_file)
    
    # Load and analyze
    if analyzer.load_pcap():
        analyzer.analyze_all()
        
        # Generate and print report
        report = analyzer.generate_report()
        print(report)
        
        # Save text report
        txt_output = pcap_file.replace('.pcap', '_report.txt')
        with open(txt_output, 'w') as f:
            f.write(report)
        print(f"\n[+] Text report saved to: {txt_output}")
        
        # Export JSON if requested
        if json_output:
            analyzer.export_json(json_output)


if __name__ == "__main__":
    main()