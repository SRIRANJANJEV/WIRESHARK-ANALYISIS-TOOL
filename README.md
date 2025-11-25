🛡️ Wireshark Traffic Analyzer (PCAP Analysis Tool)

A powerful Python-based packet analysis tool that reads .pcap files and generates a detailed text report + JSON summary.
It analyzes:

✔ IP / TCP / UDP / ICMP / ARP packets

✔ DNS queries

✔ TCP flags

✔ Port usage

✔ Conversations

✔ Packet sizes

✔ Suspicious activity (port scans)

This project is suitable for cybersecurity beginners, SOC analysts, students, and network forensics learning.

🚀 Features
🔍 Packet Analysis

Reads .pcap files using Scapy

Extracts IP source & destination

Detects protocols (TCP, UDP, ICMP, ARP)

Tracks conversations (src → dst)

🧩 Advanced Detection

DNS query extraction

TCP flag statistics

Port scan detection

Suspicious activity alerts

📊 Reports

Detailed text report (auto-generated)

Optional JSON export

Statistics include:

Top IPs

Top ports

DNS logs

Packet sizes

Protocol distribution

📦 Requirements

Install Python and Scapy:

sudo apt install python3 python3-pip
pip install scapy

📁 Project Structure
wireshark_analyzer.py  
README.md  
sample.pcap (optional)

▶️ How to Run
1. Basic Usage
python3 wireshark_analyzer.py capture.pcap

2. Save JSON Output
python3 wireshark_analyzer.py capture.pcap report.json

3. Output Files

capture_report.txt → full text report

report.json (optional) → machine-readable summary

📑 Generated Report Includes

Total packets

Average / min / max size

Protocol distribution

Top 10 source IPs

Top 10 destination IPs

Top 10 ports

TCP flag distribution

Top conversations

Last 20 DNS queries

Suspicious activity detection

🧠 Port Scan Detection Logic

A host hitting many ports or producing too many packets triggers:

Possible port scan detected from <IP_ADDRESS>


This helps in detecting:

Nmap scans

SYN floods

Malicious probing

🛠 Example Command & Output
[+] Loading PCAP file: capture.pcap
[+] Loaded 5231 packets
[+] Analyzing packets...
[+] Analysis complete!
[+] Text report saved to: capture_report.txt

📘 About the Script

The script uses these Scapy modules:

IP, TCP, UDP, ICMP, ARP

DNS, DNSQR, DNSRR

And uses Python:

Counter for statistics

defaultdict for conversations

json for exporting

🔮 Future Improvements (Optional)

Want upgrade? I can add:

GeoIP mapping

Web dashboard using Flask

Live packet capture

Threat intelligence lookup

Machine learning anomaly detection

Just say "Upgrade to v2" 😎

👨‍💻 Author

Cybersecurity Research Project
Python + Scapy Packet Analyzer
