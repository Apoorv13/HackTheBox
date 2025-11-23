# HTB Cap - Automated Exploitation Script

## Overview
Automated Python script to exploit the HackTheBox "Cap" machine through PCAP file download, credential extraction, and privilege escalation.

## Tactics, Techniques, and Procedures (TTPs)

### 1. Reconnaissance & Data Exfiltration
**MITRE ATT&CK: T1005 - Data from Local System**

- **Technique**: Insecure Direct Object Reference (IDOR)
- **Target**: `/download/{id}` endpoint on cap.htb
- **Method**: Iterative HTTP GET requests starting from ID 0
- **Goal**: Download PCAP files containing network traffic captures

### 2. Credential Discovery
**MITRE ATT&CK: T1552.001 - Credentials in Files**

- **Technique**: Network traffic analysis of PCAP files
- **Tool**: Scapy (Python packet analysis library)
- **Detection Focus**:
  - FTP USER/PASS commands (cleartext credentials)
  - HTTP Basic Authentication headers
  - HTTP POST data with password parameters
  - Email authentication (SMTP/POP3/IMAP AUTH)
- **Success Indicator**: Extracted username and password from unencrypted protocols

### 3. Initial Access
**MITRE ATT&CK: T1078 - Valid Accounts**

- **Services Tested**: 
  - FTP (port 21)
  - SSH (port 22)
- **Method**: Automated credential validation using extracted credentials
- **Result**: Successful SSH authentication with discovered credentials

### 4. Discovery
**MITRE ATT&CK: T1087 - Account Discovery, T1083 - File and Directory Discovery**

- **Commands Executed**:
  - `pwd` - Identify current working directory
  - `cat user.txt` - Locate and extract user flag
  - Search locations: current directory, home directory, ~/Desktop/

### 5. Privilege Escalation
**MITRE ATT&CK: T1548.001 - Setuid and Setgid**

- **Vulnerability**: Python3.8 binary with SUID bit set
- **Discovery Method**: LinPEAS enumeration revealed overpermissive SUID permissions on `/usr/bin/python3.8`
- **Exploitation**: 
  ```bash
  /usr/bin/python3.8 -c 'import os; os.setuid(0); os.system("/bin/bash")'
  ```
- **Technical Details**:
  - `os.setuid(0)` - Sets effective user ID to 0 (root)
  - SUID binary allows non-root user to execute with elevated privileges
  - Spawns bash shell with root privileges
- **Verification**: `whoami` returns "root"
- **Goal Achievement**: Read `/root/root.txt`

## Attack Chain Summary

```
1. IDOR Vulnerability (Web)
   ↓
2. Download PCAP files (ID 0, 1, 2, ...)
   ↓
3. Analyze PCAP for cleartext credentials (FTP traffic)
   ↓
4. Extract username + password
   ↓
5. Validate credentials (FTP/SSH)
   ↓
6. SSH Login with valid credentials
   ↓
7. Enumerate system (find user.txt)
   ↓
8. Privilege escalation via SUID Python3.8
   ↓
9. Root access achieved
   ↓
10. Extract root.txt
```

## Tool Usage

### Prerequisites
```bash
pip install requests scapy paramiko
```

### Basic Execution
```bash
python download_pcaps.py --host cap.htb
```

### Command Line Options
- `--host` - Target hostname/IP (default: cap.htb)
- `--start-id` - Starting download ID (default: 0)
- `--output-dir` - Directory for PCAP files (default: ./pcaps)
- `--no-analyze` - Skip PCAP analysis
- `--no-login-test` - Skip credential validation

### Expected Output
```
Downloading from: http://cap.htb/download/0

[ID: 0]
  USERNAME: <username>
  PASSWORD: <password>
  ✓ FTP LOGIN SUCCESSFUL
  ✓ SSH LOGIN SUCCESSFUL
  CWD: /home/nathan
  user.txt: <user_flag>
  ✓ Root Privilege Acquired
  root.txt: <root_flag>
```

## Security Lessons

### Vulnerabilities Exploited
1. **IDOR (Insecure Direct Object Reference)**: Unauthenticated access to other users' data
2. **Cleartext Protocol Usage**: FTP transmits credentials in plaintext
3. **Overpermissive SUID**: Python interpreter with SUID bit allows privilege escalation
4. **Insufficient Access Controls**: PCAP files accessible without authentication

### Mitigations
- Implement proper authentication and authorization for file downloads
- Use encrypted protocols (SFTP instead of FTP, enforce TLS)
- Regular SUID binary audits - remove unnecessary SUID permissions
- Principle of least privilege for file access
- Network segmentation to limit PCAP exposure

## Technical Components

### Modules
- `requests` - HTTP communication
- `scapy` - PCAP analysis and packet parsing
- `paramiko` - SSH client for automated login and command execution
- `ftplib` - FTP connection testing

### Key Functions
- `download_pcaps()` - Main orchestration function
- `analyze_pcap_for_sensitive_data()` - Credential extraction from network traffic
- `test_ftp_login()` - FTP credential validation
- `test_ssh_login()` - SSH access and automated exploitation
- `display_sensitive_findings()` - Clean output formatting

## Detection Evasion
This script performs automated exploitation but generates the following indicators:
- Multiple sequential HTTP requests to /download endpoint
- SSH login attempts with discovered credentials
- Privilege escalation command execution (Python SUID abuse)

**Detection Opportunities**:
- Monitor for sequential resource access patterns (IDOR detection)
- Alert on SUID binary executions, especially interpreters
- SSH login monitoring and session command logging
- Network traffic analysis for cleartext credentials

## References
- HackTheBox: Cap Machine
- MITRE ATT&CK Framework
- LinPEAS: Linux Privilege Escalation Awesome Script
- Python os.setuid() privilege escalation technique

## Disclaimer
This tool is for educational purposes and authorized penetration testing only. Unauthorized access to computer systems is illegal.
