# AI Honeypot & Multi-Service Honeynet

A Python-based intelligent honeypot/honeynet project designed to simulate realistic network services and detect attacker behavior.

## Features

- Fake SSH Server
- Fake FTP Service
- Fake HTTP Admin Panel
- Fake Database Service
- Real-time Dashboard
- AI-generated fake responses
- Attack logging
- Nmap detection
- Snort integration
- Wireshark traffic analysis

---

## Technologies Used

- Python
- Flask
- Paramiko
- Nmap
- Snort
- Wireshark
- Kali Linux
- VS Code

---

## Project Structure

```bash
honeypotfinal/
│
├── dashboard.py
├── run_honeypot.py
├── ssh_honeypot_paramiko.py
├── logger_utils.py
├── logs/
├── screenshots/
└── README.md

## Screenshots

### Dashboard
![Dashboard](screenshots/DashBoard1.png)

### Nmap Scan
![Nmap](screenshots/Nmap.png)

### Snort Alerts
![Snort](screenshots/Snort.png)

### Wireshark Analysis
![Wireshark](screenshots/Wireshark.png)

### Fake Internal Backup Repository
![Backup Repository](screenshots/FakeInternalBackupRepository.png)

### Fake Login Page
![Login](screenshots/FakeLoginPage.png)

### FTP Interaction
![FTP](screenshots/FTPCommand.png)

### SSH Connection
![SSH](screenshots/SSH%20Command.png)