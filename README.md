# Mini SOC SSH log analyzer

### Overview

A simple Python-based security log analyzer designed to identify potentially suspicious SSH authentication activity.

This project simulates a basic SOC Level 1 log analysis workflow using sample Linux authentication logs.

### Features
- Detects failed SSH login attempts.
- Identifies IP addresses with multiple failed login attempts.
- Detects successful logins from IP addresses previously associated with failed attempts.
- Generates a basic security analysis report.
- Provides a summary of potentially suspicious activity.

### Technologies
- Python 3
- Linux authentication logs (SSH)
- Regular Expressions (Regex)
- Git / GitHub

### Project Structure
```
mini-soc-ssh-log-analyzer/
├── README.md
├── analyzer.py
├── sample_logs/
│   └── auth.log
└── reports/
    └── analysis_report.txt
```

### How to Run
1. Clone the repository.
2. Navigate to the project directory.
3. Run:
```
python analyzer.py
```
Review the generated report in the reports directory.

### Security Concepts
This project demonstrates basic SOC activities:
- Log analysis
- Authentication monitoring
- Failed login detection
- Basic incident identification
- Security event reporting

### Limitations
This is an educational project using synthetic log data. It does not provide real-time monitoring, automated incident response, or full SIEM functionality.


Personal cybersecurity learning project – 2026.
