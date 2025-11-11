# 🛡️ Snort IDS/IPS Master Guide & Cheat Sheet

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Snort](https://img.shields.io/badge/Snort-3.x%20%7C%202.x-blue)](https://www.snort.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](http://makeapullrequest.com)

> A comprehensive guide and reference for Snort Network Intrusion Detection/Prevention System (NIDS/NIPS) - from installation to enterprise deployment.

---

## 📥 Download This Guide

**[📄 Download Complete PDF Guide](#)** | **[📋 Download Cheat Sheet](#)** | **[💾 Clone Repository](#)**

---

## 📑 Table of Contents

- [Introduction](#-introduction)
- [What is Snort?](#-what-is-snort)
- [Installation](#-installation)
- [Configuration](#️-configuration)
- [Operating Modes](#-operating-modes)
- [Default Rules](#-default-rules)
- [Rule Structure](#-rule-structure--options)
- [Custom Rules](#-custom-rules)
- [Command Reference](#-command-arguments-reference)
- [IDS vs IPS Mode](#-idsips-mode)
- [Enterprise Deployment](#-enterprise-deployment)
- [SIEM Integration](#-siem-integration)
- [Best Practices](#-best-practices)
- [Resources](#-resources)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🎯 Introduction

Snort is a powerful **open-source** network intrusion detection and prevention system (NIDS/NIPS) that can detect and prevent malicious network traffic. It is widely used in home labs, SOC environments, and enterprise networks worldwide.

### Key Capabilities

| Mode | Description |
|------|-------------|
| **IDS** (Intrusion Detection System) | Monitors traffic and alerts on threats |
| **IPS** (Intrusion Prevention System) | Monitors, alerts, and **blocks** malicious traffic inline |

---

## 🔍 What is Snort?

- ✅ **Real-time traffic monitoring** - Analyzes network packets as they flow
- ✅ **Signature-based detection** - Uses rules to identify known attack patterns
- ✅ **Protocol analysis** - Deep packet inspection across multiple protocols
- ✅ **Flexible deployment** - Passive IDS or inline IPS mode
- ✅ **Highly configurable** - Extensive rules and preprocessor options

---

## 📦 Installation

### Ubuntu/Debian

```bash
sudo apt update
sudo apt install snort snort-rules-default -y
```

### CentOS/RHEL

```bash
sudo yum install epel-release -y
sudo yum install snort -y
```

### Verify Installation

```bash
snort -V
```

**Expected output:**
```
   ,,_     -*> Snort! <*-
  o"  )~   Version 2.9.x.x GRE (Build XXX)
```

---

## ⚙️ Configuration

**Main configuration file:** `/etc/snort/snort.conf`

### Essential Variables

```bash
# Define your network
var HOME_NET 192.168.1.0/24
var EXTERNAL_NET any

# Include custom rules
include $RULE_PATH/local.rules

# Configure output
output alert_fast: /var/log/snort/alert
```

### 💡 Configuration Tips

| Setting | Recommendation |
|---------|----------------|
| `HOME_NET` | Set to your monitored network segment |
| **Rule Management** | Include only necessary rules for performance |
| **Preprocessors** | Enable `stream5`, `frag3`, `http_inspect` based on needs |
| **Log Location** | Ensure sufficient disk space for logs |

---

## 🎮 Operating Modes

Snort operates in three primary modes:

| Mode | Purpose | Command Example |
|------|---------|-----------------|
| **Sniffer** | Real-time packet capture | `snort -v -i eth0` |
| **Packet Logger** | Capture and log packets | `snort -dev -l /var/log/snort -i eth0` |
| **NIDS/NIPS** | Detection/Prevention | `snort -A console -c /etc/snort/snort.conf -i eth0` |

---

## 📋 Default Rules

Snort uses community or subscriber rules for threat detection.

### Rule Sources

- 🔗 [Snort.org Official Rules](https://www.snort.org/downloads)
- 🔗 [Cisco Talos Intelligence](https://talosintelligence.com/)

**Default rule path:** `/etc/snort/rules/`

### Update Rules

```bash
# Edit rules
sudo nano /etc/snort/rules/local.rules

# Test configuration
sudo snort -T -c /etc/snort/snort.conf

# Restart service
sudo systemctl restart snort
```

---

## 📝 Rule Structure & Options

### Basic Syntax

```
action protocol src_ip src_port direction dst_ip dst_port (options)
```

### Rule Components

#### General Options

| Option | Description | Example |
|--------|-------------|---------|
| `msg:"text";` | Alert message | `msg:"SQL Injection Detected";` |
| `sid:<id>;` | Unique rule ID (>1,000,000 for custom) | `sid:1000001;` |
| `rev:<num>;` | Rule revision | `rev:1;` |
| `reference:<type>,<id>;` | External reference | `reference:cve,2024-1234;` |

#### Payload Detection Options

| Option | Description | Example |
|--------|-------------|---------|
| `content:"text";` | Search for content | `content:"/bin/sh";` |
| `nocase;` | Case-insensitive | `content:"admin"; nocase;` |
| `offset:<bytes>;` | Start position | `offset:10;` |
| `depth:<bytes>;` | Search depth | `depth:20;` |
| `distance:<bytes>;` | Relative position | `distance:5;` |
| `within:<bytes>;` | Within range | `within:10;` |
| `fast_pattern;` | Optimize matching | `fast_pattern;` |

#### Non-Payload Options

| Option | Description | Example |
|--------|-------------|---------|
| `flags:<flags>;` | TCP flags | `flags:S;` (SYN) |
| `flow:<direction>;` | Connection state | `flow:to_server,established;` |
| `ttl:<value>;` | Time to live | `ttl:64;` |
| `tos:<value>;` | Type of service | `tos:0;` |

### 🎯 Example Rules

#### Web Attack Detection

```bash
alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (
    msg:"Potential Web Shell Upload"; 
    content:"/bin/sh"; 
    nocase; 
    flow:to_server,established; 
    sid:1000001; 
    rev:1; 
    reference:cve,2025-48593;
)
```

#### SQL Injection Detection

```bash
alert tcp $EXTERNAL_NET any -> $HOME_NET 3306 (
    msg:"MySQL SQL Injection Attempt"; 
    content:"UNION"; nocase;
    content:"SELECT"; nocase; distance:0; within:100;
    flow:to_server,established;
    sid:1000002; 
    rev:1;
)
```

#### SSH Brute Force Detection

```bash
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (
    msg:"Possible SSH Brute Force"; 
    flags:S;
    threshold: type both, track by_src, count 5, seconds 60;
    sid:1000003; 
    rev:1;
)
```

---

## 🔧 Custom Rules

Add custom rules to `/etc/snort/rules/local.rules`

### Manual Addition

```bash
# Edit local rules
sudo nano /etc/snort/rules/local.rules

# Add rule
alert tcp any any -> any 21 (
    msg:"FTP Connection Attempt"; 
    sid:1000101; 
    rev:1;
)

# Test configuration
sudo snort -T -c /etc/snort/snort.conf

# Restart Snort
sudo systemctl restart snort
```

### 🔄 Automated Rule Management

Use tools for centralized rule distribution:

- **PulledPork** - Automated rule downloader and updater
- **Oinkmaster** - Rule management script
- **Ansible/Puppet** - Configuration management

---

## 🖥️ Command Arguments Reference

### Core Arguments

| Argument | Description | Example |
|----------|-------------|---------|
| `-i <interface>` | Network interface | `snort -i eth0` |
| `-c <config>` | Configuration file | `snort -c /etc/snort/snort.conf` |
| `-A <mode>` | Alert mode (console/fast/full) | `snort -A console` |
| `-l <dir>` | Log directory | `snort -l /var/log/snort` |
| `-r <pcap>` | Read from PCAP file | `snort -r capture.pcap` |
| `-T` | Test configuration | `snort -T -c /etc/snort/snort.conf` |

### Display Options

| Argument | Description |
|----------|-------------|
| `-v` | Verbose (show packets) |
| `-d` | Display application data |
| `-e` | Display link-layer headers |
| `-X` | Display hex/ASCII dump |

### Advanced Options

| Argument | Description | Example |
|----------|-------------|---------|
| `-Q` | Inline IPS mode | `snort -Q --daq afpacket -i eth0:eth1` |
| `--daq <module>` | Data acquisition module | `--daq afpacket` |
| `--daq-var <var>` | DAQ variable | `--daq-var buffer_size=512` |
| `-D` | Run as daemon | `snort -D -i eth0` |
| `-u <user>` | Run as user | `snort -u snort` |
| `-g <group>` | Run as group | `snort -g snort` |
| `-N` | Disable checksums | `snort -N` |
| `-b` | Binary packet log | `snort -b` |

### 🎯 Common Commands

#### Sniffer Mode
```bash
snort -v -i eth0
```

#### Packet Logger
```bash
snort -dev -l /var/log/snort -i eth0
```

#### IDS Mode
```bash
snort -A console -c /etc/snort/snort.conf -i eth0
```

#### IPS Inline Mode
```bash
snort -Q --daq afpacket --daq-var buffer_size=512 \
      -i eth0:eth1 -c /etc/snort/snort.conf \
      -A fast -l /var/log/snort
```

#### Test Configuration
```bash
snort -T -c /etc/snort/snort.conf
```

#### Read PCAP File
```bash
snort -r capture.pcap -c /etc/snort/snort.conf -A console
```

---

## 🚨 IDS/IPS Mode

### IDS Mode (Passive Detection)

**Monitors** traffic and **alerts** without blocking.

```bash
snort -A console -c /etc/snort/snort.conf -i eth0
```

**Use Cases:**
- Network monitoring
- Threat intelligence gathering
- Compliance logging
- Forensic analysis

### IPS Mode (Inline Prevention)

**Monitors**, **alerts**, and **blocks** malicious traffic.

```bash
snort -Q --daq afpacket -i eth0:eth1 -c /etc/snort/snort.conf
```

**Use Cases:**
- Active threat blocking
- Zero-day protection
- Perimeter defense
- DMZ protection

### IDS vs IPS Comparison

| Feature | IDS Mode | IPS Mode |
|---------|----------|----------|
| **Deployment** | Out-of-band (SPAN/TAP) | Inline (bridge mode) |
| **Action** | Alert only | Alert + Block |
| **Latency** | None | Minimal |
| **False Positives** | Non-disruptive | Can block legitimate traffic |
| **Risk** | Low | Medium (config dependent) |

---

## 🏢 Enterprise Deployment

### Network TAP vs SPAN Port

#### Network TAP (Test Access Point)
- **Hardware device** that copies traffic
- Full-duplex traffic capture
- No performance impact on network
- More expensive

#### SPAN Port (Switch Port Analyzer)
- **Switch configuration** to mirror traffic
- Software-based mirroring
- Potential packet loss under load
- Cost-effective

### Architecture Diagram

```
Internet
   ↓
Firewall
   ↓
Core Switch
   ↓
┌─────────────────────────────────────┐
│  TAP/SPAN Port → Snort Sensor       │
│         ↓                            │
│    [IDS Engine]                      │
│         ↓                            │
│    Alert Output                      │
│         ↓                            │
│    SIEM Platform                     │
└─────────────────────────────────────┘
```

### Multi-Sensor Deployment

```
                    Central Management
                           ↓
        ┌──────────────────┼──────────────────┐
        ↓                  ↓                   ↓
   Sensor 1           Sensor 2            Sensor 3
   (WAN Edge)         (DMZ)               (Internal LAN)
        ↓                  ↓                   ↓
     Rules 1            Rules 2              Rules 3
     (External)         (Web Servers)        (Internal)
```

### Deployment Best Practices

✅ **Segment your network** - Deploy sensors at critical boundaries  
✅ **Customize rules** - Different rule sets for different segments  
✅ **Use TAPs** - Where budget allows for complete visibility  
✅ **Monitor performance** - Track packet drop rates  
✅ **High availability** - Deploy redundant sensors  
✅ **Regular updates** - Keep rules and signatures current

---

## 📊 SIEM Integration

### Output Formats

#### 1. Syslog Integration

```bash
# In snort.conf
output alert_syslog: LOG_AUTH LOG_ALERT
```

#### 2. JSON Output

```bash
# In snort.conf
output alert_json: /var/log/snort/snort.json
```

#### 3. Unified2 Format (Binary)

```bash
# In snort.conf
output unified2: filename snort.log, limit 128
```

### Popular SIEM Integrations

| SIEM Platform | Integration Method |
|---------------|-------------------|
| **Splunk** | Unified2 via Barnyard2 |
| **ELK Stack** | JSON/Syslog + Logstash |
| **Security Onion** | Native Unified2 support |
| **QRadar** | Syslog/LEEF format |
| **ArcSight** | CEF format via connector |

### Example: ELK Stack Integration

```bash
# Snort output configuration
output alert_json: /var/log/snort/alert.json

# Logstash configuration
input {
  file {
    path => "/var/log/snort/alert.json"
    codec => json
    type => "snort"
  }
}

filter {
  if [type] == "snort" {
    # Process Snort alerts
  }
}

output {
  elasticsearch {
    hosts => ["localhost:9200"]
    index => "snort-%{+YYYY.MM.dd}"
  }
}
```

### Centralized Rule Management

```
                Rule Repository (Git)
                        ↓
                Automation Tool
             (Ansible/Puppet/Chef)
                        ↓
        ┌───────────────┼───────────────┐
        ↓               ↓               ↓
   Sensor 1        Sensor 2        Sensor 3
   Auto-update     Auto-update     Auto-update
```

---

## 💡 Best Practices

### Performance Optimization

- ⚡ **Tune preprocessors** - Disable unused ones
- ⚡ **Optimize rules** - Use fast_pattern effectively
- ⚡ **Monitor packet loss** - Check drops with `-v` output
- ⚡ **Use hardware offload** - Enable NIC features when possible
- ⚡ **Allocate resources** - Adequate CPU/RAM for traffic volume

### Security Hardening

- 🔒 **Run as non-root** - Use `-u` and `-g` flags
- 🔒 **Restrict file permissions** - Config and log files
- 🔒 **Regular updates** - Keep Snort and rules current
- 🔒 **Rule tuning** - Minimize false positives
- 🔒 **Secure communications** - Encrypt log forwarding

### Operational Excellence

- 📈 **Baseline traffic** - Understand normal patterns
- 📈 **Alert tuning** - Reduce noise, focus on real threats
- 📈 **Regular testing** - Validate detection capabilities
- 📈 **Documentation** - Maintain runbooks and procedures
- 📈 **Incident response** - Integrate with IR workflows

---

## 📚 Resources

### Official Documentation
- [Snort Official Website](https://www.snort.org/)
- [Snort User Manual](https://www.snort.org/documents)
- [Cisco Talos Intelligence](https://talosintelligence.com/)

### Community Resources
- [Snort GitHub Repository](https://github.com/snort3/snort3)
- [Snort Mailing Lists](https://www.snort.org/community)
- [Security Onion](https://securityonionsolutions.com/)

### Learning Resources
- [Snort IDS/IPS Tutorial (TryHackMe)](https://tryhackme.com/)
- [Network Security with Snort (Udemy)](https://www.udemy.com/)
- [SANS SEC503: Intrusion Detection](https://www.sans.org/cyber-security-courses/intrusion-detection-in-depth/)

### Related Tools
- **Barnyard2** - Unified2 processor
- **PulledPork** - Rule management
- **Snorby** - Web-based IDS interface
- **Suricata** - Alternative IDS/IPS
- **Zeek (Bro)** - Network analysis framework

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### How to Contribute

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

### Contribution Guidelines

- ✅ Add new rules with proper documentation
- ✅ Include examples for complex configurations
- ✅ Test all commands before submitting
- ✅ Follow existing formatting style
- ✅ Update table of contents if needed

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## ⭐ Show Your Support

If you find this guide helpful, please consider:

- ⭐ **Starring** this repository
- 🐦 **Sharing** with the security community
- 🐛 **Reporting** issues or improvements
- 🤝 **Contributing** your knowledge

---

## 📧 Contact

For questions, suggestions, or collaboration:

- Open an issue in this repository
- Connect on [LinkedIn](#)
- Follow on [Twitter](#)

---

**Disclaimer:** This guide is for educational and professional use. Always ensure you have proper authorization before monitoring network traffic. Use responsibly and in accordance with applicable laws and regulations.

---

<div align="center">

**Made with ❤️ for the Cybersecurity Community**

[![GitHub Stars](https://img.shields.io/github/stars/yourusername/snort-master-guide?style=social)](https://github.com/yourusername/snort-master-guide)
[![Follow](https://img.shields.io/twitter/follow/yourusername?style=social)](https://twitter.com/yourusername)

</div>

---

