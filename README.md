# ML-IDS Demo - Browser-Based Intrusion Detection System

A client-side, offline-capable Single Page Application (SPA) for demonstrating network intrusion detection using rule-based and machine learning approaches.

## 🎯 Overview

ML-IDS Demo is an educational tool that runs entirely in your browser, requiring no server-side infrastructure. It ingests network traffic data, extracts features, applies detection rules and ML models, generates alerts, and provides comprehensive dashboards for analysis.

## ✨ Features

### Core Capabilities
- **🔐 Authentication**: Local admin user with bcrypt password hashing
- **📊 Data Ingestion**: Upload CSV/JSON files or generate synthetic network traffic
- **🔍 Feature Extraction**: Automatic extraction of 36+ network traffic features
- **📋 Rule-Based Detection**: Customizable detection rules with safe expression evaluation
- **🤖 ML Detection**: Support for logistic regression, decision trees, random forests, and neural networks
- **🚨 Alert Management**: Real-time alerts with severity levels, acknowledgment, and suppression
- **📈 Dashboards**: Interactive charts showing alerts over time, severity distribution, top sources
- **💾 Data Persistence**: All data stored in browser localStorage with export/import
- **⚙️ Settings**: Configurable retention policies, thresholds, and session timeouts

### Detection Methods
1. **Rule-Based**: Create custom rules using JavaScript-like expressions
2. **ML-Based**: Upload and activate machine learning models for automated detection
3. **Hybrid**: Combine both approaches for comprehensive threat detection

## 🚀 Getting Started

### Prerequisites
- Modern web browser (Chrome, Firefox, Edge)
- No server or installation required!

### Quick Start

1. **Open the Application**
   - Simply open `index.html` in your web browser
   - Or serve via any HTTP server: `python -m http.server 8000`

2. **Initial Setup**
   - Create an admin account on first launch
   - Set a strong password (minimum 6 characters)

3. **Load Sample Data**
   - Navigate to "Ingest Data"
   - Upload `samples/sample_traffic.csv` or generate synthetic data
   - Watch as alerts are automatically generated

4. **Explore Features**
   - **Dashboard**: View statistics and charts
   - **Alerts**: Filter, search, and manage detected threats
   - **Models**: Upload ML models from `samples/` directory
   - **Rules**: Create or modify detection rules
   - **Settings**: Configure retention and thresholds

## 📁 Project Structure

```
CYBER/
├── index.html              # Main HTML file
├── css/
│   ├── main.css           # Core styles
│   └── components.css     # Component-specific styles
├── js/
│   ├── app.js             # Application entry point
│   ├── storage.js         # localStorage management
│   ├── auth.js            # Authentication module
│   ├── ingest.js          # Data ingestion
│   ├── extractor.js       # Feature extraction
│   ├── rules.js           # Rules engine
│   ├── model.js           # ML model management
│   ├── detector.js        # Detection engine
│   ├── ui.js              # UI controller
│   └── ui-handlers.js     # UI event handlers
├── samples/
│   ├── sample_traffic.csv           # Sample network traffic data
│   ├── sample_model_logistic.json   # Logistic regression model
│   └── sample_model_tree.json       # Decision tree model
└── README.md              # This file
```

## 🔧 Usage Guide

### Ingesting Data

#### Upload CSV/JSON
1. Navigate to "Ingest Data"
2. Click "Upload File" and select your CSV or JSON file
3. Map columns to standard fields (auto-suggested)
4. Click "Apply & Extract Features"

#### Generate Synthetic Data
1. Navigate to "Ingest Data"
2. Set number of records (1-10,000)
3. Set malicious ratio (0-100%)
4. Click "Generate"

### Creating Detection Rules

Rules use JavaScript-like expressions to match network traffic patterns:

```javascript
// Detect SSH brute force
packet.dst_port == 22 && packet.packets > 10

// Detect port scanning
packet.bytes < 100 && packet.has_syn && !packet.has_ack

// Detect large data transfers
packet.bytes > 50000

// Detect suspicious flags
packet.is_suspicious_flags == true

// Detect non-business hours activity
packet.is_business_hours == false && packet.bytes > 10000
```

**Available Fields:**
- `packet.src_ip`, `packet.dst_ip`
- `packet.src_port`, `packet.dst_port`
- `packet.protocol`, `packet.bytes`, `packet.packets`
- `packet.duration`, `packet.flags`
- `packet.hour`, `packet.day_of_week`
- `packet.is_weekend`, `packet.is_business_hours`
- `packet.has_syn`, `packet.has_ack`, etc.
- `packet.is_suspicious_flags`

### Uploading ML Models

Models must be in JSON format with the following structure:

**Logistic Regression:**
```json
{
  "name": "My Model",
  "type": "logistic",
  "weights": {
    "coefficients": [0.12, -0.05, ...],
    "intercept": -0.5
  }
}
```

**Decision Tree:**
```json
{
  "name": "My Tree",
  "type": "decision_tree",
  "weights": {
    "tree": {
      "feature": 6,
      "threshold": 10000,
      "left": {...},
      "right": {...}
    }
  }
}
```

See `samples/` directory for complete examples.

### Evaluating Models

1. Navigate to "Models"
2. Activate a model
3. Upload a test dataset (CSV/JSON with `label` field)
4. Click "Run Evaluation"
5. View accuracy, precision, recall, and F1 score

## 📊 Data Format

### Input CSV Format
```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,bytes,packets,duration,flags,label
2025-10-03T10:00:01Z,192.168.1.100,93.184.216.34,52341,80,TCP,1234,15,2.5,"SYN,ACK",normal
```

### Required Fields
- `src_ip`: Source IP address
- `dst_ip`: Destination IP address

### Optional Fields
- `timestamp`, `src_port`, `dst_port`, `protocol`, `bytes`, `packets`, `duration`, `flags`, `label`

## ⚙️ Configuration

### Settings (Settings → General Settings)
- **Alert Retention**: Days to keep alerts (1-365)
- **Maximum Alerts**: Max alerts stored (100-100,000)
- **Session Timeout**: Minutes until auto-logout (5-1440)
- **ML Confidence Threshold**: Minimum confidence for ML alerts (0-1)

### Backup & Restore
- **Export Data**: Download all data as JSON
- **Import Data**: Restore from backup file
- **Reset Application**: Delete all data (cannot be undone)

## 🔒 Security Considerations

⚠️ **Important**: This is a demonstration application for educational purposes.

**Limitations:**
- Data stored in browser localStorage (not encrypted)
- Passwords hashed with bcrypt but stored locally
- No protection against XSS if malicious data is ingested
- Not suitable for production security monitoring

**Best Practices:**
- Use only for training and demonstration
- Do not store sensitive production data
- Clear data after demonstrations
- Use strong passwords even for demo accounts

## 🧪 Testing

### Manual Testing Checklist
- [ ] Create admin account
- [ ] Login/logout functionality
- [ ] Upload CSV file
- [ ] Generate synthetic data
- [ ] Create custom rule
- [ ] Upload ML model
- [ ] Activate model
- [ ] View alerts on dashboard
- [ ] Filter alerts
- [ ] Acknowledge/suppress alerts
- [ ] Export alerts as CSV
- [ ] Run model evaluation
- [ ] Export/import data
- [ ] Reset application

### Sample Test Scenarios

**Scenario 1: Port Scan Detection**
1. Generate synthetic data with 10% malicious ratio
2. Default rules should detect port scans
3. Check alerts for "Port Scan Detection" rule matches

**Scenario 2: ML Detection**
1. Upload `sample_model_logistic.json`
2. Activate the model
3. Generate synthetic data
4. Verify ML-based alerts appear

**Scenario 3: Backup/Restore**
1. Generate data and create alerts
2. Export data
3. Reset application
4. Import exported data
5. Verify all data restored

## 📚 Technical Details

### Architecture
- **Frontend**: Vanilla JavaScript (ES6 modules)
- **Storage**: localStorage (key: `ml_ids_v1`)
- **Libraries**: 
  - bcrypt.js (password hashing)
  - PapaParse (CSV parsing)
  - Chart.js (visualizations)
  - jsep (safe expression parsing)

### Feature Extraction
36 features extracted from each packet:
- Time-based: hour, day_of_week, is_weekend, is_business_hours
- IP-based: is_private, ip_class, same_subnet
- Port-based: is_privileged, is_common, category
- Protocol-based: is_tcp, is_udp, is_icmp
- Traffic-based: bytes_per_packet, bytes_per_second, packets_per_second
- Flag-based: has_syn, has_ack, has_fin, is_suspicious_flags
- Statistical: entropy_estimate, anomaly indicators

### Detection Pipeline
1. **Ingest** → Parse CSV/JSON or generate synthetic data
2. **Extract** → Extract 36+ features from raw packet data
3. **Detect** → Apply rules and ML models
4. **Alert** → Generate alerts with severity levels
5. **Store** → Persist to localStorage with retention policy

## 🐛 Troubleshooting

**Issue: Storage quota exceeded**
- Solution: Reduce max alerts in settings or clear old alerts

**Issue: Model predictions not appearing**
- Solution: Ensure model is activated and confidence threshold is appropriate

**Issue: Rules not matching**
- Solution: Check rule syntax, test with simple conditions first

**Issue: Charts not rendering**
- Solution: Ensure Chart.js loaded, check browser console for errors

**Issue: Session timeout too short**
- Solution: Increase session timeout in settings

## 📖 Learning Resources

This demo illustrates:
- Network traffic analysis
- Feature engineering for security
- Rule-based detection systems
- Machine learning for intrusion detection
- Alert management and triage
- Security data visualization

## 🤝 Contributing

This is an educational demo. Suggestions for improvements:
- Additional ML model types (SVM, ensemble methods)
- More sophisticated feature extraction
- PCAP file parsing
- Real-time packet capture (via browser extensions)
- Advanced visualizations (network graphs, heatmaps)

## 📄 License

This is a demonstration project for educational purposes.

## 🙏 Acknowledgments

Built with:
- [bcrypt.js](https://github.com/dcodeIO/bcrypt.js)
- [PapaParse](https://www.papaparse.com/)
- [Chart.js](https://www.chartjs.org/)
- [jsep](https://github.com/EricSmekens/jsep)

---

**Version**: 1.0.0  
**Last Updated**: October 2025  
**Status**: Demo/Educational Use Only
