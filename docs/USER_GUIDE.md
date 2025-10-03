# ML-IDS Demo - User Guide

## Table of Contents
1. [Getting Started](#getting-started)
2. [Dashboard Overview](#dashboard-overview)
3. [Data Ingestion](#data-ingestion)
4. [Alert Management](#alert-management)
5. [Model Management](#model-management)
6. [Rule Management](#rule-management)
7. [Settings & Administration](#settings--administration)
8. [Best Practices](#best-practices)

---

## Getting Started

### First Launch

1. **Open the Application**
   - Open `index.html` in your browser
   - You'll see the login screen

2. **Create Admin Account**
   - On first launch, you'll be prompted to create an admin account
   - Enter a username (e.g., "admin")
   - Enter a password (minimum 6 characters)
   - Confirm your password
   - Click "Create Account"

3. **Login**
   - Enter your credentials
   - Click "Login"
   - You'll be redirected to the dashboard

### Navigation

The main navigation bar contains:
- **Dashboard**: Overview of alerts and statistics
- **Alerts**: Detailed alert list with filtering
- **Ingest Data**: Upload or generate network traffic data
- **Models**: Manage machine learning models
- **Rules**: Create and manage detection rules
- **Settings**: Configure application settings

---

## Dashboard Overview

The dashboard provides a real-time overview of your IDS activity.

### Statistics Cards
- **Total Alerts**: Total number of alerts generated
- **Critical/High/Medium/Low**: Breakdown by severity
- **Active Model**: Currently activated ML model

### Charts

**Alerts Over Time (Last 24h)**
- Line chart showing alert frequency
- Helps identify attack patterns and peak times

**Severity Distribution**
- Doughnut chart showing alert severity breakdown
- Quick visual of threat landscape

**Top Source IPs**
- Bar chart of IPs generating most alerts
- Identifies potential attackers

**Detection Methods**
- Pie chart showing rule-based vs ML-based detections
- Shows effectiveness of each detection method

### Recent Alerts
- Last 5 alerts with key details
- Click any alert to view full details

---

## Data Ingestion

### Upload CSV/JSON Files

1. **Navigate to Ingest Data**
2. **Select File**
   - Click "Choose File" under "Upload File"
   - Select a CSV or JSON file
   - Supported formats: `.csv`, `.json`

3. **Column Mapping**
   - After upload, you'll see suggested column mappings
   - Review and adjust mappings as needed
   - Required fields: `src_ip`, `dst_ip`
   - Optional fields: `timestamp`, `src_port`, `dst_port`, `protocol`, `bytes`, `packets`, `duration`, `flags`

4. **Process Data**
   - Click "Apply & Extract Features"
   - Watch the progress bar
   - View results summary

### Generate Synthetic Data

Perfect for testing and demonstrations:

1. **Set Parameters**
   - **Number of Records**: 1 to 10,000
   - **Malicious Ratio**: 0% to 100%

2. **Generate**
   - Click "Generate"
   - Data is automatically processed
   - Alerts are generated in real-time

### Synthetic Data Types

The generator creates realistic network traffic including:
- **Normal Traffic**: Web browsing, DNS queries, database connections
- **Port Scans**: Sequential port probing
- **Brute Force**: Repeated authentication attempts
- **DDoS**: High packet/byte rates
- **Data Exfiltration**: Large outbound transfers

---

## Alert Management

### Viewing Alerts

1. **Navigate to Alerts**
2. **Use Filters**
   - **Search**: Filter by IP, description, rule name
   - **Severity**: Filter by critical/high/medium/low
   - **Status**: Filter by new/acknowledged/suppressed

3. **Apply Filters**
   - Click "Apply Filters" to update the list

### Alert Details

Click any alert to view:
- Full timestamp
- Source and destination IPs and ports
- Protocol
- Severity level
- Detection type (rule-based or ML-based)
- Confidence score (for ML detections)
- Full description

### Alert Actions

**Acknowledge**
- Marks alert as reviewed
- Changes status to "acknowledged"
- Useful for tracking investigation progress

**Suppress**
- Hides alert from new alerts view
- Changes status to "suppressed"
- Use for false positives or known benign traffic

### Exporting Alerts

1. Click "Export" button
2. Alerts are exported as CSV
3. File downloads automatically
4. Includes all current alerts (filtered or unfiltered)

### Clearing Alerts

1. Click "Clear All" button
2. Confirm the action
3. All alerts are permanently deleted
4. **Warning**: This cannot be undone

---

## Model Management

### Uploading Models

1. **Navigate to Models**
2. **Click "Upload Model"**
3. **Fill in Details**
   - **Model Name**: Descriptive name
   - **Model Type**: Select from dropdown
     - Logistic Regression
     - Random Forest
     - Decision Tree
     - Neural Network
   - **Description**: Optional details
   - **Model File**: Select JSON file

4. **Upload**
   - Click "Upload"
   - Model appears in the list

### Model File Format

Models must be JSON files with this structure:

```json
{
  "name": "Model Name",
  "type": "logistic",
  "weights": {
    "coefficients": [...],
    "intercept": 0.0
  },
  "parameters": {},
  "metadata": {}
}
```

See `samples/` directory for examples.

### Activating Models

1. Find the model in the list
2. Click "Activate"
3. Model is now used for detection
4. Only one model can be active at a time

### Model Evaluation

Test your model's performance:

1. **Upload Test Dataset**
   - Must include `label` field (0 or 1, or "normal"/"malicious")
   - Same format as ingestion data

2. **Click "Run Evaluation"**
3. **View Metrics**
   - Accuracy
   - Precision
   - Recall
   - F1 Score
   - Confusion matrix details

### Deleting Models

1. Click "Delete" on any model
2. Confirm the action
3. Model is permanently removed

---

## Rule Management

### Understanding Rules

Rules are JavaScript-like expressions that match network traffic patterns.

**Example:**
```javascript
packet.dst_port == 22 && packet.packets > 10
```

This detects SSH connections with more than 10 packets (potential brute force).

### Creating Rules

1. **Navigate to Rules**
2. **Click "Add Rule"**
3. **Fill in Details**
   - **Rule Name**: Descriptive name
   - **Description**: What the rule detects
   - **Condition**: JavaScript expression
   - **Severity**: Critical/High/Medium/Low
   - **Enabled**: Check to activate immediately

4. **Save Rule**
   - Click "Save Rule"
   - Rule is added to the list

### Rule Syntax

**Available Fields:**
- `packet.src_ip`, `packet.dst_ip`
- `packet.src_port`, `packet.dst_port`
- `packet.protocol`
- `packet.bytes`, `packet.packets`, `packet.duration`
- `packet.hour`, `packet.day_of_week`
- `packet.is_weekend`, `packet.is_business_hours`
- `packet.has_syn`, `packet.has_ack`, `packet.has_fin`, etc.
- `packet.is_suspicious_flags`
- `packet.src_is_private`, `packet.dst_is_private`

**Operators:**
- Comparison: `==`, `!=`, `<`, `>`, `<=`, `>=`
- Logical: `&&` (and), `||` (or), `!` (not)
- Arithmetic: `+`, `-`, `*`, `/`, `%`

**Functions:**
- `includes(string, substring)`
- `startsWith(string, prefix)`
- `endsWith(string, suffix)`

### Example Rules

**Detect Telnet Usage:**
```javascript
packet.dst_port == 23
```

**Detect Large Transfers:**
```javascript
packet.bytes > 50000
```

**Detect Weekend Activity:**
```javascript
packet.is_weekend == true && packet.bytes > 10000
```

**Detect Port Scanning:**
```javascript
packet.bytes < 100 && packet.has_syn && !packet.has_ack
```

**Detect RDP Brute Force:**
```javascript
packet.dst_port == 3389 && packet.packets > 50
```

### Editing Rules

1. Click "Edit" on any rule
2. Modify fields as needed
3. Click "Save Rule"

### Enabling/Disabling Rules

1. Click "Enable" or "Disable" on any rule
2. Disabled rules are not evaluated
3. Useful for temporarily turning off rules

### Deleting Rules

1. Click "Delete" on any rule
2. Confirm the action
3. Rule is permanently removed

---

## Settings & Administration

### General Settings

**Alert Retention**
- Days to keep alerts before automatic deletion
- Range: 1-365 days
- Default: 30 days

**Maximum Alerts**
- Maximum number of alerts to store
- Range: 100-100,000
- Default: 10,000
- Oldest alerts are deleted when limit is reached

**Session Timeout**
- Minutes of inactivity before automatic logout
- Range: 5-1440 minutes
- Default: 30 minutes

**ML Confidence Threshold**
- Minimum confidence for ML-based alerts
- Range: 0.0-1.0
- Default: 0.5
- Higher values = fewer false positives, more false negatives

### Backup & Restore

**Export Data**
1. Click "Export Data"
2. JSON file downloads automatically
3. Contains all users, settings, models, rules, alerts, and audit logs

**Import Data**
1. Click "Import Data"
2. Select previously exported JSON file
3. Confirm replacement of current data
4. Application reloads with imported data

**Use Cases:**
- Backup before demonstrations
- Transfer data between browsers
- Archive historical data
- Share configurations with colleagues

### Reset Application

**Warning**: This deletes ALL data permanently!

1. Click "Reset Application"
2. Confirm twice
3. All data is deleted
4. Application returns to initial setup state

**Use Cases:**
- Clean slate after demonstrations
- Remove all test data
- Start fresh configuration

### Storage Information

View current localStorage usage:
- Displayed in KB
- Browser limit typically 5-10 MB
- Export data if approaching limit

---

## Best Practices

### For Demonstrations

1. **Prepare Ahead**
   - Create admin account
   - Load default rules
   - Upload sample models
   - Generate initial synthetic data

2. **Show Features Progressively**
   - Start with dashboard overview
   - Demonstrate data ingestion
   - Show rule-based detection
   - Add ML model
   - Compare detection methods

3. **Use Realistic Scenarios**
   - Port scan detection
   - Brute force attempts
   - Data exfiltration
   - Insider threats

4. **Clean Up After**
   - Export data if needed
   - Reset application
   - Clear browser cache

### For Learning

1. **Start Simple**
   - Create basic rules first
   - Understand feature extraction
   - Test with synthetic data
   - Gradually add complexity

2. **Experiment**
   - Try different rule conditions
   - Compare model types
   - Adjust thresholds
   - Analyze false positives/negatives

3. **Document Findings**
   - Export alerts for analysis
   - Note effective rules
   - Track model performance
   - Record lessons learned

### For Development

1. **Test Thoroughly**
   - Test all features
   - Try edge cases
   - Verify data persistence
   - Check cross-browser compatibility

2. **Monitor Performance**
   - Watch storage usage
   - Check processing speed
   - Optimize large datasets
   - Profile memory usage

3. **Maintain Security**
   - Use strong passwords
   - Don't store sensitive data
   - Clear data regularly
   - Export backups

### Common Workflows

**Workflow 1: Quick Demo**
1. Login
2. Generate 100 synthetic records (20% malicious)
3. View dashboard
4. Show alerts
5. Demonstrate rule creation
6. Export results

**Workflow 2: Model Comparison**
1. Upload multiple models
2. Generate test dataset
3. Activate model 1
4. Run evaluation
5. Activate model 2
6. Run evaluation
7. Compare metrics

**Workflow 3: Custom Detection**
1. Upload real network data
2. Review initial alerts
3. Create custom rules for specific threats
4. Tune confidence thresholds
5. Export refined alerts
6. Document rule effectiveness

---

## Troubleshooting

**Problem**: Can't login after creating account
- **Solution**: Check password, ensure minimum 6 characters

**Problem**: No alerts generated
- **Solution**: Ensure rules are enabled, check data format

**Problem**: Model not detecting threats
- **Solution**: Activate model, check confidence threshold

**Problem**: Storage quota exceeded
- **Solution**: Reduce max alerts, clear old data, export and reset

**Problem**: Charts not displaying
- **Solution**: Refresh page, check browser console for errors

**Problem**: Import fails
- **Solution**: Verify JSON format, ensure valid export file

---

## Keyboard Shortcuts

- `Ctrl/Cmd + S`: Save current form (where applicable)
- `Escape`: Close modals
- `Tab`: Navigate between fields

---

## Support & Feedback

This is an educational demonstration tool. For issues or suggestions:
- Check the README.md for technical details
- Review browser console for error messages
- Ensure using a modern browser (Chrome, Firefox, Edge)

---

**Happy Detecting! 🛡️**
