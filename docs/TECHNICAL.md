# ML-IDS Demo - Technical Documentation

## Architecture Overview

### System Design

```
┌─────────────────────────────────────────────────────────────┐
│                         Browser                              │
│  ┌───────────────────────────────────────────────────────┐  │
│  │                    UI Layer (ui.js)                    │  │
│  └───────────────────────────────────────────────────────┘  │
│                            ↕                                 │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┐  │
│  │  Auth    │  Ingest  │ Detector │  Model   │  Rules   │  │
│  │  Module  │  Module  │  Module  │  Module  │  Module  │  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┘  │
│                            ↕                                 │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Storage Layer (storage.js)                │  │
│  └───────────────────────────────────────────────────────┘  │
│                            ↕                                 │
│  ┌───────────────────────────────────────────────────────┐  │
│  │                   localStorage                         │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### Module Responsibilities

**storage.js**
- localStorage abstraction
- CRUD operations
- Data serialization/deserialization
- Quota management
- Audit logging

**auth.js**
- User authentication
- Password hashing (bcrypt)
- Session management
- Timeout handling

**ingest.js**
- File parsing (CSV/JSON)
- Synthetic data generation
- Column mapping
- Data validation

**extractor.js**
- Feature extraction (36+ features)
- Feature normalization
- Statistical calculations
- Feature vector generation

**rules.js**
- Rule management
- Expression parsing (jsep)
- Safe evaluation
- Pattern matching

**model.js**
- Model management
- ML inference
- Model evaluation
- Multiple model types support

**detector.js**
- Detection orchestration
- Alert generation
- Alert management
- Statistics aggregation

**ui.js / ui-handlers.js**
- DOM manipulation
- Event handling
- Chart rendering
- User interactions

---

## Data Models

### Storage Schema

```javascript
{
  users: [
    {
      id: string,
      username: string,
      password: string,  // bcrypt hash
      role: string,
      createdAt: ISO8601
    }
  ],
  settings: {
    alertRetention: number,
    maxAlerts: number,
    sessionTimeout: number,
    confidenceThreshold: number,
    initialized: boolean
  },
  models: [
    {
      id: string,
      name: string,
      type: string,
      description: string,
      weights: object,
      parameters: object,
      metadata: object,
      active: boolean,
      createdAt: ISO8601,
      accuracy: number,
      precision: number,
      recall: number,
      f1Score: number
    }
  ],
  rules: [
    {
      id: string,
      name: string,
      description: string,
      condition: string,
      severity: string,
      enabled: boolean,
      createdAt: ISO8601,
      updatedAt: ISO8601,
      matchCount: number
    }
  ],
  features: [],
  alerts: [
    {
      id: string,
      timestamp: ISO8601,
      type: string,  // 'rule' | 'ml'
      severity: string,  // 'critical' | 'high' | 'medium' | 'low'
      ruleName: string,
      ruleId: string,
      modelName: string,
      description: string,
      confidence: number,
      srcIP: string,
      dstIP: string,
      srcPort: number,
      dstPort: number,
      protocol: string,
      status: string,  // 'new' | 'acknowledged' | 'suppressed'
      acknowledged: boolean,
      suppressed: boolean,
      packet: object,
      features: object
    }
  ],
  audit: [
    {
      id: string,
      timestamp: ISO8601,
      action: string,
      details: object,
      user: string
    }
  ],
  session: {
    username: string,
    role: string,
    loginTime: ISO8601,
    expiresAt: ISO8601
  }
}
```

---

## Feature Extraction

### Feature Categories

**Time-based Features (4)**
- `hour`: Hour of day (0-23)
- `day_of_week`: Day of week (0-6)
- `is_weekend`: Boolean
- `is_business_hours`: Boolean (9am-5pm)

**IP-based Features (6)**
- `src_is_private`: Source IP is private
- `dst_is_private`: Destination IP is private
- `src_ip_class`: IP class (A/B/C/D/E)
- `dst_ip_class`: IP class
- `same_subnet`: Same /24 subnet

**Port-based Features (6)**
- `src_port_is_privileged`: Port < 1024
- `dst_port_is_privileged`: Port < 1024
- `src_port_is_ephemeral`: Port >= 49152
- `dst_port_is_ephemeral`: Port >= 49152
- `dst_port_is_common`: In common ports list
- `dst_port_category`: web/mail/database/remote/dns/file/other

**Protocol Features (4)**
- `is_tcp`: Boolean
- `is_udp`: Boolean
- `is_icmp`: Boolean
- `protocol_encoded`: Numeric encoding

**Traffic Features (6)**
- `bytes_per_packet`: bytes / packets
- `bytes_per_second`: bytes / duration
- `packets_per_second`: packets / duration
- `is_small_traffic`: bytes < 100
- `is_large_traffic`: bytes > 10000

**Flag Features (8)**
- `has_syn`: Boolean
- `has_ack`: Boolean
- `has_fin`: Boolean
- `has_rst`: Boolean
- `has_psh`: Boolean
- `has_urg`: Boolean
- `flag_count`: Number of flags
- `is_suspicious_flags`: Suspicious combinations

**Statistical Features (2)**
- `entropy_estimate`: Estimated entropy
- `is_anomalous_size`: Anomalous packet size
- `is_anomalous_duration`: Anomalous duration

**Total: 36 features**

### Feature Vector

Features are converted to a numeric vector for ML:
- Numeric features: used as-is
- Boolean features: converted to 0/1
- Categorical features: one-hot encoded or label encoded

---

## Detection Pipeline

### Flow Diagram

```
Input Data
    ↓
Parse & Validate
    ↓
Extract Features (36+)
    ↓
┌───────────────┬───────────────┐
│  Rule Engine  │  ML Model     │
│  Evaluation   │  Inference    │
└───────────────┴───────────────┘
    ↓               ↓
    └───────┬───────┘
            ↓
    Generate Alerts
            ↓
    Apply Severity
            ↓
    Store in localStorage
            ↓
    Update Dashboard
```

### Processing Steps

1. **Ingestion**
   - Parse CSV/JSON or generate synthetic
   - Validate required fields
   - Map columns to standard schema

2. **Feature Extraction**
   - Extract time features from timestamp
   - Analyze IP addresses
   - Categorize ports
   - Calculate traffic metrics
   - Detect flag patterns

3. **Rule Evaluation**
   - Parse rule conditions with jsep
   - Evaluate against packet features
   - Collect matching rules

4. **ML Inference**
   - Convert features to vector
   - Run through active model
   - Get prediction and confidence

5. **Alert Generation**
   - Create alerts from rule matches
   - Create alerts from ML predictions (if confidence > threshold)
   - Assign severity levels
   - Add metadata

6. **Storage**
   - Persist alerts to localStorage
   - Apply retention policy
   - Update statistics

---

## ML Model Support

### Logistic Regression

**Format:**
```javascript
{
  type: "logistic",
  weights: {
    coefficients: [w1, w2, ..., wn],
    intercept: b
  }
}
```

**Prediction:**
```
z = b + Σ(wi * xi)
p = 1 / (1 + e^(-z))
prediction = p > 0.5 ? 1 : 0
```

### Decision Tree

**Format:**
```javascript
{
  type: "decision_tree",
  weights: {
    tree: {
      feature: index,
      threshold: value,
      left: {...},
      right: {...},
      leaf: boolean,
      value: 0 or 1
    }
  }
}
```

**Prediction:**
- Traverse tree based on feature values
- Return leaf node value

### Random Forest

**Format:**
```javascript
{
  type: "random_forest",
  weights: {
    trees: [tree1, tree2, ..., treeN]
  }
}
```

**Prediction:**
- Get prediction from each tree
- Majority vote
- Confidence = votes / total_trees

### Neural Network

**Format:**
```javascript
{
  type: "neural_network",
  weights: {
    layers: [
      {
        weights: [[w11, w12, ...], ...],
        biases: [b1, b2, ...],
        activation: "relu" | "sigmoid" | "tanh"
      }
    ]
  }
}
```

**Prediction:**
- Forward pass through layers
- Apply activation functions
- Output layer gives probability

---

## Rule Engine

### Expression Parsing

Uses **jsep** (JavaScript Expression Parser) for safe evaluation:
- No `eval()` - prevents code injection
- Whitelist of allowed functions
- AST-based evaluation

### Supported Expressions

**Binary Operators:**
- `==`, `===`, `!=`, `!==`
- `<`, `>`, `<=`, `>=`
- `+`, `-`, `*`, `/`, `%`

**Logical Operators:**
- `&&` (AND)
- `||` (OR)
- `!` (NOT)

**Functions:**
- `includes(str, search)`
- `startsWith(str, prefix)`
- `endsWith(str, suffix)`
- `toLowerCase(str)`
- `toUpperCase(str)`
- `match(str, pattern)`
- `abs(x)`, `min(...)`, `max(...)`

### Evaluation Process

1. Parse condition string to AST
2. Recursively evaluate AST nodes
3. Resolve packet field references
4. Apply operators and functions
5. Return boolean result

---

## Security Considerations

### Implemented Protections

**Authentication:**
- bcrypt password hashing (10 rounds)
- Session timeout
- Activity-based session extension

**Input Validation:**
- File type checking
- JSON schema validation
- Rule syntax validation
- Feature bounds checking

**Expression Safety:**
- No eval() usage
- Whitelisted functions only
- AST-based evaluation
- Sandboxed execution

**XSS Prevention:**
- HTML escaping in UI
- Sanitized user inputs
- Content Security Policy headers (if served)

### Known Limitations

**localStorage Security:**
- Not encrypted
- Accessible via browser DevTools
- Shared across same origin
- No server-side validation

**Client-Side Only:**
- No network isolation
- No true packet capture
- Simulated environment
- Educational use only

**Recommendations:**
- Never use for production security
- Don't store sensitive data
- Clear data after demos
- Use strong passwords even for demos

---

## Performance Optimization

### Batch Processing

```javascript
// Process in batches to prevent blocking
const batchSize = 100;
for (let i = 0; i < records.length; i += batchSize) {
  const batch = records.slice(i, i + batchSize);
  processBatch(batch);
  await yield(); // Prevent UI freeze
}
```

### Storage Optimization

- Automatic cleanup of old alerts
- Configurable retention policies
- Alert count limits
- Audit log rotation

### UI Optimization

- Chart.js for efficient rendering
- Virtual scrolling for large lists
- Debounced search inputs
- Lazy loading of views

---

## Browser Compatibility

### Tested Browsers

- Chrome 90+
- Firefox 88+
- Edge 90+
- Safari 14+ (limited testing)

### Required Features

- ES6 modules
- localStorage
- Fetch API
- Promises/async-await
- Canvas (for charts)

### Polyfills

Not required for modern browsers. If supporting older browsers:
- Promise polyfill
- Fetch polyfill
- ES6 features transpilation

---

## Testing Strategy

### Unit Testing

Test individual modules:
- Feature extraction accuracy
- Rule evaluation correctness
- Model prediction logic
- Storage operations

### Integration Testing

Test module interactions:
- Ingest → Extract → Detect pipeline
- Alert generation and storage
- Model activation and switching
- Rule creation and evaluation

### E2E Testing

Test complete workflows:
- User registration and login
- Data upload and processing
- Alert viewing and management
- Model upload and evaluation
- Settings and backup

### Manual QA

- Cross-browser testing
- Accessibility testing
- Performance testing
- Storage quota testing
- Offline functionality

---

## Deployment

### Static Hosting

Can be deployed to any static host:
- GitHub Pages
- Netlify
- Vercel
- AWS S3 + CloudFront
- Azure Static Web Apps

### Local Development

```bash
# Simple HTTP server
python -m http.server 8000

# Or with Node.js
npx http-server

# Or with PHP
php -S localhost:8000
```

### Production Considerations

If deploying publicly:
- Add Content Security Policy
- Enable HTTPS
- Add rate limiting (if server-side)
- Implement proper error logging
- Add analytics (optional)

---

## Extension Ideas

### Additional Features

1. **Advanced ML Models**
   - SVM support
   - Ensemble methods
   - Deep learning (TensorFlow.js)

2. **Enhanced Visualization**
   - Network topology graphs
   - Geo-location mapping
   - Time-series analysis
   - Correlation matrices

3. **Real-time Capture**
   - Browser extension for packet capture
   - WebSocket integration
   - Live traffic monitoring

4. **Advanced Analytics**
   - Anomaly detection
   - Behavioral analysis
   - Threat intelligence integration
   - MITRE ATT&CK mapping

5. **Collaboration**
   - Multi-user support
   - Shared workspaces
   - Comment system
   - Case management

### Code Improvements

- TypeScript migration
- Unit test coverage
- E2E test automation
- Performance profiling
- Code splitting
- Service Worker for offline

---

## API Reference

### Storage API

```javascript
storage.init()
storage.load()
storage.save(state)
storage.get(section)
storage.update(section, data)
storage.add(section, item)
storage.remove(section, predicate)
storage.updateItem(section, predicate, updates)
storage.export()
storage.import(jsonString)
storage.reset()
storage.getSize()
storage.cleanup()
storage.addAudit(action, details)
```

### Auth API

```javascript
auth.isInitialized()
auth.setupAdmin(username, password)
auth.login(username, password)
auth.logout()
auth.getSession()
auth.isAuthenticated()
auth.extendSession()
auth.changePassword(username, oldPassword, newPassword)
```

### Detector API

```javascript
detector.detect(packet)
detector.detectBatch(packets, onProgress)
detector.getAlerts()
detector.getFilteredAlerts(filters)
detector.getAlert(alertId)
detector.acknowledgeAlert(alertId)
detector.suppressAlert(alertId)
detector.clearAlerts()
detector.exportAlerts(format)
detector.getStatistics()
detector.getTimelineData(hours)
```

### Model API

```javascript
mlModel.addModel(modelData)
mlModel.activateModel(modelId)
mlModel.deleteModel(modelId)
mlModel.predict(features)
mlModel.predictBatch(featuresArray)
mlModel.evaluate(testData)
mlModel.getModels()
mlModel.getActiveModel()
```

### Rules API

```javascript
rulesEngine.addRule(rule)
rulesEngine.updateRule(ruleId, updates)
rulesEngine.deleteRule(ruleId)
rulesEngine.toggleRule(ruleId)
rulesEngine.evaluate(packet)
rulesEngine.evaluateBatch(packets)
rulesEngine.getRules()
rulesEngine.getRule(ruleId)
rulesEngine.importRules(rulesArray)
rulesEngine.exportRules()
```

---

## Changelog

### Version 1.0.0 (October 2025)
- Initial release
- Core detection engine
- Rule-based detection
- ML model support
- Dashboard and charts
- Alert management
- Settings and backup

---

## License & Credits

Educational demonstration project.

**Dependencies:**
- bcrypt.js (MIT)
- PapaParse (MIT)
- Chart.js (MIT)
- jsep (MIT)
