// UI Handlers - Additional UI methods
import { ui } from './ui.js';
import ingest from './ingest.js';
import extractor from './extractor.js';
import detector from './detector.js';
import mlModel from './model.js';
import rulesEngine from './rules.js';
import storage from './storage.js';

// File upload handler
ui.handleFileUpload = async function() {
    const fileInput = document.getElementById('file-upload');
    const file = fileInput.files[0];
    
    if (!file) {
        this.showToast('Please select a file', 'error');
        return;
    }

    try {
        this.showProgress('Parsing file...');
        const parsed = await ingest.parseFile(file);
        
        // Show column mapping
        this.showColumnMapping(parsed.columns, parsed.data);
        
    } catch (error) {
        this.showToast(error.message, 'error');
        this.hideProgress();
    }
};

// Show column mapping
ui.showColumnMapping = function(columns, data) {
    const container = document.getElementById('column-mapping');
    const fieldsContainer = document.getElementById('mapping-fields');
    
    const suggestedMapping = ingest.suggestMapping(columns);
    
    const standardFields = ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'bytes', 'packets', 'duration', 'flags'];
    
    fieldsContainer.innerHTML = standardFields.map(field => `
        <div class="form-group">
            <label for="map-${field}">${field.replace('_', ' ').toUpperCase()}</label>
            <select id="map-${field}" class="filter-select">
                <option value="">-- Not mapped --</option>
                ${columns.map(col => `
                    <option value="${col}" ${suggestedMapping[field] === col ? 'selected' : ''}>${col}</option>
                `).join('')}
            </select>
        </div>
    `).join('');
    
    container.classList.remove('hidden');
    
    // Store data for later processing
    this.uploadedData = data;
    this.uploadedColumns = columns;
};

// Apply mapping and process
ui.applyMapping = async function() {
    const mapping = {};
    const standardFields = ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'bytes', 'packets', 'duration', 'flags'];
    
    for (const field of standardFields) {
        const value = document.getElementById(`map-${field}`).value;
        if (value) {
            mapping[field] = value;
        }
    }
    
    try {
        this.showProgress('Processing data...');
        
        // Apply mapping
        const mappedData = ingest.applyMapping(this.uploadedData, mapping);
        
        // Extract features and detect
        let processed = 0;
        const total = mappedData.length;
        
        for (let i = 0; i < mappedData.length; i++) {
            const record = mappedData[i];
            detector.detect(record);
            processed++;
            
            if (processed % 10 === 0) {
                this.updateProgress(processed / total);
            }
        }
        
        this.hideProgress();
        this.showIngestResults(total, processed);
        this.showToast(`Processed ${processed} records successfully!`, 'success');
        
    } catch (error) {
        this.hideProgress();
        this.showToast(error.message, 'error');
    }
};

// Generate synthetic data
ui.generateSynthetic = async function() {
    const count = parseInt(document.getElementById('synthetic-count').value);
    const maliciousRatio = parseInt(document.getElementById('malicious-ratio').value) / 100;
    
    try {
        this.showProgress('Generating synthetic data...');
        
        const { data } = ingest.generateSynthetic(count, maliciousRatio);
        
        // Process through detector
        let processed = 0;
        for (let i = 0; i < data.length; i++) {
            detector.detect(data[i]);
            processed++;
            
            if (processed % 10 === 0) {
                this.updateProgress(processed / data.length);
            }
        }
        
        this.hideProgress();
        this.showIngestResults(count, processed);
        this.showToast(`Generated and processed ${processed} records!`, 'success');
        
    } catch (error) {
        this.hideProgress();
        this.showToast(error.message, 'error');
    }
};

// Show progress
ui.showProgress = function(message) {
    const container = document.getElementById('ingest-progress');
    const text = document.getElementById('progress-text');
    const fill = document.getElementById('progress-fill');
    
    container.classList.remove('hidden');
    text.textContent = message;
    fill.style.width = '0%';
};

// Update progress
ui.updateProgress = function(percent) {
    const fill = document.getElementById('progress-fill');
    const text = document.getElementById('progress-text');
    
    fill.style.width = `${percent * 100}%`;
    text.textContent = `Processing... ${Math.round(percent * 100)}%`;
};

// Hide progress
ui.hideProgress = function() {
    document.getElementById('ingest-progress').classList.add('hidden');
};

// Show ingest results
ui.showIngestResults = function(total, processed) {
    const container = document.getElementById('ingest-results');
    const summary = document.getElementById('ingest-summary');
    
    summary.innerHTML = `
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Records</div>
                <div class="stat-value">${total}</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Processed</div>
                <div class="stat-value">${processed}</div>
            </div>
        </div>
    `;
    
    container.classList.remove('hidden');
};

// Export alerts
ui.exportAlerts = function() {
    const csv = detector.exportAlerts('csv');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `alerts_${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    
    this.showToast('Alerts exported successfully', 'success');
};

// Clear alerts
ui.clearAlerts = function() {
    if (!confirm('Are you sure you want to clear all alerts? This cannot be undone.')) {
        return;
    }
    
    detector.clearAlerts();
    this.loadAlerts();
    this.showToast('All alerts cleared', 'success');
};

// Load models
ui.loadModels = function() {
    const models = mlModel.getModels();
    const container = document.getElementById('models-list');
    
    if (models.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">🤖</div>
                <h3>No Models Yet</h3>
                <p>Upload a machine learning model to get started with ML-based detection.</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = models.map(model => `
        <div class="model-card ${model.active ? 'active' : ''}">
            <h4>${this.escapeHtml(model.name)}</h4>
            <span class="model-type">${model.type}</span>
            <p class="model-meta">
                ${model.description || 'No description'}<br>
                <small>Created: ${new Date(model.createdAt).toLocaleDateString()}</small>
                ${model.accuracy ? `<br><small>Accuracy: ${(model.accuracy * 100).toFixed(1)}%</small>` : ''}
            </p>
            <div class="model-actions">
                ${!model.active ? `<button class="btn btn-primary btn-small" onclick="ui.activateModel('${model.id}')">Activate</button>` : '<span class="status-badge status-acknowledged">Active</span>'}
                <button class="btn btn-danger btn-small" onclick="ui.deleteModel('${model.id}')">Delete</button>
            </div>
        </div>
    `).join('');
};

// Show model upload
ui.showModelUpload = function() {
    document.getElementById('model-upload-section').classList.remove('hidden');
};

// Hide model upload
ui.hideModelUpload = function() {
    document.getElementById('model-upload-section').classList.add('hidden');
    document.getElementById('model-upload-form').reset();
};

// Handle model upload
ui.handleModelUpload = async function() {
    const name = document.getElementById('model-name').value;
    const type = document.getElementById('model-type').value;
    const description = document.getElementById('model-description').value;
    const fileInput = document.getElementById('model-file');
    const file = fileInput.files[0];
    
    if (!file) {
        this.showToast('Please select a model file', 'error');
        return;
    }
    
    try {
        const text = await file.text();
        const modelData = JSON.parse(text);
        
        const model = mlModel.addModel({
            name,
            type,
            description,
            weights: modelData.weights || modelData,
            parameters: modelData.parameters || {},
            metadata: modelData.metadata || {}
        });
        
        this.hideModelUpload();
        this.loadModels();
        this.showToast('Model uploaded successfully!', 'success');
        
    } catch (error) {
        this.showToast(`Upload failed: ${error.message}`, 'error');
    }
};

// Activate model
ui.activateModel = function(modelId) {
    try {
        mlModel.activateModel(modelId);
        this.loadModels();
        this.showToast('Model activated', 'success');
    } catch (error) {
        this.showToast(error.message, 'error');
    }
};

// Delete model
ui.deleteModel = function(modelId) {
    if (!confirm('Are you sure you want to delete this model?')) {
        return;
    }
    
    try {
        mlModel.deleteModel(modelId);
        this.loadModels();
        this.showToast('Model deleted', 'success');
    } catch (error) {
        this.showToast(error.message, 'error');
    }
};

// Run evaluation
ui.runEvaluation = async function() {
    const fileInput = document.getElementById('eval-file');
    const file = fileInput.files[0];
    
    if (!file) {
        this.showToast('Please select a test dataset', 'error');
        return;
    }
    
    if (!mlModel.getActiveModel()) {
        this.showToast('Please activate a model first', 'error');
        return;
    }
    
    try {
        const parsed = await ingest.parseFile(file);
        const metrics = mlModel.evaluate(parsed.data);
        
        const resultsDiv = document.getElementById('evaluation-results');
        const metricsDiv = document.getElementById('metrics-display');
        
        metricsDiv.innerHTML = `
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-label">Accuracy</div>
                    <div class="stat-value">${(metrics.accuracy * 100).toFixed(1)}%</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Precision</div>
                    <div class="stat-value">${(metrics.precision * 100).toFixed(1)}%</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Recall</div>
                    <div class="stat-value">${(metrics.recall * 100).toFixed(1)}%</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">F1 Score</div>
                    <div class="stat-value">${(metrics.f1Score * 100).toFixed(1)}%</div>
                </div>
            </div>
            <div class="detail-row">
                <div class="detail-label">True Positives</div>
                <div class="detail-value">${metrics.truePositives}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">True Negatives</div>
                <div class="detail-value">${metrics.trueNegatives}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">False Positives</div>
                <div class="detail-value">${metrics.falsePositives}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">False Negatives</div>
                <div class="detail-value">${metrics.falseNegatives}</div>
            </div>
        `;
        
        resultsDiv.classList.remove('hidden');
        this.showToast('Evaluation complete!', 'success');
        
    } catch (error) {
        this.showToast(`Evaluation failed: ${error.message}`, 'error');
    }
};

// Load rules
ui.loadRules = function() {
    const rules = rulesEngine.getRules();
    const container = document.getElementById('rules-list');
    
    if (rules.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">📋</div>
                <h3>No Rules Yet</h3>
                <p>Create detection rules to identify suspicious network activity.</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = rules.map(rule => `
        <div class="rule-card ${!rule.enabled ? 'disabled' : ''}">
            <div class="rule-header">
                <div>
                    <h4>${this.escapeHtml(rule.name)}</h4>
                    <p>${this.escapeHtml(rule.description)}</p>
                    <span class="severity-badge severity-${rule.severity}">${rule.severity}</span>
                </div>
            </div>
            <div class="rule-condition">
                <code>${this.escapeHtml(rule.condition)}</code>
            </div>
            <div class="rule-meta">
                <small>Matches: ${rule.matchCount || 0} | Created: ${new Date(rule.createdAt).toLocaleDateString()}</small>
            </div>
            <div class="rule-actions">
                <button class="btn btn-small btn-secondary" onclick="ui.toggleRule('${rule.id}')">${rule.enabled ? 'Disable' : 'Enable'}</button>
                <button class="btn btn-small btn-secondary" onclick="ui.editRule('${rule.id}')">Edit</button>
                <button class="btn btn-small btn-danger" onclick="ui.deleteRule('${rule.id}')">Delete</button>
            </div>
        </div>
    `).join('');
};

// Show rule editor
ui.showRuleEditor = function(ruleId = null) {
    const editor = document.getElementById('rule-editor');
    const form = document.getElementById('rule-form');
    const title = document.getElementById('rule-editor-title');
    
    if (ruleId) {
        const rule = rulesEngine.getRule(ruleId);
        if (!rule) return;
        
        title.textContent = 'Edit Rule';
        document.getElementById('rule-id').value = rule.id;
        document.getElementById('rule-name').value = rule.name;
        document.getElementById('rule-description').value = rule.description;
        document.getElementById('rule-condition').value = rule.condition;
        document.getElementById('rule-severity').value = rule.severity;
        document.getElementById('rule-enabled').checked = rule.enabled;
    } else {
        title.textContent = 'Add New Rule';
        form.reset();
        document.getElementById('rule-id').value = '';
    }
    
    editor.classList.remove('hidden');
    editor.scrollIntoView({ behavior: 'smooth' });
};

// Hide rule editor
ui.hideRuleEditor = function() {
    document.getElementById('rule-editor').classList.add('hidden');
    document.getElementById('rule-form').reset();
};

// Handle rule save
ui.handleRuleSave = function() {
    const ruleId = document.getElementById('rule-id').value;
    const ruleData = {
        name: document.getElementById('rule-name').value,
        description: document.getElementById('rule-description').value,
        condition: document.getElementById('rule-condition').value,
        severity: document.getElementById('rule-severity').value,
        enabled: document.getElementById('rule-enabled').checked
    };
    
    try {
        if (ruleId) {
            rulesEngine.updateRule(ruleId, ruleData);
            this.showToast('Rule updated successfully', 'success');
        } else {
            rulesEngine.addRule(ruleData);
            this.showToast('Rule created successfully', 'success');
        }
        
        this.hideRuleEditor();
        this.loadRules();
        
    } catch (error) {
        this.showToast(error.message, 'error');
    }
};

// Edit rule
ui.editRule = function(ruleId) {
    this.showRuleEditor(ruleId);
};

// Toggle rule
ui.toggleRule = function(ruleId) {
    try {
        rulesEngine.toggleRule(ruleId);
        this.loadRules();
        this.showToast('Rule toggled', 'success');
    } catch (error) {
        this.showToast(error.message, 'error');
    }
};

// Delete rule
ui.deleteRule = function(ruleId) {
    if (!confirm('Are you sure you want to delete this rule?')) {
        return;
    }
    
    try {
        rulesEngine.deleteRule(ruleId);
        this.loadRules();
        this.showToast('Rule deleted', 'success');
    } catch (error) {
        this.showToast(error.message, 'error');
    }
};

// Load settings
ui.loadSettings = function() {
    const settings = storage.get('settings');
    
    if (settings) {
        document.getElementById('alert-retention').value = settings.alertRetention;
        document.getElementById('max-alerts').value = settings.maxAlerts;
        document.getElementById('session-timeout').value = settings.sessionTimeout;
        document.getElementById('confidence-threshold').value = settings.confidenceThreshold;
    }
    
    // Update storage info
    const size = storage.getSize();
    document.getElementById('storage-used').textContent = `${(size / 1024).toFixed(2)} KB`;
};

// Save settings
ui.saveSettings = function() {
    const settings = {
        alertRetention: parseInt(document.getElementById('alert-retention').value),
        maxAlerts: parseInt(document.getElementById('max-alerts').value),
        sessionTimeout: parseInt(document.getElementById('session-timeout').value),
        confidenceThreshold: parseFloat(document.getElementById('confidence-threshold').value),
        initialized: true
    };
    
    storage.update('settings', settings);
    detector.confidenceThreshold = settings.confidenceThreshold;
    
    this.showToast('Settings saved successfully', 'success');
};

// Export data
ui.exportData = function() {
    const data = storage.export();
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ml_ids_backup_${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
    
    this.showToast('Data exported successfully', 'success');
};

// Import data
ui.importData = async function(file) {
    if (!file) return;
    
    if (!confirm('Importing will replace all current data. Continue?')) {
        return;
    }
    
    try {
        const text = await file.text();
        const success = storage.import(text);
        
        if (success) {
            this.showToast('Data imported successfully! Reloading...', 'success');
            setTimeout(() => window.location.reload(), 1000);
        } else {
            this.showToast('Import failed', 'error');
        }
    } catch (error) {
        this.showToast(`Import failed: ${error.message}`, 'error');
    }
};

// Reset app
ui.resetApp = function() {
    if (!confirm('This will delete ALL data and reset the application. This cannot be undone. Continue?')) {
        return;
    }
    
    if (!confirm('Are you absolutely sure? This is your last warning!')) {
        return;
    }
    
    storage.reset();
    this.showToast('Application reset. Reloading...', 'success');
    setTimeout(() => window.location.reload(), 1000);
};

// Add event listener for apply mapping button
document.getElementById('apply-mapping')?.addEventListener('click', () => {
    ui.applyMapping();
});

// Export empty object to make this a valid ES6 module
export {};
