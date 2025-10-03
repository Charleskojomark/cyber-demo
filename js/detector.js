// Detection Engine - Combines rules and ML
import storage from './storage.js';
import rulesEngine from './rules.js';
import mlModel from './model.js';
import extractor from './extractor.js';

export class Detector {
    constructor() {
        this.confidenceThreshold = 0.5;
        this.loadSettings();
    }

    // Load settings
    loadSettings() {
        const settings = storage.get('settings');
        if (settings) {
            this.confidenceThreshold = settings.confidenceThreshold || 0.5;
        }
    }

    // Detect threats in a single packet
    detect(packet) {
        const results = {
            packet,
            features: null,
            ruleMatches: [],
            mlPrediction: null,
            alerts: [],
            isThreat: false
        };

        // Extract features
        results.features = extractor.extractFeatures(packet);

        // Run rule-based detection
        results.ruleMatches = rulesEngine.evaluate(results.features);

        // Run ML-based detection if model is active
        try {
            const activeModel = mlModel.getActiveModel();
            if (activeModel) {
                results.mlPrediction = mlModel.predict(results.features);
            }
        } catch (error) {
            console.error('ML prediction error:', error);
        }

        // Generate alerts
        results.alerts = this.generateAlerts(results);
        results.isThreat = results.alerts.length > 0;

        // Store alerts
        if (results.alerts.length > 0) {
            this.storeAlerts(results.alerts);
        }

        return results;
    }

    // Generate alerts from detection results
    generateAlerts(results) {
        const alerts = [];

        // Alerts from rule matches
        for (const match of results.ruleMatches) {
            alerts.push({
                id: storage.generateId(),
                timestamp: new Date().toISOString(),
                type: 'rule',
                severity: match.severity,
                ruleName: match.ruleName,
                ruleId: match.ruleId,
                description: match.description || `Rule triggered: ${match.ruleName}`,
                srcIP: results.packet.src_ip,
                dstIP: results.packet.dst_ip,
                srcPort: results.packet.src_port,
                dstPort: results.packet.dst_port,
                protocol: results.packet.protocol,
                status: 'new',
                acknowledged: false,
                suppressed: false,
                packet: results.packet,
                features: results.features
            });
        }

        // Alert from ML prediction
        if (results.mlPrediction && 
            results.mlPrediction.prediction === 1 && 
            results.mlPrediction.confidence >= this.confidenceThreshold) {
            
            const severity = this.getSeverityFromConfidence(results.mlPrediction.confidence);
            
            alerts.push({
                id: storage.generateId(),
                timestamp: new Date().toISOString(),
                type: 'ml',
                severity,
                modelName: mlModel.getActiveModel()?.name,
                description: `ML model detected potential threat (confidence: ${(results.mlPrediction.confidence * 100).toFixed(1)}%)`,
                confidence: results.mlPrediction.confidence,
                srcIP: results.packet.src_ip,
                dstIP: results.packet.dst_ip,
                srcPort: results.packet.src_port,
                dstPort: results.packet.dst_port,
                protocol: results.packet.protocol,
                status: 'new',
                acknowledged: false,
                suppressed: false,
                packet: results.packet,
                features: results.features
            });
        }

        return alerts;
    }

    // Get severity based on ML confidence
    getSeverityFromConfidence(confidence) {
        if (confidence >= 0.9) return 'critical';
        if (confidence >= 0.75) return 'high';
        if (confidence >= 0.6) return 'medium';
        return 'low';
    }

    // Store alerts in storage
    storeAlerts(alerts) {
        const state = storage.load();
        if (!state) return;

        state.alerts.push(...alerts);

        // Apply retention policy
        const settings = state.settings;
        const maxAlerts = settings.maxAlerts || 10000;
        
        if (state.alerts.length > maxAlerts) {
            state.alerts = state.alerts.slice(-maxAlerts);
        }

        storage.save(state);
    }

    // Batch detection
    detectBatch(packets, onProgress) {
        const results = [];
        let processed = 0;

        for (const packet of packets) {
            const result = this.detect(packet);
            results.push(result);
            processed++;

            if (onProgress && processed % 10 === 0) {
                onProgress(processed / packets.length);
            }
        }

        return results;
    }

    // Get all alerts
    getAlerts() {
        return storage.get('alerts') || [];
    }

    // Get alerts with filters
    getFilteredAlerts(filters = {}) {
        let alerts = this.getAlerts();

        if (filters.severity) {
            alerts = alerts.filter(a => a.severity === filters.severity);
        }

        if (filters.status) {
            alerts = alerts.filter(a => a.status === filters.status);
        }

        if (filters.type) {
            alerts = alerts.filter(a => a.type === filters.type);
        }

        if (filters.search) {
            const search = filters.search.toLowerCase();
            alerts = alerts.filter(a => 
                a.description?.toLowerCase().includes(search) ||
                a.srcIP?.includes(search) ||
                a.dstIP?.includes(search) ||
                a.ruleName?.toLowerCase().includes(search)
            );
        }

        if (filters.startDate) {
            const start = new Date(filters.startDate);
            alerts = alerts.filter(a => new Date(a.timestamp) >= start);
        }

        if (filters.endDate) {
            const end = new Date(filters.endDate);
            alerts = alerts.filter(a => new Date(a.timestamp) <= end);
        }

        // Sort by timestamp (newest first)
        alerts.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

        return alerts;
    }

    // Get alert by ID
    getAlert(alertId) {
        const alerts = this.getAlerts();
        return alerts.find(a => a.id === alertId);
    }

    // Acknowledge alert
    acknowledgeAlert(alertId) {
        const success = storage.updateItem('alerts', 
            a => a.id === alertId,
            { status: 'acknowledged', acknowledged: true }
        );

        if (success) {
            storage.addAudit('alert_acknowledged', { alertId });
        }

        return success;
    }

    // Suppress alert
    suppressAlert(alertId) {
        const success = storage.updateItem('alerts',
            a => a.id === alertId,
            { status: 'suppressed', suppressed: true }
        );

        if (success) {
            storage.addAudit('alert_suppressed', { alertId });
        }

        return success;
    }

    // Clear all alerts
    clearAlerts() {
        storage.update('alerts', []);
        storage.addAudit('alerts_cleared', {});
        return true;
    }

    // Export alerts
    exportAlerts(format = 'json') {
        const alerts = this.getAlerts();

        if (format === 'json') {
            return JSON.stringify(alerts, null, 2);
        } else if (format === 'csv') {
            return this.alertsToCSV(alerts);
        }

        throw new Error(`Unsupported export format: ${format}`);
    }

    // Convert alerts to CSV
    alertsToCSV(alerts) {
        if (alerts.length === 0) return '';

        const headers = ['timestamp', 'type', 'severity', 'srcIP', 'dstIP', 'srcPort', 'dstPort', 'protocol', 'description', 'status'];
        const rows = [headers.join(',')];

        for (const alert of alerts) {
            const row = headers.map(h => {
                const value = alert[h] || '';
                return `"${String(value).replace(/"/g, '""')}"`;
            });
            rows.push(row.join(','));
        }

        return rows.join('\n');
    }

    // Get alert statistics
    getStatistics() {
        const alerts = this.getAlerts();

        const stats = {
            total: alerts.length,
            bySeverity: {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0
            },
            byType: {
                rule: 0,
                ml: 0
            },
            byStatus: {
                new: 0,
                acknowledged: 0,
                suppressed: 0
            },
            last24h: 0,
            topSources: {},
            topDestinations: {}
        };

        const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

        for (const alert of alerts) {
            // By severity
            if (stats.bySeverity.hasOwnProperty(alert.severity)) {
                stats.bySeverity[alert.severity]++;
            }

            // By type
            if (stats.byType.hasOwnProperty(alert.type)) {
                stats.byType[alert.type]++;
            }

            // By status
            if (stats.byStatus.hasOwnProperty(alert.status)) {
                stats.byStatus[alert.status]++;
            }

            // Last 24h
            if (new Date(alert.timestamp) > oneDayAgo) {
                stats.last24h++;
            }

            // Top sources
            if (alert.srcIP) {
                stats.topSources[alert.srcIP] = (stats.topSources[alert.srcIP] || 0) + 1;
            }

            // Top destinations
            if (alert.dstIP) {
                stats.topDestinations[alert.dstIP] = (stats.topDestinations[alert.dstIP] || 0) + 1;
            }
        }

        // Convert to sorted arrays
        stats.topSources = Object.entries(stats.topSources)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10)
            .map(([ip, count]) => ({ ip, count }));

        stats.topDestinations = Object.entries(stats.topDestinations)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10)
            .map(([ip, count]) => ({ ip, count }));

        return stats;
    }

    // Get timeline data for charts
    getTimelineData(hours = 24) {
        const alerts = this.getAlerts();
        const now = new Date();
        const startTime = new Date(now.getTime() - hours * 60 * 60 * 1000);

        // Create hourly buckets
        const buckets = Array(hours).fill(0).map((_, i) => ({
            time: new Date(startTime.getTime() + i * 60 * 60 * 1000),
            count: 0
        }));

        for (const alert of alerts) {
            const alertTime = new Date(alert.timestamp);
            if (alertTime < startTime) continue;

            const hourIndex = Math.floor((alertTime - startTime) / (60 * 60 * 1000));
            if (hourIndex >= 0 && hourIndex < hours) {
                buckets[hourIndex].count++;
            }
        }

        return buckets;
    }
}

export default new Detector();
