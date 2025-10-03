// Storage Module - Manages localStorage persistence
export class Storage {
    constructor() {
        this.storageKey = 'ml_ids_v1';
        this.defaultState = {
            users: [],
            settings: {
                alertRetention: 30,
                maxAlerts: 10000,
                sessionTimeout: 30,
                confidenceThreshold: 0.5,
                initialized: false
            },
            models: [],
            rules: [],
            features: [],
            alerts: [],
            audit: [],
            session: null
        };
    }

    // Initialize storage
    init() {
        const existing = this.load();
        if (!existing) {
            this.save(this.defaultState);
            return this.defaultState;
        }
        return existing;
    }

    // Load entire state
    load() {
        try {
            const data = localStorage.getItem(this.storageKey);
            if (!data) return null;
            return JSON.parse(data);
        } catch (error) {
            console.error('Storage load error:', error);
            return null;
        }
    }

    // Save entire state
    save(state) {
        try {
            localStorage.setItem(this.storageKey, JSON.stringify(state));
            return true;
        } catch (error) {
            console.error('Storage save error:', error);
            if (error.name === 'QuotaExceededError') {
                this.handleQuotaExceeded();
            }
            return false;
        }
    }

    // Get specific section
    get(section) {
        const state = this.load();
        return state ? state[section] : null;
    }

    // Update specific section
    update(section, data) {
        const state = this.load();
        if (!state) return false;
        state[section] = data;
        return this.save(state);
    }

    // Add item to array section
    add(section, item) {
        const state = this.load();
        if (!state || !Array.isArray(state[section])) return false;
        state[section].push(item);
        return this.save(state);
    }

    // Remove item from array section
    remove(section, predicate) {
        const state = this.load();
        if (!state || !Array.isArray(state[section])) return false;
        state[section] = state[section].filter(item => !predicate(item));
        return this.save(state);
    }

    // Update item in array section
    updateItem(section, predicate, updates) {
        const state = this.load();
        if (!state || !Array.isArray(state[section])) return false;
        const index = state[section].findIndex(predicate);
        if (index === -1) return false;
        state[section][index] = { ...state[section][index], ...updates };
        return this.save(state);
    }

    // Export all data
    export() {
        const state = this.load();
        if (!state) return null;
        
        const exportData = {
            ...state,
            exportDate: new Date().toISOString(),
            version: '1.0.0'
        };
        
        return JSON.stringify(exportData, null, 2);
    }

    // Import data
    import(jsonString) {
        try {
            const data = JSON.parse(jsonString);
            
            // Validate structure
            if (!data.users || !data.settings || !data.alerts) {
                throw new Error('Invalid data structure');
            }
            
            // Remove export metadata
            delete data.exportDate;
            delete data.version;
            
            return this.save(data);
        } catch (error) {
            console.error('Import error:', error);
            return false;
        }
    }

    // Reset all data
    reset() {
        localStorage.removeItem(this.storageKey);
        return this.save(this.defaultState);
    }

    // Get storage size
    getSize() {
        const data = localStorage.getItem(this.storageKey);
        if (!data) return 0;
        return new Blob([data]).size;
    }

    // Handle quota exceeded
    handleQuotaExceeded() {
        console.warn('Storage quota exceeded. Attempting cleanup...');
        
        const state = this.load();
        if (!state) return;
        
        // Remove oldest alerts
        if (state.alerts.length > 1000) {
            state.alerts = state.alerts.slice(-1000);
        }
        
        // Remove old audit logs
        if (state.audit.length > 500) {
            state.audit = state.audit.slice(-500);
        }
        
        this.save(state);
    }

    // Cleanup old data based on retention settings
    cleanup() {
        const state = this.load();
        if (!state) return;
        
        const retentionDays = state.settings.alertRetention || 30;
        const cutoffDate = new Date();
        cutoffDate.setDate(cutoffDate.getDate() - retentionDays);
        
        // Remove old alerts
        state.alerts = state.alerts.filter(alert => {
            const alertDate = new Date(alert.timestamp);
            return alertDate > cutoffDate;
        });
        
        // Cap alerts at max
        const maxAlerts = state.settings.maxAlerts || 10000;
        if (state.alerts.length > maxAlerts) {
            state.alerts = state.alerts.slice(-maxAlerts);
        }
        
        this.save(state);
    }

    // Add audit log entry
    addAudit(action, details) {
        const state = this.load();
        if (!state) return false;
        
        const auditEntry = {
            id: this.generateId(),
            timestamp: new Date().toISOString(),
            action,
            details,
            user: state.session?.username || 'system'
        };
        
        state.audit.push(auditEntry);
        
        // Keep only last 1000 audit entries
        if (state.audit.length > 1000) {
            state.audit = state.audit.slice(-1000);
        }
        
        return this.save(state);
    }

    // Generate unique ID
    generateId() {
        return Date.now().toString(36) + Math.random().toString(36).substr(2);
    }
}

export default new Storage();
