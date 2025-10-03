// UI Module - Handles all UI interactions
import auth from './auth.js';
import storage from './storage.js';
import ingest from './ingest.js';
import extractor from './extractor.js';
import rulesEngine from './rules.js';
import mlModel from './model.js';
import detector from './detector.js';

export class UI {
    constructor() {
        this.currentView = 'dashboard';
        this.charts = {};
    }

    // Initialize UI
    init() {
        this.setupEventListeners();
        this.checkAuth();
    }

    // Check authentication state
    checkAuth() {
        if (!auth.isInitialized()) {
            this.showSetupMode();
        } else if (!auth.isAuthenticated()) {
            this.showLoginScreen();
        } else {
            this.showApp();
        }
    }

    // Show setup mode
    showSetupMode() {
        document.getElementById('setup-mode').classList.remove('hidden');
        document.getElementById('login-mode').classList.add('hidden');
        this.showScreen('login-screen');
    }

    // Show login screen
    showLoginScreen() {
        document.getElementById('setup-mode').classList.add('hidden');
        document.getElementById('login-mode').classList.remove('hidden');
        this.showScreen('login-screen');
    }

    // Show main app
    showApp() {
        this.showScreen('app-screen');
        const session = auth.getSession();
        document.getElementById('current-user').textContent = session.username;
        this.switchView('dashboard');
        this.refreshDashboard();
    }

    // Show screen
    showScreen(screenId) {
        document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
        document.getElementById(screenId).classList.add('active');
    }

    // Switch view
    switchView(viewName) {
        this.currentView = viewName;
        
        // Update nav links
        document.querySelectorAll('.nav-link').forEach(link => {
            link.classList.remove('active');
            if (link.dataset.view === viewName) {
                link.classList.add('active');
            }
        });

        // Update views
        document.querySelectorAll('.view').forEach(view => view.classList.remove('active'));
        document.getElementById(`${viewName}-view`).classList.add('active');

        // Load view data
        this.loadViewData(viewName);
    }

    // Load data for specific view
    loadViewData(viewName) {
        switch (viewName) {
            case 'dashboard':
                this.refreshDashboard();
                break;
            case 'alerts':
                this.loadAlerts();
                break;
            case 'models':
                this.loadModels();
                break;
            case 'rules':
                this.loadRules();
                break;
            case 'settings':
                this.loadSettings();
                break;
        }
    }

    // Setup event listeners
    setupEventListeners() {
        // Setup form
        document.getElementById('setup-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.handleSetup();
        });

        // Login form
        document.getElementById('login-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.handleLogin();
        });

        // Logout
        document.getElementById('logout-btn')?.addEventListener('click', () => {
            this.handleLogout();
        });

        // Navigation
        document.querySelectorAll('.nav-link').forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                this.switchView(link.dataset.view);
            });
        });

        // Dashboard
        document.getElementById('refresh-dashboard')?.addEventListener('click', () => {
            this.refreshDashboard();
        });

        // Alerts
        document.getElementById('apply-filters')?.addEventListener('click', () => {
            this.loadAlerts();
        });
        document.getElementById('export-alerts')?.addEventListener('click', () => {
            this.exportAlerts();
        });
        document.getElementById('clear-alerts')?.addEventListener('click', () => {
            this.clearAlerts();
        });

        // Ingest
        document.getElementById('upload-btn')?.addEventListener('click', () => {
            this.handleFileUpload();
        });
        document.getElementById('generate-synthetic')?.addEventListener('click', () => {
            this.generateSynthetic();
        });

        // Models
        document.getElementById('upload-model-btn')?.addEventListener('click', () => {
            this.showModelUpload();
        });
        document.getElementById('cancel-upload')?.addEventListener('click', () => {
            this.hideModelUpload();
        });
        document.getElementById('model-upload-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.handleModelUpload();
        });
        document.getElementById('run-evaluation')?.addEventListener('click', () => {
            this.runEvaluation();
        });

        // Rules
        document.getElementById('add-rule-btn')?.addEventListener('click', () => {
            this.showRuleEditor();
        });
        document.getElementById('cancel-rule')?.addEventListener('click', () => {
            this.hideRuleEditor();
        });
        document.getElementById('rule-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.handleRuleSave();
        });

        // Settings
        document.getElementById('general-settings-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.saveSettings();
        });
        document.getElementById('export-data')?.addEventListener('click', () => {
            this.exportData();
        });
        document.getElementById('import-data-btn')?.addEventListener('click', () => {
            document.getElementById('import-file').click();
        });
        document.getElementById('import-file')?.addEventListener('change', (e) => {
            this.importData(e.target.files[0]);
        });
        document.getElementById('reset-app')?.addEventListener('click', () => {
            this.resetApp();
        });

        // Modal
        document.querySelectorAll('.modal-close').forEach(btn => {
            btn.addEventListener('click', () => {
                this.closeModal();
            });
        });

        // Mobile navigation toggle
        document.getElementById('nav-toggle')?.addEventListener('click', () => {
            this.toggleMobileNav();
        });

        // Close mobile nav when clicking on links
        document.querySelectorAll('.nav-link').forEach(link => {
            link.addEventListener('click', () => {
                this.closeMobileNav();
            });
        });
    }

    // Handle setup
    async handleSetup() {
        const username = document.getElementById('setup-username').value;
        const password = document.getElementById('setup-password').value;
        const confirmPassword = document.getElementById('setup-password-confirm').value;

        if (password !== confirmPassword) {
            this.showToast('Passwords do not match', 'error');
            return;
        }

        try {
            await auth.setupAdmin(username, password);
            
            // Initialize default rules
            const defaultRules = rulesEngine.constructor.getDefaultRules();
            for (const rule of defaultRules) {
                rulesEngine.addRule(rule);
            }

            this.showToast('Account created successfully!', 'success');
            this.showLoginScreen();
        } catch (error) {
            this.showToast(error.message, 'error');
        }
    }

    // Handle login
    async handleLogin() {
        const username = document.getElementById('login-username').value;
        const password = document.getElementById('login-password').value;

        try {
            await auth.login(username, password);
            this.showToast('Login successful!', 'success');
            this.showApp();
        } catch (error) {
            this.showToast(error.message, 'error');
        }
    }

    // Handle logout
    handleLogout() {
        auth.logout();
        this.showToast('Logged out successfully', 'success');
        this.showLoginScreen();
    }

    // Refresh dashboard
    refreshDashboard() {
        const stats = detector.getStatistics();

        // Update stats
        document.getElementById('stat-total-alerts').textContent = stats.total;
        document.getElementById('stat-critical').textContent = stats.bySeverity.critical;
        document.getElementById('stat-high').textContent = stats.bySeverity.high;
        document.getElementById('stat-medium').textContent = stats.bySeverity.medium;
        document.getElementById('stat-low').textContent = stats.bySeverity.low;
        
        const activeModel = mlModel.getActiveModel();
        document.getElementById('stat-active-model').textContent = activeModel ? activeModel.name : 'None';

        // Update charts
        this.updateCharts(stats);

        // Load recent alerts
        this.loadRecentAlerts();
    }

    // Update charts
    updateCharts(stats) {
        // Timeline chart
        const timelineData = detector.getTimelineData(24);
        this.renderTimelineChart(timelineData);

        // Severity chart
        this.renderSeverityChart(stats.bySeverity);

        // Top sources chart
        this.renderTopSourcesChart(stats.topSources);

        // Detection methods chart
        this.renderDetectionMethodsChart(stats.byType);
    }

    // Render timeline chart
    renderTimelineChart(data) {
        const ctx = document.getElementById('alerts-timeline-chart');
        if (!ctx) return;

        if (this.charts.timeline) {
            this.charts.timeline.destroy();
        }

        this.charts.timeline = new Chart(ctx, {
            type: 'line',
            data: {
                labels: data.map(d => d.time.toLocaleTimeString('en-US', { hour: '2-digit' })),
                datasets: [{
                    label: 'Alerts',
                    data: data.map(d => d.count),
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: { beginAtZero: true }
                }
            }
        });
    }

    // Render severity chart
    renderSeverityChart(data) {
        const ctx = document.getElementById('severity-chart');
        if (!ctx) return;

        if (this.charts.severity) {
            this.charts.severity.destroy();
        }

        this.charts.severity = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [data.critical, data.high, data.medium, data.low],
                    backgroundColor: ['#dc2626', '#f97316', '#eab308', '#3b82f6']
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    }

    // Render top sources chart
    renderTopSourcesChart(data) {
        const ctx = document.getElementById('top-sources-chart');
        if (!ctx) return;

        if (this.charts.topSources) {
            this.charts.topSources.destroy();
        }

        this.charts.topSources = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: data.map(d => d.ip),
                datasets: [{
                    label: 'Alerts',
                    data: data.map(d => d.count),
                    backgroundColor: '#2563eb'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: 'y',
                plugins: {
                    legend: { display: false }
                }
            }
        });
    }

    // Render detection methods chart
    renderDetectionMethodsChart(data) {
        const ctx = document.getElementById('detection-methods-chart');
        if (!ctx) return;

        if (this.charts.detectionMethods) {
            this.charts.detectionMethods.destroy();
        }

        this.charts.detectionMethods = new Chart(ctx, {
            type: 'pie',
            data: {
                labels: ['Rule-based', 'ML-based'],
                datasets: [{
                    data: [data.rule, data.ml],
                    backgroundColor: ['#10b981', '#8b5cf6']
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    }

    // Load recent alerts
    loadRecentAlerts() {
        const alerts = detector.getFilteredAlerts({}).slice(0, 5);
        const container = document.getElementById('recent-alerts-list');
        
        if (alerts.length === 0) {
            container.innerHTML = '<div class="empty-state"><p>No alerts yet</p></div>';
            return;
        }

        container.innerHTML = alerts.map(alert => this.renderAlertItem(alert)).join('');
        
        // Add click handlers
        container.querySelectorAll('.alert-item').forEach(item => {
            item.addEventListener('click', () => {
                this.showAlertDetail(item.dataset.alertId);
            });
        });
    }

    // Render alert item
    renderAlertItem(alert) {
        return `
            <div class="alert-item ${alert.severity}" data-alert-id="${alert.id}">
                <div class="alert-header">
                    <span class="alert-title">${this.escapeHtml(alert.description)}</span>
                    <span class="alert-time">${new Date(alert.timestamp).toLocaleString()}</span>
                </div>
                <div class="alert-meta">
                    <span class="severity-badge severity-${alert.severity}">${alert.severity}</span>
                    <span>${alert.srcIP || 'N/A'} → ${alert.dstIP || 'N/A'}</span>
                    <span>${alert.type === 'rule' ? '📋 Rule' : '🤖 ML'}</span>
                </div>
            </div>
        `;
    }

    // Load alerts view
    loadAlerts() {
        const filters = {
            severity: document.getElementById('severity-filter').value,
            status: document.getElementById('status-filter').value,
            search: document.getElementById('alert-search').value
        };

        const alerts = detector.getFilteredAlerts(filters);
        const tbody = document.getElementById('alerts-table-body');

        if (alerts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center">No alerts found</td></tr>';
            return;
        }

        tbody.innerHTML = alerts.map(alert => `
            <tr>
                <td>${new Date(alert.timestamp).toLocaleString()}</td>
                <td><span class="severity-badge severity-${alert.severity}">${alert.severity}</span></td>
                <td>${alert.type === 'rule' ? '📋 Rule' : '🤖 ML'}</td>
                <td>${this.escapeHtml(alert.srcIP || 'N/A')}</td>
                <td>${this.escapeHtml(alert.dstIP || 'N/A')}</td>
                <td>${this.escapeHtml(alert.description)}</td>
                <td><span class="status-badge status-${alert.status}">${alert.status}</span></td>
                <td>
                    <button class="btn btn-small" onclick="ui.showAlertDetail('${alert.id}')">View</button>
                </td>
            </tr>
        `).join('');
    }

    // Show alert detail modal
    showAlertDetail(alertId) {
        const alert = detector.getAlert(alertId);
        if (!alert) return;

        const content = document.getElementById('alert-detail-content');
        content.innerHTML = `
            <div class="detail-row">
                <div class="detail-label">Timestamp</div>
                <div class="detail-value">${new Date(alert.timestamp).toLocaleString()}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Severity</div>
                <div class="detail-value"><span class="severity-badge severity-${alert.severity}">${alert.severity}</span></div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Type</div>
                <div class="detail-value">${alert.type === 'rule' ? 'Rule-based' : 'ML-based'}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Source IP</div>
                <div class="detail-value">${this.escapeHtml(alert.srcIP || 'N/A')}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Destination IP</div>
                <div class="detail-value">${this.escapeHtml(alert.dstIP || 'N/A')}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Ports</div>
                <div class="detail-value">${alert.srcPort || 'N/A'} → ${alert.dstPort || 'N/A'}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Protocol</div>
                <div class="detail-value">${this.escapeHtml(alert.protocol || 'N/A')}</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Description</div>
                <div class="detail-value">${this.escapeHtml(alert.description)}</div>
            </div>
            ${alert.confidence ? `
            <div class="detail-row">
                <div class="detail-label">Confidence</div>
                <div class="detail-value">${(alert.confidence * 100).toFixed(1)}%</div>
            </div>
            ` : ''}
            <div class="detail-row">
                <div class="detail-label">Status</div>
                <div class="detail-value"><span class="status-badge status-${alert.status}">${alert.status}</span></div>
            </div>
        `;

        document.getElementById('alert-modal').classList.remove('hidden');
        
        // Set up action buttons
        document.getElementById('acknowledge-alert').onclick = () => {
            detector.acknowledgeAlert(alertId);
            this.closeModal();
            this.loadAlerts();
            this.showToast('Alert acknowledged', 'success');
        };

        document.getElementById('suppress-alert').onclick = () => {
            detector.suppressAlert(alertId);
            this.closeModal();
            this.loadAlerts();
            this.showToast('Alert suppressed', 'success');
        };
    }

    // Close modal
    closeModal() {
        document.getElementById('alert-modal').classList.add('hidden');
    }

    // Continue in next part...
    showToast(message, type = 'info') {
        const container = document.getElementById('toast-container');
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.textContent = message;
        
        container.appendChild(toast);
        
        setTimeout(() => {
            toast.remove();
        }, 3000);
    }

    // Mobile navigation methods
    toggleMobileNav() {
        const navMenu = document.getElementById('nav-menu');
        const navToggle = document.getElementById('nav-toggle');
        
        navMenu.classList.toggle('active');
        navToggle.classList.toggle('active');
    }

    closeMobileNav() {
        const navMenu = document.getElementById('nav-menu');
        const navToggle = document.getElementById('nav-toggle');
        
        navMenu.classList.remove('active');
        navToggle.classList.remove('active');
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

export const ui = new UI();
