// Main Application Entry Point
import storage from './storage.js';
import auth from './auth.js';
import { ui } from './ui.js';

// Initialize application
function initApp() {
    console.log('🛡️ ML-IDS Demo - Initializing...');
    
    // Initialize storage
    storage.init();
    
    // Initialize UI
    ui.init();
    
    // Setup periodic cleanup
    setInterval(() => {
        storage.cleanup();
    }, 60 * 60 * 1000); // Every hour
    
    // Setup activity tracking for session extension
    let activityTimeout;
    const resetActivityTimer = () => {
        clearTimeout(activityTimeout);
        activityTimeout = setTimeout(() => {
            if (auth.isAuthenticated()) {
                auth.extendSession();
            }
        }, 60000); // Extend session every minute of activity
    };
    
    // Track user activity
    ['mousedown', 'keydown', 'scroll', 'touchstart'].forEach(event => {
        document.addEventListener(event, resetActivityTimer, true);
    });
    
    console.log('✅ ML-IDS Demo - Ready');
}

// Wait for DOM to be ready
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initApp);
} else {
    initApp();
}

// Make ui globally available for inline event handlers
window.ui = ui;

// Export for module usage
export { ui, storage, auth };
