// Authentication Module
import storage from './storage.js';

// --- Web Crypto API Helpers ---

// Converts an ArrayBuffer to a hexadecimal string
function bufferToHex(buffer) {
    return [...new Uint8Array(buffer)]
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

// Converts a hexadecimal string to an ArrayBuffer
function hexToBuffer(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes.buffer;
}

// Hashes a password using PBKDF2
async function hashPassword(password) {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        'raw',
        encoder.encode(password),
        { name: 'PBKDF2' },
        false,
        ['deriveBits']
    );
    const derivedBits = await window.crypto.subtle.deriveBits(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: 100000,
            hash: 'SHA-256'
        },
        keyMaterial,
        256 // 256 bits
    );
    const hash = bufferToHex(derivedBits);
    const saltHex = bufferToHex(salt);
    return `${saltHex}:${hash}`;
}

// Verifies a password against a stored hash
async function verifyPassword(password, storedHash) {
    const [saltHex, hashHex] = storedHash.split(':');
    if (!saltHex || !hashHex) {
        throw new Error('Invalid stored hash format');
    }
    const salt = hexToBuffer(saltHex);
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        'raw',
        encoder.encode(password),
        { name: 'PBKDF2' },
        false,
        ['deriveBits']
    );
    const derivedBits = await window.crypto.subtle.deriveBits(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: 100000,
            hash: 'SHA-256'
        },
        keyMaterial,
        256
    );
    const hash = bufferToHex(derivedBits);
    return hash === hashHex;
}

// --- Auth Class ---

export class Auth {
    constructor() {
        this.sessionTimeout = 30 * 60 * 1000; // 30 minutes default
        this.timeoutId = null;
    }

    // Check if app is initialized
    isInitialized() {
        const state = storage.load();
        return state && state.users && state.users.length > 0;
    }

    // Setup initial admin user
    async setupAdmin(username, password) {
        if (this.isInitialized()) {
            throw new Error('Admin already exists');
        }

        if (password.length < 6) {
            throw new Error('Password must be at least 6 characters');
        }

        try {
            const hashedPassword = await hashPassword(password);

            const user = {
                id: storage.generateId(),
                username,
                password: hashedPassword, // Stored as 'salt:hash'
                role: 'admin',
                createdAt: new Date().toISOString()
            };

            const state = storage.load();
            state.users.push(user);
            state.settings.initialized = true;
            storage.save(state);

            storage.addAudit('user_created', { username, role: 'admin' });

            return true;
        } catch (error) {
            console.error('Setup error:', error);
            throw new Error('Failed to create admin user');
        }
    }

    // Login
    async login(username, password) {
        const state = storage.load();
        if (!state) throw new Error('System not initialized');

        const user = state.users.find(u => u.username === username);
        if (!user) {
            throw new Error('Invalid credentials');
        }

        try {
            const isValid = await verifyPassword(password, user.password);
            if (!isValid) {
                throw new Error('Invalid credentials');
            }

            // Create session
            const session = {
                username: user.username,
                role: user.role,
                loginTime: new Date().toISOString(),
                expiresAt: new Date(Date.now() + this.sessionTimeout).toISOString()
            };

            state.session = session;
            storage.save(state);

            storage.addAudit('user_login', { username });

            // Start session timeout
            this.startSessionTimeout();

            return session;
        } catch (error) {
            console.error('Login error:', error);
            throw new Error('Login failed');
        }
    }

    // Logout
    logout() {
        const state = storage.load();
        if (!state) return;

        const username = state.session?.username;
        state.session = null;
        storage.save(state);

        if (username) {
            storage.addAudit('user_logout', { username });
        }

        this.clearSessionTimeout();
    }

    // Get current session
    getSession() {
        const state = storage.load();
        if (!state || !state.session) return null;

        // Check if session expired
        const expiresAt = new Date(state.session.expiresAt);
        if (expiresAt < new Date()) {
            this.logout();
            return null;
        }

        return state.session;
    }

    // Check if user is authenticated
    isAuthenticated() {
        return this.getSession() !== null;
    }

    // Start session timeout
    startSessionTimeout() {
        this.clearSessionTimeout();

        const state = storage.load();
        const timeout = (state?.settings?.sessionTimeout || 30) * 60 * 1000;

        this.timeoutId = setTimeout(() => {
            this.logout();
            window.location.reload();
        }, timeout);
    }

    // Clear session timeout
    clearSessionTimeout() {
        if (this.timeoutId) {
            clearTimeout(this.timeoutId);
            this.timeoutId = null;
        }
    }

    // Extend session
    extendSession() {
        const state = storage.load();
        if (!state || !state.session) return;

        const timeout = (state.settings?.sessionTimeout || 30) * 60 * 1000;
        state.session.expiresAt = new Date(Date.now() + timeout).toISOString();
        storage.save(state);

        this.startSessionTimeout();
    }

    // Change password
    async changePassword(username, oldPassword, newPassword) {
        const state = storage.load();
        if (!state) throw new Error('System not initialized');

        const user = state.users.find(u => u.username === username);
        if (!user) throw new Error('User not found');

        // Verify old password
        const isValid = await verifyPassword(oldPassword, user.password);
        if (!isValid) throw new Error('Invalid current password');

        if (newPassword.length < 6) {
            throw new Error('New password must be at least 6 characters');
        }

        // Hash new password
        user.password = await hashPassword(newPassword);
        storage.save(state);

        storage.addAudit('password_changed', { username });

        return true;
    }
}

export default new Auth();
