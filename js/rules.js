// Rules Engine Module
import storage from './storage.js';

export class RulesEngine {
    constructor() {
        this.rules = [];
        this.loadRules();
    }

    // Load rules from storage
    loadRules() {
        this.rules = storage.get('rules') || [];
    }

    // Add new rule
    addRule(rule) {
        const newRule = {
            id: storage.generateId(),
            name: rule.name,
            description: rule.description || '',
            condition: rule.condition,
            severity: rule.severity || 'medium',
            enabled: rule.enabled !== false,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            matchCount: 0
        };

        // Validate condition
        try {
            this.parseCondition(newRule.condition);
        } catch (error) {
            throw new Error(`Invalid rule condition: ${error.message}`);
        }

        this.rules.push(newRule);
        storage.update('rules', this.rules);
        storage.addAudit('rule_created', { ruleId: newRule.id, name: newRule.name });

        return newRule;
    }

    // Update rule
    updateRule(ruleId, updates) {
        const index = this.rules.findIndex(r => r.id === ruleId);
        if (index === -1) {
            throw new Error('Rule not found');
        }

        // Validate condition if updated
        if (updates.condition) {
            try {
                this.parseCondition(updates.condition);
            } catch (error) {
                throw new Error(`Invalid rule condition: ${error.message}`);
            }
        }

        this.rules[index] = {
            ...this.rules[index],
            ...updates,
            updatedAt: new Date().toISOString()
        };

        storage.update('rules', this.rules);
        storage.addAudit('rule_updated', { ruleId, updates: Object.keys(updates) });

        return this.rules[index];
    }

    // Delete rule
    deleteRule(ruleId) {
        const index = this.rules.findIndex(r => r.id === ruleId);
        if (index === -1) {
            throw new Error('Rule not found');
        }

        const rule = this.rules[index];
        this.rules.splice(index, 1);
        storage.update('rules', this.rules);
        storage.addAudit('rule_deleted', { ruleId, name: rule.name });

        return true;
    }

    // Toggle rule enabled state
    toggleRule(ruleId) {
        const rule = this.rules.find(r => r.id === ruleId);
        if (!rule) {
            throw new Error('Rule not found');
        }

        rule.enabled = !rule.enabled;
        rule.updatedAt = new Date().toISOString();
        storage.update('rules', this.rules);

        return rule;
    }

    // Parse condition using jsep (safe expression parser)
    parseCondition(condition) {
        try {
            // Check if jsep is available
            if (typeof jsep === 'undefined') {
                throw new Error('jsep library not loaded');
            }
            const ast = jsep(condition);
            return ast;
        } catch (error) {
            throw new Error(`Failed to parse condition: ${error.message}`);
        }
    }

    // Evaluate condition against packet data
    evaluateCondition(ast, packet) {
        switch (ast.type) {
            case 'BinaryExpression':
                return this.evaluateBinaryExpression(ast, packet);
            
            case 'LogicalExpression':
                return this.evaluateLogicalExpression(ast, packet);
            
            case 'UnaryExpression':
                return this.evaluateUnaryExpression(ast, packet);
            
            case 'MemberExpression':
                return this.evaluateMemberExpression(ast, packet);
            
            case 'Identifier':
                return packet[ast.name];
            
            case 'Literal':
                return ast.value;
            
            case 'CallExpression':
                return this.evaluateCallExpression(ast, packet);
            
            default:
                throw new Error(`Unsupported expression type: ${ast.type}`);
        }
    }

    // Evaluate binary expression (==, !=, <, >, <=, >=)
    evaluateBinaryExpression(ast, packet) {
        const left = this.evaluateCondition(ast.left, packet);
        const right = this.evaluateCondition(ast.right, packet);

        switch (ast.operator) {
            case '==': return left == right;
            case '===': return left === right;
            case '!=': return left != right;
            case '!==': return left !== right;
            case '<': return left < right;
            case '>': return left > right;
            case '<=': return left <= right;
            case '>=': return left >= right;
            case '+': return left + right;
            case '-': return left - right;
            case '*': return left * right;
            case '/': return left / right;
            case '%': return left % right;
            default:
                throw new Error(`Unsupported operator: ${ast.operator}`);
        }
    }

    // Evaluate logical expression (&&, ||)
    evaluateLogicalExpression(ast, packet) {
        const left = this.evaluateCondition(ast.left, packet);
        
        if (ast.operator === '&&') {
            return left && this.evaluateCondition(ast.right, packet);
        } else if (ast.operator === '||') {
            return left || this.evaluateCondition(ast.right, packet);
        }
        
        throw new Error(`Unsupported logical operator: ${ast.operator}`);
    }

    // Evaluate unary expression (!, -)
    evaluateUnaryExpression(ast, packet) {
        const argument = this.evaluateCondition(ast.argument, packet);
        
        switch (ast.operator) {
            case '!': return !argument;
            case '-': return -argument;
            case '+': return +argument;
            default:
                throw new Error(`Unsupported unary operator: ${ast.operator}`);
        }
    }

    // Evaluate member expression (packet.field)
    evaluateMemberExpression(ast, packet) {
        const object = this.evaluateCondition(ast.object, packet);
        const property = ast.computed ? 
            this.evaluateCondition(ast.property, packet) : 
            ast.property.name;
        
        return object ? object[property] : undefined;
    }

    // Evaluate function calls (limited safe functions)
    evaluateCallExpression(ast, packet) {
        const callee = ast.callee.name;
        const args = ast.arguments.map(arg => this.evaluateCondition(arg, packet));

        // Whitelist of safe functions
        const safeFunctions = {
            'includes': (str, search) => String(str).includes(search),
            'startsWith': (str, search) => String(str).startsWith(search),
            'endsWith': (str, search) => String(str).endsWith(search),
            'toLowerCase': (str) => String(str).toLowerCase(),
            'toUpperCase': (str) => String(str).toUpperCase(),
            'match': (str, pattern) => String(str).match(new RegExp(pattern)),
            'abs': Math.abs,
            'min': Math.min,
            'max': Math.max
        };

        if (!safeFunctions[callee]) {
            throw new Error(`Function not allowed: ${callee}`);
        }

        return safeFunctions[callee](...args);
    }

    // Evaluate single packet against all enabled rules
    evaluate(packet) {
        const matches = [];

        for (const rule of this.rules) {
            if (!rule.enabled) continue;

            try {
                const ast = this.parseCondition(rule.condition);
                const result = this.evaluateCondition(ast, packet);

                if (result) {
                    matches.push({
                        ruleId: rule.id,
                        ruleName: rule.name,
                        severity: rule.severity,
                        description: rule.description
                    });

                    // Increment match count
                    rule.matchCount++;
                }
            } catch (error) {
                console.error(`Error evaluating rule ${rule.name}:`, error);
            }
        }

        // Update match counts
        if (matches.length > 0) {
            storage.update('rules', this.rules);
        }

        return matches;
    }

    // Evaluate batch of packets
    evaluateBatch(packets) {
        const results = [];

        for (const packet of packets) {
            const matches = this.evaluate(packet);
            if (matches.length > 0) {
                results.push({
                    packet,
                    matches
                });
            }
        }

        return results;
    }

    // Get all rules
    getRules() {
        return this.rules;
    }

    // Get rule by ID
    getRule(ruleId) {
        return this.rules.find(r => r.id === ruleId);
    }

    // Get enabled rules count
    getEnabledCount() {
        return this.rules.filter(r => r.enabled).length;
    }

    // Import rules
    importRules(rulesArray) {
        const imported = [];

        for (const rule of rulesArray) {
            try {
                const newRule = this.addRule(rule);
                imported.push(newRule);
            } catch (error) {
                console.error(`Failed to import rule ${rule.name}:`, error);
            }
        }

        return imported;
    }

    // Export rules
    exportRules() {
        return this.rules.map(rule => ({
            name: rule.name,
            description: rule.description,
            condition: rule.condition,
            severity: rule.severity,
            enabled: rule.enabled
        }));
    }

    // Get default rules
    static getDefaultRules() {
        return [
            {
                name: 'SSH Brute Force',
                description: 'Detect multiple SSH connection attempts',
                condition: 'packet.dst_port == 22 && packet.packets > 10',
                severity: 'high',
                enabled: true
            },
            {
                name: 'Port Scan Detection',
                description: 'Detect potential port scanning activity',
                condition: 'packet.bytes < 100 && packet.has_syn && !packet.has_ack',
                severity: 'medium',
                enabled: true
            },
            {
                name: 'Large Data Transfer',
                description: 'Detect unusually large data transfers',
                condition: 'packet.bytes > 50000',
                severity: 'medium',
                enabled: true
            },
            {
                name: 'Suspicious Flags',
                description: 'Detect suspicious TCP flag combinations',
                condition: 'packet.is_suspicious_flags == true',
                severity: 'high',
                enabled: true
            },
            {
                name: 'Non-Business Hours Activity',
                description: 'Detect activity outside business hours',
                condition: 'packet.is_business_hours == false && packet.bytes > 10000',
                severity: 'low',
                enabled: true
            },
            {
                name: 'RDP Access',
                description: 'Detect Remote Desktop Protocol connections',
                condition: 'packet.dst_port == 3389',
                severity: 'medium',
                enabled: true
            },
            {
                name: 'DNS Tunneling',
                description: 'Detect potential DNS tunneling',
                condition: 'packet.dst_port == 53 && packet.bytes > 512',
                severity: 'high',
                enabled: true
            },
            {
                name: 'Telnet Usage',
                description: 'Detect insecure Telnet protocol usage',
                condition: 'packet.dst_port == 23',
                severity: 'critical',
                enabled: true
            }
        ];
    }
}

export default new RulesEngine();
