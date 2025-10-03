// Data Ingestion Module
import storage from './storage.js';

export class Ingest {
    constructor() {
        this.supportedFormats = ['csv', 'json'];
        this.columnMapping = null;
    }

    // Parse uploaded file
    async parseFile(file) {
        const extension = file.name.split('.').pop().toLowerCase();
        
        if (!this.supportedFormats.includes(extension)) {
            throw new Error(`Unsupported file format: ${extension}`);
        }

        const text = await file.text();

        if (extension === 'csv') {
            return this.parseCSV(text);
        } else if (extension === 'json') {
            return this.parseJSON(text);
        }
    }

    // Parse CSV using PapaParse
    parseCSV(text) {
        return new Promise((resolve, reject) => {
            Papa.parse(text, {
                header: true,
                dynamicTyping: true,
                skipEmptyLines: true,
                complete: (results) => {
                    if (results.errors.length > 0) {
                        console.warn('CSV parsing warnings:', results.errors);
                    }
                    resolve({
                        data: results.data,
                        columns: results.meta.fields
                    });
                },
                error: (error) => {
                    reject(new Error(`CSV parsing failed: ${error.message}`));
                }
            });
        });
    }

    // Parse JSON
    parseJSON(text) {
        try {
            const data = JSON.parse(text);
            const records = Array.isArray(data) ? data : [data];
            
            if (records.length === 0) {
                throw new Error('No records found in JSON');
            }

            const columns = Object.keys(records[0]);
            
            return {
                data: records,
                columns
            };
        } catch (error) {
            throw new Error(`JSON parsing failed: ${error.message}`);
        }
    }

    // Generate synthetic network traffic data
    generateSynthetic(count = 100, maliciousRatio = 0.1) {
        const data = [];
        const protocols = ['TCP', 'UDP', 'ICMP'];
        const ports = [22, 23, 80, 443, 3389, 8080, 21, 25, 53, 3306];
        
        // Common attack patterns
        const attackPatterns = [
            { type: 'port_scan', ports: [22, 23, 3389, 445], bytes: [64, 128] },
            { type: 'ddos', bytes: [1500, 65535], packets: [100, 1000] },
            { type: 'data_exfil', bytes: [10000, 100000], dst_ports: [443, 8080] },
            { type: 'brute_force', dst_ports: [22, 3389], packets: [1, 5] }
        ];

        for (let i = 0; i < count; i++) {
            const isMalicious = Math.random() < maliciousRatio;
            const timestamp = new Date(Date.now() - Math.random() * 86400000).toISOString();
            
            let record;
            
            if (isMalicious) {
                const pattern = attackPatterns[Math.floor(Math.random() * attackPatterns.length)];
                record = this.generateMaliciousRecord(timestamp, pattern);
            } else {
                record = this.generateNormalRecord(timestamp, protocols, ports);
            }
            
            data.push(record);
        }

        // Sort by timestamp
        data.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

        return {
            data,
            columns: Object.keys(data[0])
        };
    }

    // Generate normal traffic record
    generateNormalRecord(timestamp, protocols, ports) {
        return {
            timestamp,
            src_ip: this.randomIP(),
            dst_ip: this.randomIP(),
            src_port: Math.floor(Math.random() * 65535),
            dst_port: ports[Math.floor(Math.random() * ports.length)],
            protocol: protocols[Math.floor(Math.random() * protocols.length)],
            bytes: Math.floor(Math.random() * 5000) + 64,
            packets: Math.floor(Math.random() * 50) + 1,
            duration: Math.random() * 300,
            flags: this.randomFlags(false),
            label: 'normal'
        };
    }

    // Generate malicious traffic record
    generateMaliciousRecord(timestamp, pattern) {
        const record = {
            timestamp,
            src_ip: this.randomIP(),
            dst_ip: this.randomIP(),
            src_port: Math.floor(Math.random() * 65535),
            dst_port: pattern.dst_ports ? 
                pattern.dst_ports[Math.floor(Math.random() * pattern.dst_ports.length)] :
                pattern.ports[Math.floor(Math.random() * pattern.ports.length)],
            protocol: 'TCP',
            bytes: pattern.bytes ? 
                Math.floor(Math.random() * (pattern.bytes[1] - pattern.bytes[0])) + pattern.bytes[0] :
                Math.floor(Math.random() * 1500),
            packets: pattern.packets ?
                Math.floor(Math.random() * (pattern.packets[1] - pattern.packets[0])) + pattern.packets[0] :
                Math.floor(Math.random() * 10) + 1,
            duration: Math.random() * 60,
            flags: this.randomFlags(true),
            label: pattern.type
        };

        return record;
    }

    // Generate random IP
    randomIP() {
        return `${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
    }

    // Generate random TCP flags
    randomFlags(suspicious = false) {
        const normalFlags = ['SYN', 'ACK', 'FIN', 'PSH'];
        const suspiciousFlags = ['SYN', 'FIN', 'NULL', 'XMAS', 'URG'];
        
        const flagSet = suspicious ? suspiciousFlags : normalFlags;
        const count = suspicious ? Math.floor(Math.random() * 3) + 1 : Math.floor(Math.random() * 2) + 1;
        
        const selected = [];
        for (let i = 0; i < count; i++) {
            const flag = flagSet[Math.floor(Math.random() * flagSet.length)];
            if (!selected.includes(flag)) {
                selected.push(flag);
            }
        }
        
        return selected.join(',');
    }

    // Set column mapping
    setMapping(mapping) {
        this.columnMapping = mapping;
    }

    // Get column mapping suggestions
    suggestMapping(columns) {
        const mapping = {};
        const standardFields = {
            timestamp: ['timestamp', 'time', 'datetime', 'date'],
            src_ip: ['src_ip', 'source_ip', 'srcip', 'source', 'src_addr'],
            dst_ip: ['dst_ip', 'dest_ip', 'dstip', 'destination', 'dst_addr', 'dest'],
            src_port: ['src_port', 'source_port', 'srcport', 'sport'],
            dst_port: ['dst_port', 'dest_port', 'dstport', 'dport'],
            protocol: ['protocol', 'proto'],
            bytes: ['bytes', 'size', 'length'],
            packets: ['packets', 'pkts', 'packet_count'],
            duration: ['duration', 'time', 'elapsed'],
            flags: ['flags', 'tcp_flags']
        };

        for (const [field, patterns] of Object.entries(standardFields)) {
            for (const col of columns) {
                const colLower = col.toLowerCase();
                if (patterns.some(p => colLower.includes(p))) {
                    mapping[field] = col;
                    break;
                }
            }
        }

        return mapping;
    }

    // Apply mapping to data
    applyMapping(data, mapping) {
        return data.map(record => {
            const mapped = {};
            
            for (const [targetField, sourceField] of Object.entries(mapping)) {
                if (record.hasOwnProperty(sourceField)) {
                    mapped[targetField] = record[sourceField];
                }
            }
            
            // Copy unmapped fields
            for (const [key, value] of Object.entries(record)) {
                if (!Object.values(mapping).includes(key) && !mapped.hasOwnProperty(key)) {
                    mapped[key] = value;
                }
            }
            
            return mapped;
        });
    }

    // Validate record structure
    validateRecord(record) {
        const required = ['src_ip', 'dst_ip'];
        const missing = required.filter(field => !record.hasOwnProperty(field));
        
        if (missing.length > 0) {
            return {
                valid: false,
                errors: [`Missing required fields: ${missing.join(', ')}`]
            };
        }

        return { valid: true, errors: [] };
    }

    // Batch process records
    async processRecords(records, onProgress) {
        const batchSize = 100;
        const results = {
            total: records.length,
            processed: 0,
            valid: 0,
            invalid: 0,
            errors: []
        };

        for (let i = 0; i < records.length; i += batchSize) {
            const batch = records.slice(i, i + batchSize);
            
            for (const record of batch) {
                const validation = this.validateRecord(record);
                
                if (validation.valid) {
                    results.valid++;
                } else {
                    results.invalid++;
                    results.errors.push(...validation.errors);
                }
                
                results.processed++;
            }

            if (onProgress) {
                onProgress(results.processed / results.total);
            }

            // Yield to prevent blocking
            await new Promise(resolve => setTimeout(resolve, 0));
        }

        return results;
    }
}

export default new Ingest();
