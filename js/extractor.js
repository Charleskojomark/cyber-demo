// Feature Extraction Module
export class FeatureExtractor {
    constructor() {
        this.features = [];
    }

    // Extract features from a single record
    extractFeatures(record) {
        const features = {
            // Original fields
            ...record,
            
            // Timestamp features
            ...this.extractTimeFeatures(record.timestamp),
            
            // IP features
            ...this.extractIPFeatures(record.src_ip, record.dst_ip),
            
            // Port features
            ...this.extractPortFeatures(record.src_port, record.dst_port),
            
            // Protocol features
            ...this.extractProtocolFeatures(record.protocol),
            
            // Traffic features
            ...this.extractTrafficFeatures(record),
            
            // Flag features
            ...this.extractFlagFeatures(record.flags),
            
            // Statistical features
            ...this.extractStatisticalFeatures(record)
        };

        return features;
    }

    // Extract time-based features
    extractTimeFeatures(timestamp) {
        if (!timestamp) return {};
        
        const date = new Date(timestamp);
        
        return {
            hour: date.getHours(),
            day_of_week: date.getDay(),
            is_weekend: date.getDay() === 0 || date.getDay() === 6,
            is_business_hours: date.getHours() >= 9 && date.getHours() <= 17
        };
    }

    // Extract IP-based features
    extractIPFeatures(srcIP, dstIP) {
        const features = {};
        
        if (srcIP) {
            features.src_is_private = this.isPrivateIP(srcIP);
            features.src_ip_class = this.getIPClass(srcIP);
        }
        
        if (dstIP) {
            features.dst_is_private = this.isPrivateIP(dstIP);
            features.dst_ip_class = this.getIPClass(dstIP);
        }
        
        if (srcIP && dstIP) {
            features.same_subnet = this.isSameSubnet(srcIP, dstIP);
        }
        
        return features;
    }

    // Check if IP is private
    isPrivateIP(ip) {
        if (!ip) return false;
        
        const parts = ip.split('.').map(Number);
        if (parts.length !== 4) return false;
        
        // 10.0.0.0/8
        if (parts[0] === 10) return true;
        
        // 172.16.0.0/12
        if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
        
        // 192.168.0.0/16
        if (parts[0] === 192 && parts[1] === 168) return true;
        
        return false;
    }

    // Get IP class
    getIPClass(ip) {
        if (!ip) return 'unknown';
        
        const firstOctet = parseInt(ip.split('.')[0]);
        
        if (firstOctet >= 1 && firstOctet <= 126) return 'A';
        if (firstOctet >= 128 && firstOctet <= 191) return 'B';
        if (firstOctet >= 192 && firstOctet <= 223) return 'C';
        if (firstOctet >= 224 && firstOctet <= 239) return 'D';
        if (firstOctet >= 240 && firstOctet <= 255) return 'E';
        
        return 'unknown';
    }

    // Check if IPs are in same subnet (simple /24 check)
    isSameSubnet(ip1, ip2) {
        if (!ip1 || !ip2) return false;
        
        const subnet1 = ip1.split('.').slice(0, 3).join('.');
        const subnet2 = ip2.split('.').slice(0, 3).join('.');
        
        return subnet1 === subnet2;
    }

    // Extract port-based features
    extractPortFeatures(srcPort, dstPort) {
        const features = {};
        
        if (srcPort !== undefined && srcPort !== null) {
            features.src_port_is_privileged = srcPort < 1024;
            features.src_port_is_ephemeral = srcPort >= 49152;
        }
        
        if (dstPort !== undefined && dstPort !== null) {
            features.dst_port_is_privileged = dstPort < 1024;
            features.dst_port_is_ephemeral = dstPort >= 49152;
            features.dst_port_is_common = this.isCommonPort(dstPort);
            features.dst_port_category = this.getPortCategory(dstPort);
        }
        
        return features;
    }

    // Check if port is commonly used
    isCommonPort(port) {
        const commonPorts = [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080];
        return commonPorts.includes(port);
    }

    // Get port category
    getPortCategory(port) {
        const categories = {
            'web': [80, 443, 8080, 8443],
            'mail': [25, 110, 143, 587, 993, 995],
            'database': [3306, 5432, 1433, 27017],
            'remote': [22, 23, 3389, 5900],
            'dns': [53],
            'file': [20, 21, 445, 139]
        };
        
        for (const [category, ports] of Object.entries(categories)) {
            if (ports.includes(port)) return category;
        }
        
        return 'other';
    }

    // Extract protocol features
    extractProtocolFeatures(protocol) {
        if (!protocol) return {};
        
        const proto = protocol.toUpperCase();
        
        return {
            is_tcp: proto === 'TCP',
            is_udp: proto === 'UDP',
            is_icmp: proto === 'ICMP',
            protocol_encoded: this.encodeProtocol(proto)
        };
    }

    // Encode protocol as number
    encodeProtocol(protocol) {
        const mapping = { 'TCP': 6, 'UDP': 17, 'ICMP': 1 };
        return mapping[protocol] || 0;
    }

    // Extract traffic features
    extractTrafficFeatures(record) {
        const features = {};
        
        if (record.bytes !== undefined && record.packets !== undefined && record.packets > 0) {
            features.bytes_per_packet = record.bytes / record.packets;
        }
        
        if (record.duration !== undefined && record.duration > 0) {
            if (record.bytes !== undefined) {
                features.bytes_per_second = record.bytes / record.duration;
            }
            if (record.packets !== undefined) {
                features.packets_per_second = record.packets / record.duration;
            }
        }
        
        // Traffic size categories
        if (record.bytes !== undefined) {
            features.is_small_traffic = record.bytes < 100;
            features.is_large_traffic = record.bytes > 10000;
        }
        
        return features;
    }

    // Extract flag features
    extractFlagFeatures(flags) {
        if (!flags) return {};
        
        const flagStr = flags.toString().toUpperCase();
        
        return {
            has_syn: flagStr.includes('SYN'),
            has_ack: flagStr.includes('ACK'),
            has_fin: flagStr.includes('FIN'),
            has_rst: flagStr.includes('RST'),
            has_psh: flagStr.includes('PSH'),
            has_urg: flagStr.includes('URG'),
            flag_count: flagStr.split(',').length,
            is_suspicious_flags: this.hasSuspiciousFlags(flagStr)
        };
    }

    // Check for suspicious flag combinations
    hasSuspiciousFlags(flags) {
        // NULL scan (no flags)
        if (flags.length === 0) return true;
        
        // XMAS scan (FIN, PSH, URG)
        if (flags.includes('FIN') && flags.includes('PSH') && flags.includes('URG')) return true;
        
        // SYN-FIN (invalid combination)
        if (flags.includes('SYN') && flags.includes('FIN')) return true;
        
        return false;
    }

    // Extract statistical features
    extractStatisticalFeatures(record) {
        const features = {};
        
        // Entropy of data (simplified - would need actual payload)
        if (record.bytes !== undefined) {
            features.entropy_estimate = this.estimateEntropy(record.bytes);
        }
        
        // Anomaly indicators
        features.is_anomalous_size = this.isAnomalousSize(record.bytes);
        features.is_anomalous_duration = this.isAnomalousDuration(record.duration);
        
        return features;
    }

    // Estimate entropy (simplified)
    estimateEntropy(bytes) {
        if (!bytes) return 0;
        // Simplified entropy estimate based on size
        // In real scenario, would calculate from actual payload
        return Math.min(8, Math.log2(bytes + 1));
    }

    // Check if size is anomalous
    isAnomalousSize(bytes) {
        if (bytes === undefined) return false;
        // Very small or very large packets can be suspicious
        return bytes < 20 || bytes > 65000;
    }

    // Check if duration is anomalous
    isAnomalousDuration(duration) {
        if (duration === undefined) return false;
        // Very short or very long connections
        return duration < 0.001 || duration > 3600;
    }

    // Batch extract features
    extractBatch(records) {
        return records.map(record => this.extractFeatures(record));
    }

    // Get feature vector for ML (numeric only)
    getFeatureVector(features) {
        const numericFields = [
            'hour', 'day_of_week', 'src_port', 'dst_port',
            'bytes', 'packets', 'duration', 'protocol_encoded',
            'bytes_per_packet', 'bytes_per_second', 'packets_per_second',
            'flag_count', 'entropy_estimate'
        ];
        
        const booleanFields = [
            'is_weekend', 'is_business_hours', 'src_is_private', 'dst_is_private',
            'same_subnet', 'src_port_is_privileged', 'dst_port_is_privileged',
            'dst_port_is_common', 'is_tcp', 'is_udp', 'is_icmp',
            'has_syn', 'has_ack', 'has_fin', 'has_rst', 'has_psh', 'has_urg',
            'is_suspicious_flags', 'is_small_traffic', 'is_large_traffic',
            'is_anomalous_size', 'is_anomalous_duration'
        ];
        
        const vector = [];
        
        // Add numeric features
        for (const field of numericFields) {
            vector.push(features[field] !== undefined ? features[field] : 0);
        }
        
        // Add boolean features (as 0/1)
        for (const field of booleanFields) {
            vector.push(features[field] ? 1 : 0);
        }
        
        return vector;
    }

    // Normalize feature vector
    normalize(vector, stats = null) {
        if (!stats) {
            // Calculate stats from vector
            stats = this.calculateStats([vector]);
        }
        
        return vector.map((value, index) => {
            const mean = stats.means[index] || 0;
            const std = stats.stds[index] || 1;
            return std > 0 ? (value - mean) / std : 0;
        });
    }

    // Calculate statistics for normalization
    calculateStats(vectors) {
        if (vectors.length === 0) return { means: [], stds: [] };
        
        const numFeatures = vectors[0].length;
        const means = new Array(numFeatures).fill(0);
        const stds = new Array(numFeatures).fill(0);
        
        // Calculate means
        for (const vector of vectors) {
            for (let i = 0; i < numFeatures; i++) {
                means[i] += vector[i];
            }
        }
        
        for (let i = 0; i < numFeatures; i++) {
            means[i] /= vectors.length;
        }
        
        // Calculate standard deviations
        for (const vector of vectors) {
            for (let i = 0; i < numFeatures; i++) {
                stds[i] += Math.pow(vector[i] - means[i], 2);
            }
        }
        
        for (let i = 0; i < numFeatures; i++) {
            stds[i] = Math.sqrt(stds[i] / vectors.length);
        }
        
        return { means, stds };
    }
}

export default new FeatureExtractor();
