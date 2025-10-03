// ML Model Module
import storage from './storage.js';
import extractor from './extractor.js';

export class MLModel {
    constructor() {
        this.models = [];
        this.activeModel = null;
        this.loadModels();
    }

    // Load models from storage
    loadModels() {
        this.models = storage.get('models') || [];
        const active = this.models.find(m => m.active);
        if (active) {
            this.activeModel = active;
        }
    }

    // Add new model
    addModel(modelData) {
        const model = {
            id: storage.generateId(),
            name: modelData.name,
            type: modelData.type, // logistic, random_forest, decision_tree, neural_network
            description: modelData.description || '',
            weights: modelData.weights || null,
            parameters: modelData.parameters || {},
            metadata: modelData.metadata || {},
            active: false,
            createdAt: new Date().toISOString(),
            accuracy: null,
            precision: null,
            recall: null,
            f1Score: null
        };

        this.models.push(model);
        storage.update('models', this.models);
        storage.addAudit('model_added', { modelId: model.id, name: model.name, type: model.type });

        return model;
    }

    // Activate model
    activateModel(modelId) {
        // Deactivate all models
        this.models.forEach(m => m.active = false);

        // Activate selected model
        const model = this.models.find(m => m.id === modelId);
        if (!model) {
            throw new Error('Model not found');
        }

        model.active = true;
        this.activeModel = model;
        storage.update('models', this.models);
        storage.addAudit('model_activated', { modelId, name: model.name });

        return model;
    }

    // Delete model
    deleteModel(modelId) {
        const index = this.models.findIndex(m => m.id === modelId);
        if (index === -1) {
            throw new Error('Model not found');
        }

        const model = this.models[index];
        
        if (model.active) {
            this.activeModel = null;
        }

        this.models.splice(index, 1);
        storage.update('models', this.models);
        storage.addAudit('model_deleted', { modelId, name: model.name });

        return true;
    }

    // Predict using active model
    predict(features) {
        if (!this.activeModel) {
            throw new Error('No active model');
        }

        const vector = extractor.getFeatureVector(features);

        switch (this.activeModel.type) {
            case 'logistic':
                return this.predictLogistic(vector);
            case 'random_forest':
                return this.predictRandomForest(vector);
            case 'decision_tree':
                return this.predictDecisionTree(vector);
            case 'neural_network':
                return this.predictNeuralNetwork(vector);
            default:
                throw new Error(`Unsupported model type: ${this.activeModel.type}`);
        }
    }

    // Logistic regression prediction
    predictLogistic(vector) {
        const weights = this.activeModel.weights;
        if (!weights || !weights.coefficients) {
            throw new Error('Invalid logistic model weights');
        }

        const { coefficients, intercept } = weights;
        
        // Calculate linear combination
        let z = intercept || 0;
        for (let i = 0; i < Math.min(vector.length, coefficients.length); i++) {
            z += vector[i] * coefficients[i];
        }

        // Sigmoid function
        const probability = 1 / (1 + Math.exp(-z));

        return {
            prediction: probability > 0.5 ? 1 : 0,
            confidence: probability,
            label: probability > 0.5 ? 'malicious' : 'normal'
        };
    }

    // Random Forest prediction
    predictRandomForest(vector) {
        const trees = this.activeModel.weights?.trees;
        if (!trees || trees.length === 0) {
            throw new Error('Invalid random forest model');
        }

        // Get predictions from all trees
        const predictions = trees.map(tree => this.predictTree(tree, vector));
        
        // Majority vote
        const maliciousVotes = predictions.filter(p => p === 1).length;
        const confidence = maliciousVotes / predictions.length;

        return {
            prediction: confidence > 0.5 ? 1 : 0,
            confidence: confidence,
            label: confidence > 0.5 ? 'malicious' : 'normal'
        };
    }

    // Decision tree prediction
    predictDecisionTree(vector) {
        const tree = this.activeModel.weights?.tree;
        if (!tree) {
            throw new Error('Invalid decision tree model');
        }

        const prediction = this.predictTree(tree, vector);
        const confidence = tree.confidence || 0.8;

        return {
            prediction,
            confidence,
            label: prediction === 1 ? 'malicious' : 'normal'
        };
    }

    // Traverse decision tree
    predictTree(node, vector) {
        if (node.leaf) {
            return node.value;
        }

        const featureValue = vector[node.feature];
        
        if (featureValue <= node.threshold) {
            return this.predictTree(node.left, vector);
        } else {
            return this.predictTree(node.right, vector);
        }
    }

    // Neural network prediction (simple feedforward)
    predictNeuralNetwork(vector) {
        const { layers } = this.activeModel.weights;
        if (!layers || layers.length === 0) {
            throw new Error('Invalid neural network model');
        }

        let activation = vector;

        // Forward pass through layers
        for (const layer of layers) {
            activation = this.forwardLayer(activation, layer);
        }

        // Output is probability
        const probability = activation[0];

        return {
            prediction: probability > 0.5 ? 1 : 0,
            confidence: probability,
            label: probability > 0.5 ? 'malicious' : 'normal'
        };
    }

    // Forward pass through a layer
    forwardLayer(input, layer) {
        const { weights, biases, activation } = layer;
        const output = [];

        for (let i = 0; i < weights.length; i++) {
            let sum = biases[i];
            for (let j = 0; j < input.length; j++) {
                sum += input[j] * weights[i][j];
            }
            
            // Apply activation function
            output.push(this.activate(sum, activation));
        }

        return output;
    }

    // Activation functions
    activate(x, type = 'relu') {
        switch (type) {
            case 'sigmoid':
                return 1 / (1 + Math.exp(-x));
            case 'relu':
                return Math.max(0, x);
            case 'tanh':
                return Math.tanh(x);
            case 'linear':
                return x;
            default:
                return x;
        }
    }

    // Batch prediction
    predictBatch(featuresArray) {
        return featuresArray.map(features => this.predict(features));
    }

    // Evaluate model on test set
    evaluate(testData) {
        if (!this.activeModel) {
            throw new Error('No active model');
        }

        let truePositives = 0;
        let trueNegatives = 0;
        let falsePositives = 0;
        let falseNegatives = 0;

        for (const record of testData) {
            const features = extractor.extractFeatures(record);
            const result = this.predict(features);
            
            const predicted = result.prediction;
            const actual = record.label === 'malicious' || record.label === 1 ? 1 : 0;

            if (predicted === 1 && actual === 1) truePositives++;
            else if (predicted === 0 && actual === 0) trueNegatives++;
            else if (predicted === 1 && actual === 0) falsePositives++;
            else if (predicted === 0 && actual === 1) falseNegatives++;
        }

        const total = testData.length;
        const accuracy = (truePositives + trueNegatives) / total;
        const precision = truePositives / (truePositives + falsePositives) || 0;
        const recall = truePositives / (truePositives + falseNegatives) || 0;
        const f1Score = 2 * (precision * recall) / (precision + recall) || 0;

        const metrics = {
            accuracy,
            precision,
            recall,
            f1Score,
            truePositives,
            trueNegatives,
            falsePositives,
            falseNegatives,
            total
        };

        // Update model metrics
        this.activeModel.accuracy = accuracy;
        this.activeModel.precision = precision;
        this.activeModel.recall = recall;
        this.activeModel.f1Score = f1Score;
        storage.update('models', this.models);

        return metrics;
    }

    // Get all models
    getModels() {
        return this.models;
    }

    // Get active model
    getActiveModel() {
        return this.activeModel;
    }

    // Create sample logistic regression model
    static createSampleLogisticModel() {
        // Simple logistic regression with random weights
        const numFeatures = 36; // Based on feature vector size
        const coefficients = Array(numFeatures).fill(0).map(() => Math.random() * 2 - 1);

        return {
            name: 'Sample Logistic Regression',
            type: 'logistic',
            description: 'Demo logistic regression model with random weights',
            weights: {
                coefficients,
                intercept: 0
            },
            metadata: {
                features: numFeatures,
                trained: new Date().toISOString()
            }
        };
    }

    // Create sample decision tree model
    static createSampleDecisionTree() {
        return {
            name: 'Sample Decision Tree',
            type: 'decision_tree',
            description: 'Demo decision tree for intrusion detection',
            weights: {
                tree: {
                    feature: 12, // bytes_per_packet
                    threshold: 500,
                    left: {
                        feature: 17, // is_suspicious_flags
                        threshold: 0.5,
                        left: { leaf: true, value: 0 },
                        right: { leaf: true, value: 1 }
                    },
                    right: {
                        feature: 6, // bytes
                        threshold: 10000,
                        left: { leaf: true, value: 0 },
                        right: { leaf: true, value: 1 }
                    }
                },
                confidence: 0.85
            },
            metadata: {
                maxDepth: 3,
                trained: new Date().toISOString()
            }
        };
    }
}

export default new MLModel();
