"""
Predictive Vulnerability Discovery for VectorHunt AI.
Uses machine learning to predict potential zero-day vulnerabilities.
"""

import asyncio
import json
import re
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib

from ..utils.logging import get_logger
from ..database import database_manager
from ..knowledge_base import knowledge_base

logger = get_logger("predictive_discovery")


@dataclass
class VulnerabilityPattern:
    """Represents a learned vulnerability pattern"""
    pattern_id: str
    description: str
    features: Dict[str, Any]
    confidence: float
    severity: str
    affected_technologies: List[str]
    discovered_date: datetime
    prediction_accuracy: float = 0.0
    false_positives: int = 0
    true_positives: int = 0


@dataclass
class TargetAnalysis:
    """Analysis result for a target"""
    target: str
    predicted_vulnerabilities: List[Dict[str, Any]]
    risk_score: float
    confidence: float
    analysis_timestamp: datetime
    features_used: Dict[str, Any]


class PredictiveVulnerabilityDiscovery:
    """
    Advanced ML-powered system for predicting zero-day vulnerabilities.
    Uses pattern recognition, anomaly detection, and predictive modeling.
    """

    def __init__(self, model_path: str = "predictive_models"):
        self.model_path = model_path
        self.patterns: Dict[str, VulnerabilityPattern] = {}
        self.ml_models = {}
        self.feature_scaler = StandardScaler()

        # Pattern recognition models
        self.anomaly_detector = None
        self.vulnerability_classifier = None

        # Historical data for training
        self.training_data: List[Dict[str, Any]] = []

        self._load_models()
        logger.info("Predictive Vulnerability Discovery initialized")

    def _load_models(self) -> None:
        """Load saved ML models and patterns"""
        try:
            # Load patterns
            pattern_file = f"{self.model_path}/patterns.json"
            with open(pattern_file, 'r') as f:
                patterns_data = json.load(f)
                self.patterns = {}
                for pid, data in patterns_data.items():
                    # Convert string date back to datetime
                    if 'discovered_date' in data and isinstance(data['discovered_date'], str):
                        data['discovered_date'] = datetime.fromisoformat(data['discovered_date'])
                    # Ensure numeric fields are floats/ints
                    if 'confidence' in data:
                        data['confidence'] = float(data['confidence'])
                    if 'prediction_accuracy' in data:
                        data['prediction_accuracy'] = float(data['prediction_accuracy'])
                    if 'false_positives' in data:
                        data['false_positives'] = int(data['false_positives'])
                    if 'true_positives' in data:
                        data['true_positives'] = int(data['true_positives'])
                    self.patterns[pid] = VulnerabilityPattern(**data)

            # Load ML models
            if (self.model_path / "anomaly_detector.pkl").exists():
                self.anomaly_detector = joblib.load(f"{self.model_path}/anomaly_detector.pkl")

            if (self.model_path / "vulnerability_classifier.pkl").exists():
                self.vulnerability_classifier = joblib.load(f"{self.model_path}/vulnerability_classifier.pkl")

            if (self.model_path / "feature_scaler.pkl").exists():
                self.feature_scaler = joblib.load(f"{self.model_path}/feature_scaler.pkl")

            logger.info(f"Loaded {len(self.patterns)} vulnerability patterns and ML models")

        except FileNotFoundError:
            logger.info("No existing predictive models found, starting fresh")
            self._initialize_default_patterns()
        except Exception as e:
            logger.error(f"Failed to load predictive models: {e}")
            self._initialize_default_patterns()

    def _initialize_default_patterns(self) -> None:
        """Initialize default vulnerability patterns"""
        default_patterns = {
            "buffer_overflow": VulnerabilityPattern(
                pattern_id="buffer_overflow",
                description="Buffer overflow vulnerabilities in C/C++ applications",
                features={
                    "language": "c,cpp",
                    "has_buffer_operations": True,
                    "missing_bounds_check": True,
                    "uses_dangerous_functions": True
                },
                confidence=0.75,
                severity="high",
                affected_technologies=["c", "cpp", "legacy_applications"],
                discovered_date=datetime.now()
            ),
            "sql_injection": VulnerabilityPattern(
                pattern_id="sql_injection",
                description="SQL injection vulnerabilities in web applications",
                features={
                    "technology": "web",
                    "has_database": True,
                    "uses_dynamic_queries": True,
                    "missing_input_sanitization": True
                },
                confidence=0.85,
                severity="critical",
                affected_technologies=["php", "java", "python", "nodejs"],
                discovered_date=datetime.now()
            ),
            "xss_vulnerability": VulnerabilityPattern(
                pattern_id="xss_vulnerability",
                description="Cross-site scripting vulnerabilities",
                features={
                    "technology": "web",
                    "renders_user_input": True,
                    "missing_output_encoding": True,
                    "has_javascript": True
                },
                confidence=0.80,
                severity="high",
                affected_technologies=["javascript", "php", "java", "python"],
                discovered_date=datetime.now()
            ),
            "weak_crypto": VulnerabilityPattern(
                pattern_id="weak_crypto",
                description="Weak cryptographic implementations",
                features={
                    "uses_crypto": True,
                    "weak_algorithms": True,
                    "hardcoded_keys": True,
                    "missing_key_rotation": True
                },
                confidence=0.70,
                severity="medium",
                affected_technologies=["all"],
                discovered_date=datetime.now()
            ),
            "deserialization": VulnerabilityPattern(
                pattern_id="deserialization",
                description="Insecure deserialization vulnerabilities",
                features={
                    "language": "java,python,php",
                    "uses_serialization": True,
                    "missing_validation": True,
                    "trusted_input": False
                },
                confidence=0.65,
                severity="high",
                affected_technologies=["java", "python", "php", ".net"],
                discovered_date=datetime.now()
            )
        }

        self.patterns.update(default_patterns)
        self._save_patterns()

    def _save_patterns(self) -> None:
        """Save vulnerability patterns to disk"""
        try:
            import os
            os.makedirs(self.model_path, exist_ok=True)

            patterns_data = {
                pid: {
                    'pattern_id': p.pattern_id,
                    'description': p.description,
                    'features': p.features,
                    'confidence': p.confidence,
                    'severity': p.severity,
                    'affected_technologies': p.affected_technologies,
                    'discovered_date': p.discovered_date.isoformat(),
                    'prediction_accuracy': p.prediction_accuracy,
                    'false_positives': p.false_positives,
                    'true_positives': p.true_positives
                }
                for pid, p in self.patterns.items()
            }

            with open(f"{self.model_path}/patterns.json", 'w') as f:
                json.dump(patterns_data, f, indent=2)

        except Exception as e:
            logger.error(f"Failed to save patterns: {e}")

    async def analyze_target(self, target: str, target_info: Dict[str, Any]) -> TargetAnalysis:
        """
        Analyze a target for potential zero-day vulnerabilities using predictive models.
        """
        try:
            logger.info(f"Starting predictive analysis for {target}")

            # Extract features from target
            features = self._extract_target_features(target, target_info)

            # Apply pattern-based prediction
            pattern_predictions = self._predict_from_patterns(features)

            # Apply ML-based prediction
            ml_predictions = await self._predict_with_ml_models(features)

            # Combine predictions
            all_predictions = pattern_predictions + ml_predictions

            # Calculate overall risk score
            risk_score = self._calculate_risk_score(all_predictions, features)

            # Calculate confidence
            confidence = self._calculate_prediction_confidence(all_predictions)

            analysis = TargetAnalysis(
                target=target,
                predicted_vulnerabilities=all_predictions,
                risk_score=risk_score,
                confidence=confidence,
                analysis_timestamp=datetime.now(),
                features_used=features
            )

            logger.info(f"Completed predictive analysis for {target}: {len(all_predictions)} predictions")
            return analysis

        except Exception as e:
            logger.error(f"Failed to analyze target {target}: {e}")
            return TargetAnalysis(
                target=target,
                predicted_vulnerabilities=[],
                risk_score=0.0,
                confidence=0.0,
                analysis_timestamp=datetime.now(),
                features_used={}
            )

    def _extract_target_features(self, target: str, target_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract relevant features from target for prediction"""
        features = {
            'target_type': 'unknown',
            'technologies': [],
            'has_web_interface': False,
            'has_api': False,
            'uses_database': False,
            'programming_languages': [],
            'frameworks': [],
            'has_authentication': False,
            'has_file_upload': False,
            'uses_encryption': False,
            'open_ports': [],
            'services': [],
            'vulnerability_history': [],
            'code_complexity': 'unknown',
            'last_updated': 'unknown'
        }

        # Extract from target_info
        if 'technology_stack' in target_info:
            features['technologies'] = target_info['technology_stack']

        if 'web_technologies' in target_info:
            features['has_web_interface'] = True
            features['frameworks'].extend(target_info['web_technologies'])

        if 'api_endpoints' in target_info:
            features['has_api'] = len(target_info['api_endpoints']) > 0

        if 'database_type' in target_info:
            features['uses_database'] = True

        if 'programming_languages' in target_info:
            features['programming_languages'] = target_info['programming_languages']

        if 'authentication_type' in target_info:
            features['has_authentication'] = True

        if 'file_upload_endpoints' in target_info:
            features['has_file_upload'] = len(target_info['file_upload_endpoints']) > 0

        if 'encryption_used' in target_info:
            features['uses_encryption'] = target_info['encryption_used']

        if 'open_ports' in target_info:
            features['open_ports'] = target_info['open_ports']

        if 'services' in target_info:
            features['services'] = list(target_info['services'].keys())

        # Determine target type
        if features['has_web_interface']:
            features['target_type'] = 'web'
        elif features['open_ports']:
            features['target_type'] = 'network_service'
        else:
            features['target_type'] = 'application'

        return features

    def _predict_from_patterns(self, features: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Predict vulnerabilities using pattern matching"""
        predictions = []

        for pattern_id, pattern in self.patterns.items():
            match_score = self._calculate_pattern_match(pattern, features)

            if match_score > 0.3:  # Minimum threshold
                prediction = {
                    'vulnerability_type': pattern_id,
                    'description': pattern.description,
                    'severity': pattern.severity,
                    'confidence': pattern.confidence * match_score,
                    'affected_components': self._identify_affected_components(pattern, features),
                    'recommendations': self._generate_recommendations(pattern_id),
                    'prediction_method': 'pattern_matching',
                    'pattern_match_score': match_score
                }
                predictions.append(prediction)

        return predictions

    def _calculate_pattern_match(self, pattern: VulnerabilityPattern, features: Dict[str, Any]) -> float:
        """Calculate how well a pattern matches the target features"""
        match_score = 0.0
        total_features = len(pattern.features)

        for feature_key, expected_value in pattern.features.items():
            if feature_key in features:
                actual_value = features[feature_key]

                if isinstance(expected_value, bool):
                    if actual_value == expected_value:
                        match_score += 1.0
                elif isinstance(expected_value, (list, str)):
                    if isinstance(expected_value, str):
                        expected_list = [v.strip() for v in expected_value.split(',')]
                    else:
                        expected_list = expected_value

                    if isinstance(actual_value, list):
                        # Check if any expected value matches any actual value
                        if any(exp in actual_value for exp in expected_list if exp):
                            match_score += 1.0
                    elif actual_value in expected_list:
                        match_score += 1.0

        return match_score / total_features if total_features > 0 else 0.0

    def _identify_affected_components(self, pattern: VulnerabilityPattern, features: Dict[str, Any]) -> List[str]:
        """Identify which components are likely affected"""
        affected = []

        # Check technologies
        if 'technologies' in features:
            affected.extend([
                tech for tech in features['technologies']
                if tech in pattern.affected_technologies or 'all' in pattern.affected_technologies
            ])

        # Check programming languages
        if 'programming_languages' in features:
            affected.extend([
                lang for lang in features['programming_languages']
                if lang in pattern.affected_technologies
            ])

        # Check services
        if 'services' in features:
            affected.extend([
                service for service in features['services']
                if any(tech in service.lower() for tech in pattern.affected_technologies)
            ])

        return list(set(affected))  # Remove duplicates

    def _generate_recommendations(self, vulnerability_type: str) -> List[str]:
        """Generate remediation recommendations for a vulnerability type"""
        recommendations = {
            'buffer_overflow': [
                'Implement proper bounds checking',
                'Use safe string functions (strncpy, strncat)',
                'Enable stack canaries and ASLR',
                'Regular code reviews for buffer operations'
            ],
            'sql_injection': [
                'Use parameterized queries or prepared statements',
                'Implement input validation and sanitization',
                'Use ORM frameworks with built-in protection',
                'Regular security testing with SQLMap'
            ],
            'xss_vulnerability': [
                'Implement output encoding for user input',
                'Use Content Security Policy (CSP)',
                'Validate and sanitize all user inputs',
                'Use modern frontend frameworks with XSS protection'
            ],
            'weak_crypto': [
                'Use strong encryption algorithms (AES-256, ChaCha20)',
                'Implement proper key management',
                'Regular key rotation policies',
                'Use hardware security modules (HSM) when possible'
            ],
            'deserialization': [
                'Avoid deserializing untrusted data',
                'Implement data validation before deserialization',
                'Use safe deserialization libraries',
                'Implement integrity checks for serialized data'
            ]
        }

        return recommendations.get(vulnerability_type, ['Conduct thorough security assessment'])

    async def _predict_with_ml_models(self, features: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Use trained ML models for vulnerability prediction"""
        predictions = []

        if not self.vulnerability_classifier:
            return predictions

        try:
            # Convert features to numerical vector
            feature_vector = self._features_to_vector(features)

            if feature_vector is not None:
                # Scale features
                scaled_features = self.feature_scaler.transform([feature_vector])

                # Get predictions
                probabilities = self.vulnerability_classifier.predict_proba(scaled_features)[0]

                # Get top predictions
                vuln_types = ['buffer_overflow', 'sql_injection', 'xss_vulnerability', 'weak_crypto', 'deserialization']
                top_indices = np.argsort(probabilities)[-3:][::-1]  # Top 3 predictions

                for idx in top_indices:
                    if probabilities[idx] > 0.3:  # Minimum confidence
                        vuln_type = vuln_types[idx]
                        pattern = self.patterns.get(vuln_type)

                        if pattern:
                            prediction = {
                                'vulnerability_type': vuln_type,
                                'description': pattern.description,
                                'severity': pattern.severity,
                                'confidence': float(probabilities[idx]),
                                'affected_components': self._identify_affected_components(pattern, features),
                                'recommendations': self._generate_recommendations(vuln_type),
                                'prediction_method': 'machine_learning'
                            }
                            predictions.append(prediction)

        except Exception as e:
            logger.error(f"ML prediction failed: {e}")

        return predictions

    def _features_to_vector(self, features: Dict[str, Any]) -> Optional[List[float]]:
        """Convert features dictionary to numerical vector"""
        try:
            vector = []

            # Binary features
            vector.append(1.0 if features.get('has_web_interface', False) else 0.0)
            vector.append(1.0 if features.get('has_api', False) else 0.0)
            vector.append(1.0 if features.get('uses_database', False) else 0.0)
            vector.append(1.0 if features.get('has_authentication', False) else 0.0)
            vector.append(1.0 if features.get('has_file_upload', False) else 0.0)
            vector.append(1.0 if features.get('uses_encryption', False) else 0.0)

            # Numerical features
            vector.append(len(features.get('technologies', [])))
            vector.append(len(features.get('programming_languages', [])))
            vector.append(len(features.get('open_ports', [])))
            vector.append(len(features.get('services', [])))

            # Categorical features (one-hot encoded)
            target_types = ['web', 'network_service', 'application']
            for ttype in target_types:
                vector.append(1.0 if features.get('target_type') == ttype else 0.0)

            return vector

        except Exception as e:
            logger.error(f"Feature vector conversion failed: {e}")
            return None

    def _calculate_risk_score(self, predictions: List[Dict[str, Any]], features: Dict[str, Any]) -> float:
        """Calculate overall risk score from predictions"""
        if not predictions:
            return 0.0

        severity_weights = {
            'critical': 1.0,
            'high': 0.8,
            'medium': 0.6,
            'low': 0.4,
            'info': 0.2
        }

        total_score = 0.0
        total_weight = 0.0

        for pred in predictions:
            severity = pred.get('severity', 'medium')
            confidence = pred.get('confidence', 0.5)
            weight = severity_weights.get(severity, 0.5)

            total_score += confidence * weight
            total_weight += weight

        base_score = total_score / total_weight if total_weight > 0 else 0.0

        # Adjust based on target characteristics
        if features.get('has_authentication'):
            base_score *= 1.2  # Higher risk if authentication is involved

        if features.get('has_file_upload'):
            base_score *= 1.1  # File upload increases risk

        if len(features.get('open_ports', [])) > 10:
            base_score *= 1.15  # Many open ports increase attack surface

        return min(base_score, 10.0)  # Cap at 10.0

    def _calculate_prediction_confidence(self, predictions: List[Dict[str, Any]]) -> float:
        """Calculate overall confidence in predictions"""
        if not predictions:
            return 0.0

        confidences = [pred.get('confidence', 0.0) for pred in predictions]
        return sum(confidences) / len(confidences)

    async def train_models(self, historical_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Train ML models using historical vulnerability data"""
        try:
            logger.info(f"Training predictive models with {len(historical_data)} samples")

            # Prepare training data
            X, y = self._prepare_training_data(historical_data)

            if len(X) < 10:
                return {"success": False, "error": "Insufficient training data"}

            # Split data
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

            # Fit scaler
            self.feature_scaler.fit(X_train)

            # Scale features
            X_train_scaled = self.feature_scaler.transform(X_train)
            X_test_scaled = self.feature_scaler.transform(X_test)

            # Train vulnerability classifier
            self.vulnerability_classifier = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42
            )
            self.vulnerability_classifier.fit(X_train_scaled, y_train)

            # Train anomaly detector
            self.anomaly_detector = IsolationForest(
                contamination=0.1,
                random_state=42
            )
            self.anomaly_detector.fit(X_train_scaled)

            # Evaluate models
            train_score = self.vulnerability_classifier.score(X_train_scaled, y_train)
            test_score = self.vulnerability_classifier.score(X_test_scaled, y_test)

            # Save models
            self._save_models()

            result = {
                "success": True,
                "training_samples": len(X_train),
                "test_samples": len(X_test),
                "training_accuracy": train_score,
                "test_accuracy": test_score,
                "features_used": X.shape[1]
            }

            logger.info(f"Model training completed: {result}")
            return result

        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return {"success": False, "error": str(e)}

    def _prepare_training_data(self, historical_data: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
        """Prepare historical data for ML training"""
        X = []
        y = []

        vuln_type_mapping = {
            'buffer_overflow': 0,
            'sql_injection': 1,
            'xss_vulnerability': 2,
            'weak_crypto': 3,
            'deserialization': 4
        }

        for sample in historical_data:
            features = self._extract_target_features(
                sample.get('target', ''),
                sample.get('target_info', {})
            )

            feature_vector = self._features_to_vector(features)
            if feature_vector is not None:
                X.append(feature_vector)

                # Determine label based on known vulnerabilities
                known_vulns = sample.get('known_vulnerabilities', [])
                if known_vulns:
                    # Use the most severe vulnerability type
                    vuln_types = [v.get('type', '') for v in known_vulns]
                    for vuln_type in vuln_type_mapping.keys():
                        if any(vuln_type in vt.lower() for vt in vuln_types):
                            y.append(vuln_type_mapping[vuln_type])
                            break
                    else:
                        y.append(5)  # Unknown/other
                else:
                    y.append(5)  # No known vulnerabilities

        return np.array(X), np.array(y)

    def _save_models(self) -> None:
        """Save trained ML models"""
        try:
            import os
            os.makedirs(self.model_path, exist_ok=True)

            if self.anomaly_detector:
                joblib.dump(self.anomaly_detector, f"{self.model_path}/anomaly_detector.pkl")

            if self.vulnerability_classifier:
                joblib.dump(self.vulnerability_classifier, f"{self.model_path}/vulnerability_classifier.pkl")

            if hasattr(self, 'feature_scaler'):
                joblib.dump(self.feature_scaler, f"{self.model_path}/feature_scaler.pkl")

            logger.info("ML models saved successfully")

        except Exception as e:
            logger.error(f"Failed to save ML models: {e}")

    def update_pattern_accuracy(self, pattern_id: str, was_correct: bool) -> None:
        """Update pattern prediction accuracy"""
        if pattern_id in self.patterns:
            pattern = self.patterns[pattern_id]
            if was_correct:
                pattern.true_positives += 1
            else:
                pattern.false_positives += 1

            total_predictions = pattern.true_positives + pattern.false_positives
            if total_predictions > 0:
                pattern.prediction_accuracy = pattern.true_positives / total_predictions

            self._save_patterns()

    def get_prediction_statistics(self) -> Dict[str, Any]:
        """Get statistics about prediction performance"""
        stats = {
            'total_patterns': len(self.patterns),
            'pattern_performance': {},
            'ml_model_status': {
                'classifier_trained': self.vulnerability_classifier is not None,
                'anomaly_detector_trained': self.anomaly_detector is not None
            }
        }

        for pattern_id, pattern in self.patterns.items():
            total_predictions = pattern.true_positives + pattern.false_positives
            stats['pattern_performance'][pattern_id] = {
                'accuracy': pattern.prediction_accuracy,
                'total_predictions': total_predictions,
                'true_positives': pattern.true_positives,
                'false_positives': pattern.false_positives,
                'confidence': pattern.confidence
            }

        return stats