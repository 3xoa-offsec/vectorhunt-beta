"""
Neural Network Optimizer for VectorHunt AI.
Uses neural networks to optimize security tool parameters automatically.
"""

import asyncio
import json
import numpy as np
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPRegressor, MLPClassifier
import joblib
import torch
import torch.nn as nn
import torch.optim as optim

from ..utils.logging import get_logger

logger = get_logger("neural_optimizer")


@dataclass
class OptimizationResult:
    """Result of parameter optimization"""
    tool_name: str
    original_parameters: Dict[str, Any]
    optimized_parameters: Dict[str, Any]
    expected_improvement: float
    confidence: float
    optimization_timestamp: datetime
    method_used: str


@dataclass
class ParameterSet:
    """A set of tool parameters with performance metrics"""
    parameters: Dict[str, Any]
    performance_score: float
    execution_time: float
    success_rate: float
    resource_usage: Dict[str, float]
    timestamp: datetime


class SimpleParameterNetwork(nn.Module):
    """Simple neural network for parameter optimization"""

    def __init__(self, input_size: int, hidden_size: int = 64, output_size: int = 1):
        super(SimpleParameterNetwork, self).__init__()
        self.network = nn.Sequential(
            nn.Linear(input_size, hidden_size),
            nn.ReLU(),
            nn.Linear(hidden_size, hidden_size),
            nn.ReLU(),
            nn.Linear(hidden_size, output_size),
            nn.Sigmoid()  # Output between 0 and 1 for normalized scores
        )

    def forward(self, x):
        return self.network(x)


class NeuralNetworkOptimizer:
    """
    Advanced neural network-based parameter optimizer.
    Learns optimal parameter combinations for security tools.
    """

    def __init__(self, model_path: str = "neural_models"):
        self.model_path = model_path
        self.parameter_networks: Dict[str, SimpleParameterNetwork] = {}
        self.parameter_history: Dict[str, List[ParameterSet]] = {}
        self.scalers: Dict[str, StandardScaler] = {}

        # Optimization settings
        self.learning_rate = 0.001
        self.epochs = 100
        self.batch_size = 32

        self._load_models()
        logger.info("Neural Network Optimizer initialized")

    def _load_models(self) -> None:
        """Load saved neural network models"""
        try:
            import os
            if os.path.exists(self.model_path):
                # Load parameter networks
                network_files = [f for f in os.listdir(self.model_path) if f.endswith('_network.pth')]
                for network_file in network_files:
                    tool_name = network_file.replace('_network.pth', '')
                    model_path = os.path.join(self.model_path, network_file)

                    # Load model architecture info first
                    info_file = os.path.join(self.model_path, f'{tool_name}_info.json')
                    if os.path.exists(info_file):
                        with open(info_file, 'r') as f:
                            info = json.load(f)

                        network = SimpleParameterNetwork(
                            input_size=info['input_size'],
                            hidden_size=info.get('hidden_size', 64),
                            output_size=info.get('output_size', 1)
                        )

                        network.load_state_dict(torch.load(model_path))
                        network.eval()
                        self.parameter_networks[tool_name] = network

                # Load scalers
                scaler_files = [f for f in os.listdir(self.model_path) if f.endswith('_scaler.pkl')]
                for scaler_file in scaler_files:
                    tool_name = scaler_file.replace('_scaler.pkl', '')
                    scaler_path = os.path.join(self.model_path, scaler_file)
                    self.scalers[tool_name] = joblib.load(scaler_path)

                # Load parameter history
                history_file = os.path.join(self.model_path, 'parameter_history.json')
                if os.path.exists(history_file):
                    with open(history_file, 'r') as f:
                        history_data = json.load(f)
                        for tool_name, history in history_data.items():
                            self.parameter_history[tool_name] = [
                                ParameterSet(**item) for item in history
                            ]

                logger.info(f"Loaded neural models for {len(self.parameter_networks)} tools")

        except Exception as e:
            logger.error(f"Failed to load neural models: {e}")

    def _save_models(self) -> None:
        """Save neural network models and data"""
        try:
            import os
            os.makedirs(self.model_path, exist_ok=True)

            # Save networks
            for tool_name, network in self.parameter_networks.items():
                # Save model state
                model_path = os.path.join(self.model_path, f'{tool_name}_network.pth')
                torch.save(network.state_dict(), model_path)

                # Save model info
                info = {
                    'input_size': network.network[0].in_features,
                    'hidden_size': network.network[0].out_features,
                    'output_size': network.network[-2].out_features,
                    'saved_at': datetime.now().isoformat()
                }
                info_path = os.path.join(self.model_path, f'{tool_name}_info.json')
                with open(info_path, 'w') as f:
                    json.dump(info, f, indent=2)

            # Save scalers
            for tool_name, scaler in self.scalers.items():
                scaler_path = os.path.join(self.model_path, f'{tool_name}_scaler.pkl')
                joblib.dump(scaler, scaler_path)

            # Save parameter history
            history_data = {}
            for tool_name, history in self.parameter_history.items():
                history_data[tool_name] = [
                    {
                        'parameters': param_set.parameters,
                        'performance_score': param_set.performance_score,
                        'execution_time': param_set.execution_time,
                        'success_rate': param_set.success_rate,
                        'resource_usage': param_set.resource_usage,
                        'timestamp': param_set.timestamp.isoformat()
                    }
                    for param_set in history
                ]

            history_path = os.path.join(self.model_path, 'parameter_history.json')
            with open(history_path, 'w') as f:
                json.dump(history_data, f, indent=2)

            logger.info("Neural models saved successfully")

        except Exception as e:
            logger.error(f"Failed to save neural models: {e}")

    async def optimize_parameters(self, tool_name: str, target_info: Dict[str, Any],
                                current_parameters: Dict[str, Any] = None) -> OptimizationResult:
        """
        Optimize parameters for a security tool using neural networks.
        """
        try:
            logger.info(f"Optimizing parameters for {tool_name}")

            # Get current parameters
            if current_parameters is None:
                current_parameters = self._get_default_parameters(tool_name)

            # Extract target features
            target_features = self._extract_target_features(target_info)

            # Use neural network to predict optimal parameters
            if tool_name in self.parameter_networks:
                optimized_params = await self._optimize_with_network(
                    tool_name, target_features, current_parameters
                )
            else:
                # Use rule-based optimization as fallback
                optimized_params = self._optimize_with_rules(
                    tool_name, target_features, current_parameters
                )

            # Calculate expected improvement
            expected_improvement = self._calculate_expected_improvement(
                tool_name, current_parameters, optimized_params
            )

            # Calculate confidence
            confidence = self._calculate_optimization_confidence(tool_name, target_features)

            result = OptimizationResult(
                tool_name=tool_name,
                original_parameters=current_parameters,
                optimized_parameters=optimized_params,
                expected_improvement=expected_improvement,
                confidence=confidence,
                optimization_timestamp=datetime.now(),
                method_used='neural_network' if tool_name in self.parameter_networks else 'rule_based'
            )

            logger.info(f"Parameter optimization completed for {tool_name}: {expected_improvement:.2%} improvement")
            return result

        except Exception as e:
            logger.error(f"Parameter optimization failed for {tool_name}: {e}")
            return OptimizationResult(
                tool_name=tool_name,
                original_parameters=current_parameters or {},
                optimized_parameters=current_parameters or {},
                expected_improvement=0.0,
                confidence=0.0,
                optimization_timestamp=datetime.now(),
                method_used='failed'
            )

    def _get_default_parameters(self, tool_name: str) -> Dict[str, Any]:
        """Get default parameters for a tool"""
        defaults = {
            'nmap': {
                'scan_type': '-sV',
                'ports': '1-1000',
                'timing': 'T4',
                'scripts': 'default',
                'timeout': 300
            },
            'nuclei': {
                'severity': 'critical,high,medium',
                'rate_limit': 150,
                'timeout': 600,
                'templates': 'all',
                'exclude_templates': ''
            },
            'gobuster': {
                'wordlist': '/usr/share/wordlists/dirb/common.txt',
                'threads': 10,
                'timeout': 300,
                'extensions': 'php,txt,html',
                'status_codes': '200,204,301,302,307,401,403'
            },
            'ffuf': {
                'wordlist': '/usr/share/wordlists/dirb/common.txt',
                'threads': 40,
                'timeout': 300,
                'match_codes': '200,204,301,302,307,401,403',
                'filter_codes': '404'
            },
            'sqlmap': {
                'risk': 1,
                'level': 1,
                'threads': 1,
                'timeout': 600,
                'batch': True
            },
            'hydra': {
                'tasks': 4,
                'wait': 0,
                'timeout': 600,
                'verbose': False
            },
            'hashcat': {
                'attack_mode': 0,
                'workload_profile': 3,
                'optimized_kernel': True,
                'timeout': 1800
            }
        }

        return defaults.get(tool_name, {})

    def _extract_target_features(self, target_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract relevant features from target information"""
        features = {
            'has_web': target_info.get('has_web_interface', False),
            'has_api': target_info.get('has_api', False),
            'has_database': target_info.get('uses_database', False),
            'has_auth': target_info.get('has_authentication', False),
            'has_file_upload': target_info.get('has_file_upload', False),
            'technology_count': len(target_info.get('technologies', [])),
            'port_count': len(target_info.get('open_ports', [])),
            'service_count': len(target_info.get('services', {})),
            'risk_level': target_info.get('risk_level', 'medium'),
            'target_type': target_info.get('target_type', 'unknown')
        }

        # Normalize risk level
        risk_mapping = {'low': 0.3, 'medium': 0.6, 'high': 0.9, 'critical': 1.0}
        features['risk_score'] = risk_mapping.get(features['risk_level'], 0.5)

        return features

    async def _optimize_with_network(self, tool_name: str, target_features: Dict[str, Any],
                                   current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Use neural network to optimize parameters"""
        try:
            network = self.parameter_networks[tool_name]
            scaler = self.scalers.get(tool_name)

            if not scaler:
                return current_params

            # Convert features to tensor
            feature_vector = self._features_to_vector(target_features)
            scaled_features = scaler.transform([feature_vector])
            input_tensor = torch.FloatTensor(scaled_features)

            # Get network prediction
            with torch.no_grad():
                output = network(input_tensor)
                optimization_score = output.item()

            # Apply optimization based on score
            optimized_params = current_params.copy()

            # Adjust parameters based on optimization score
            if tool_name == 'nmap':
                optimized_params = self._optimize_nmap_params(optimization_score, target_features, current_params)
            elif tool_name == 'nuclei':
                optimized_params = self._optimize_nuclei_params(optimization_score, target_features, current_params)
            elif tool_name == 'gobuster':
                optimized_params = self._optimize_gobuster_params(optimization_score, target_features, current_params)
            elif tool_name == 'ffuf':
                optimized_params = self._optimize_ffuf_params(optimization_score, target_features, current_params)
            elif tool_name == 'sqlmap':
                optimized_params = self._optimize_sqlmap_params(optimization_score, target_features, current_params)
            elif tool_name == 'hydra':
                optimized_params = self._optimize_hydra_params(optimization_score, target_features, current_params)
            elif tool_name == 'hashcat':
                optimized_params = self._optimize_hashcat_params(optimization_score, target_features, current_params)

            return optimized_params

        except Exception as e:
            logger.error(f"Neural network optimization failed: {e}")
            return current_params

    def _optimize_with_rules(self, tool_name: str, target_features: Dict[str, Any],
                           current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Rule-based parameter optimization as fallback"""
        optimized_params = current_params.copy()

        # Apply rule-based optimizations
        if tool_name == 'nmap':
            optimized_params = self._optimize_nmap_params_rule_based(target_features, current_params)
        elif tool_name == 'nuclei':
            optimized_params = self._optimize_nuclei_params_rule_based(target_features, current_params)
        elif tool_name == 'gobuster':
            optimized_params = self._optimize_gobuster_params_rule_based(target_features, current_params)
        elif tool_name == 'ffuf':
            optimized_params = self._optimize_ffuf_params_rule_based(target_features, current_params)
        elif tool_name == 'sqlmap':
            optimized_params = self._optimize_sqlmap_params_rule_based(target_features, current_params)
        elif tool_name == 'hydra':
            optimized_params = self._optimize_hydra_params_rule_based(target_features, current_params)
        elif tool_name == 'hashcat':
            optimized_params = self._optimize_hashcat_params_rule_based(target_features, current_params)

        return optimized_params

    def _features_to_vector(self, features: Dict[str, Any]) -> List[float]:
        """Convert features dictionary to numerical vector"""
        vector = [
            1.0 if features.get('has_web', False) else 0.0,
            1.0 if features.get('has_api', False) else 0.0,
            1.0 if features.get('has_database', False) else 0.0,
            1.0 if features.get('has_auth', False) else 0.0,
            1.0 if features.get('has_file_upload', False) else 0.0,
            features.get('technology_count', 0) / 10.0,  # Normalize
            features.get('port_count', 0) / 100.0,  # Normalize
            features.get('service_count', 0) / 20.0,  # Normalize
            features.get('risk_score', 0.5)
        ]

        # Target type one-hot encoding
        target_types = ['web', 'network', 'application', 'unknown']
        for ttype in target_types:
            vector.append(1.0 if features.get('target_type') == ttype else 0.0)

        return vector

    def _optimize_nmap_params(self, score: float, features: Dict[str, Any],
                            current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Nmap parameters using neural network score"""
        params = current_params.copy()

        if score > 0.7:  # Aggressive optimization
            params['timing'] = 'T5'
            params['scripts'] = 'vuln,exploit'
            if features.get('port_count', 0) > 50:
                params['ports'] = '1-10000'
        elif score > 0.4:  # Moderate optimization
            params['timing'] = 'T4'
            params['scripts'] = 'default,vuln'
        else:  # Conservative optimization
            params['timing'] = 'T3'
            params['scripts'] = 'default'

        return params

    def _optimize_nuclei_params(self, score: float, features: Dict[str, Any],
                              current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Nuclei parameters"""
        params = current_params.copy()

        if score > 0.8:
            params['rate_limit'] = 300
            params['severity'] = 'critical,high,medium,low'
        elif score > 0.5:
            params['rate_limit'] = 200
            params['severity'] = 'critical,high,medium'
        else:
            params['rate_limit'] = 100
            params['severity'] = 'critical,high'

        return params

    def _optimize_gobuster_params(self, score: float, features: Dict[str, Any],
                                current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Gobuster parameters"""
        params = current_params.copy()

        if score > 0.7:
            params['threads'] = 20
            params['extensions'] = 'php,asp,aspx,jsp,txt,html,js,css,xml,json,sql,bak,old'
        elif score > 0.4:
            params['threads'] = 15
            params['extensions'] = 'php,txt,html,js,xml,json'
        else:
            params['threads'] = 10
            params['extensions'] = 'php,txt,html'

        return params

    def _optimize_ffuf_params(self, score: float, features: Dict[str, Any],
                            current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize FFuF parameters"""
        params = current_params.copy()

        if score > 0.7:
            params['threads'] = 100
            params['match_codes'] = '200,201,202,203,204,301,302,303,307,401,403,405,500'
        elif score > 0.4:
            params['threads'] = 60
            params['match_codes'] = '200,204,301,302,307,401,403'
        else:
            params['threads'] = 40
            params['match_codes'] = '200,301,302,401,403'

        return params

    def _optimize_sqlmap_params(self, score: float, features: Dict[str, Any],
                              current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize SQLMap parameters"""
        params = current_params.copy()

        if score > 0.8:
            params['risk'] = 3
            params['level'] = 5
            params['threads'] = 5
        elif score > 0.5:
            params['risk'] = 2
            params['level'] = 3
            params['threads'] = 3
        else:
            params['risk'] = 1
            params['level'] = 1
            params['threads'] = 1

        return params

    def _optimize_hydra_params(self, score: float, features: Dict[str, Any],
                             current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Hydra parameters"""
        params = current_params.copy()

        if score > 0.7:
            params['tasks'] = 16
            params['wait'] = 5
        elif score > 0.4:
            params['tasks'] = 8
            params['wait'] = 10
        else:
            params['tasks'] = 4
            params['wait'] = 15

        return params

    def _optimize_hashcat_params(self, score: float, features: Dict[str, Any],
                               current_params: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize Hashcat parameters"""
        params = current_params.copy()

        if score > 0.8:
            params['workload_profile'] = 4
            params['optimized_kernel'] = True
        elif score > 0.5:
            params['workload_profile'] = 3
            params['optimized_kernel'] = True
        else:
            params['workload_profile'] = 2
            params['optimized_kernel'] = False

        return params

    # Rule-based optimization methods (similar structure)
    def _optimize_nmap_params_rule_based(self, features: Dict[str, Any],
                                       current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('risk_score', 0.5) > 0.7:
            params['timing'] = 'T5'
            params['scripts'] = 'vuln,exploit'
        return params

    def _optimize_nuclei_params_rule_based(self, features: Dict[str, Any],
                                         current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('has_web', False):
            params['rate_limit'] = 200
        return params

    def _optimize_gobuster_params_rule_based(self, features: Dict[str, Any],
                                           current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('has_web', False):
            params['threads'] = 15
        return params

    def _optimize_ffuf_params_rule_based(self, features: Dict[str, Any],
                                       current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('has_web', False):
            params['threads'] = 60
        return params

    def _optimize_sqlmap_params_rule_based(self, features: Dict[str, Any],
                                         current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('has_database', False):
            params['risk'] = 2
        return params

    def _optimize_hydra_params_rule_based(self, features: Dict[str, Any],
                                        current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        if features.get('has_auth', False):
            params['tasks'] = 8
        return params

    def _optimize_hashcat_params_rule_based(self, features: Dict[str, Any],
                                          current_params: Dict[str, Any]) -> Dict[str, Any]:
        params = current_params.copy()
        params['workload_profile'] = 3
        return params

    def _calculate_expected_improvement(self, tool_name: str, original_params: Dict[str, Any],
                                      optimized_params: Dict[str, Any]) -> float:
        """Calculate expected improvement from parameter optimization"""
        # Simple heuristic: compare parameter aggressiveness
        original_score = self._calculate_parameter_score(original_params)
        optimized_score = self._calculate_parameter_score(optimized_params)

        improvement = (optimized_score - original_score) / original_score if original_score > 0 else 0
        return max(0, min(improvement, 1.0))  # Cap between 0 and 1

    def _calculate_parameter_score(self, params: Dict[str, Any]) -> float:
        """Calculate a score representing parameter aggressiveness"""
        score = 0.5  # Base score

        # Timing/threading scores
        if 'timing' in params:
            timing_map = {'T3': 0.3, 'T4': 0.6, 'T5': 0.9}
            score += timing_map.get(params['timing'], 0.5) * 0.2

        if 'threads' in params:
            thread_score = min(params['threads'] / 100, 1.0) * 0.2
            score += thread_score

        if 'rate_limit' in params:
            rate_score = min(params['rate_limit'] / 300, 1.0) * 0.2
            score += rate_score

        return score

    def _calculate_optimization_confidence(self, tool_name: str, features: Dict[str, Any]) -> float:
        """Calculate confidence in the optimization"""
        base_confidence = 0.5

        # Higher confidence if we have historical data
        if tool_name in self.parameter_history and len(self.parameter_history[tool_name]) > 10:
            base_confidence += 0.3

        # Higher confidence for well-known tools
        known_tools = ['nmap', 'nuclei', 'gobuster', 'ffuf', 'sqlmap']
        if tool_name in known_tools:
            base_confidence += 0.2

        return min(base_confidence, 1.0)

    async def train_network(self, tool_name: str, training_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Train neural network for a specific tool"""
        try:
            logger.info(f"Training neural network for {tool_name} with {len(training_data)} samples")

            if len(training_data) < 10:
                return {"success": False, "error": "Insufficient training data"}

            # Prepare training data
            X, y = self._prepare_training_data(training_data)

            # Create scaler
            self.scalers[tool_name] = StandardScaler()
            X_scaled = self.scalers[tool_name].fit_transform(X)

            # Create neural network
            input_size = X.shape[1]
            network = SimpleParameterNetwork(input_size=input_size)

            # Convert to tensors
            X_tensor = torch.FloatTensor(X_scaled)
            y_tensor = torch.FloatTensor(y).unsqueeze(1)

            # Training setup
            criterion = nn.MSELoss()
            optimizer = optim.Adam(network.parameters(), lr=self.learning_rate)

            # Training loop
            network.train()
            for epoch in range(self.epochs):
                optimizer.zero_grad()
                outputs = network(X_tensor)
                loss = criterion(outputs, y_tensor)
                loss.backward()
                optimizer.step()

                if epoch % 20 == 0:
                    logger.debug(f"Epoch {epoch}, Loss: {loss.item():.4f}")

            # Store trained network
            self.parameter_networks[tool_name] = network
            self._save_models()

            # Evaluate
            network.eval()
            with torch.no_grad():
                predictions = network(X_tensor)
                mse = criterion(predictions, y_tensor).item()
                r2_score = 1 - mse / torch.var(y_tensor).item()

            result = {
                "success": True,
                "tool_name": tool_name,
                "training_samples": len(X),
                "final_loss": loss.item(),
                "r2_score": r2_score,
                "epochs_trained": self.epochs
            }

            logger.info(f"Neural network training completed for {tool_name}: R² = {r2_score:.4f}")
            return result

        except Exception as e:
            logger.error(f"Neural network training failed for {tool_name}: {e}")
            return {"success": False, "error": str(e)}

    def _prepare_training_data(self, training_data: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
        """Prepare training data for neural network"""
        X = []
        y = []

        for sample in training_data:
            # Extract features
            target_info = sample.get('target_info', {})
            features = self._extract_target_features(target_info)
            feature_vector = self._features_to_vector(features)
            X.append(feature_vector)

            # Extract performance score
            performance_score = sample.get('performance_score', 0.5)
            y.append(performance_score)

        return np.array(X), np.array(y)

    def record_parameter_performance(self, tool_name: str, parameters: Dict[str, Any],
                                   performance_score: float, execution_time: float,
                                   success_rate: float, resource_usage: Dict[str, float]) -> None:
        """Record parameter set performance for learning"""
        if tool_name not in self.parameter_history:
            self.parameter_history[tool_name] = []

        param_set = ParameterSet(
            parameters=parameters,
            performance_score=performance_score,
            execution_time=execution_time,
            success_rate=success_rate,
            resource_usage=resource_usage,
            timestamp=datetime.now()
        )

        self.parameter_history[tool_name].append(param_set)

        # Keep only recent history
        if len(self.parameter_history[tool_name]) > 1000:
            self.parameter_history[tool_name] = self.parameter_history[tool_name][-500:]

        # Save periodically
        if len(self.parameter_history[tool_name]) % 50 == 0:
            self._save_models()

    def get_optimization_statistics(self) -> Dict[str, Any]:
        """Get statistics about neural network optimization"""
        stats = {
            'networks_trained': len(self.parameter_networks),
            'tools_with_history': len(self.parameter_history),
            'total_parameter_sets': sum(len(history) for history in self.parameter_history.values()),
            'network_details': {}
        }

        for tool_name, network in self.parameter_networks.items():
            history_count = len(self.parameter_history.get(tool_name, []))
            stats['network_details'][tool_name] = {
                'input_size': network.network[0].in_features,
                'hidden_size': network.network[0].out_features,
                'training_samples': history_count
            }

        return stats