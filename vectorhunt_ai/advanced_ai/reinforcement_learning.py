"""
Reinforcement Learning Engine for VectorHunt AI.
Learns from successful/failed scans to optimize tool selection and parameters.
"""

import asyncio
import json
import math
import time
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import numpy as np

from ..utils.logging import get_logger
from ..database import database_manager

logger = get_logger("reinforcement_learning")


@dataclass
class ScanResult:
    """Represents a security scan result for learning"""
    tool_name: str
    target: str
    success: bool
    execution_time: float
    vulnerabilities_found: int
    parameters: Dict[str, Any]
    timestamp: datetime
    reward: float = 0.0
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolPerformance:
    """Tracks performance metrics for each tool"""
    tool_name: str
    total_scans: int = 0
    successful_scans: int = 0
    average_execution_time: float = 0.0
    average_vulnerabilities: float = 0.0
    q_value: float = 0.5  # Q-learning value
    epsilon: float = 0.1  # Exploration rate
    last_updated: datetime = field(default_factory=datetime.now)


class ReinforcementLearningEngine:
    """
    Advanced reinforcement learning system for security tool optimization.
    Uses Q-learning and contextual bandits to optimize tool selection.
    """

    def __init__(self, learning_rate: float = 0.1, discount_factor: float = 0.9,
                 exploration_rate: float = 0.1, model_path: str = "rl_model.json"):
        self.learning_rate = learning_rate
        self.discount_factor = discount_factor
        self.exploration_rate = exploration_rate
        self.model_path = model_path

        # Q-table: tool -> context_hash -> q_value
        self.q_table: Dict[str, Dict[str, float]] = {}

        # Tool performance tracking
        self.tool_performance: Dict[str, ToolPerformance] = {}

        # Context-action history
        self.history: List[ScanResult] = []

        # Learning statistics
        self.learning_stats = {
            "total_scans_learned": 0,
            "successful_predictions": 0,
            "average_reward": 0.0,
            "model_accuracy": 0.0
        }

        self._load_model()
        logger.info("Reinforcement Learning Engine initialized")

    def _load_model(self) -> None:
        """Load saved Q-table and performance data"""
        try:
            with open(self.model_path, 'r') as f:
                data = json.load(f)
                self.q_table = data.get('q_table', {})
                self.tool_performance = {
                    name: ToolPerformance(**perf)
                    for name, perf in data.get('tool_performance', {}).items()
                }
                self.learning_stats = data.get('learning_stats', self.learning_stats)
                logger.info(f"Loaded RL model with {len(self.q_table)} tool contexts")
        except FileNotFoundError:
            logger.info("No existing RL model found, starting fresh")
        except Exception as e:
            logger.error(f"Failed to load RL model: {e}")

    def _save_model(self) -> None:
        """Save Q-table and performance data"""
        try:
            data = {
                'q_table': self.q_table,
                'tool_performance': {
                    name: {
                        'tool_name': perf.tool_name,
                        'total_scans': perf.total_scans,
                        'successful_scans': perf.successful_scans,
                        'average_execution_time': perf.average_execution_time,
                        'average_vulnerabilities': perf.average_vulnerabilities,
                        'q_value': perf.q_value,
                        'epsilon': perf.epsilon,
                        'last_updated': perf.last_updated.isoformat()
                    }
                    for name, perf in self.tool_performance.items()
                },
                'learning_stats': self.learning_stats,
                'last_updated': datetime.now().isoformat()
            }

            with open(self.model_path, 'w') as f:
                json.dump(data, f, indent=2, default=str)

            logger.info("RL model saved successfully")
        except Exception as e:
            logger.error(f"Failed to save RL model: {e}")

    def _calculate_reward(self, scan_result: ScanResult) -> float:
        """
        Calculate reward for a scan result based on multiple factors:
        - Success/failure
        - Execution time efficiency
        - Vulnerabilities found
        - Resource usage
        """
        reward = 0.0

        # Base reward for success
        if scan_result.success:
            reward += 10.0
        else:
            reward -= 5.0

        # Reward for finding vulnerabilities
        vuln_reward = min(scan_result.vulnerabilities_found * 2.0, 20.0)
        reward += vuln_reward

        # Penalize slow execution (exponential penalty)
        if scan_result.execution_time > 300:  # 5 minutes
            time_penalty = math.log(scan_result.execution_time / 60) * -1.0
            reward += time_penalty

        # Reward efficient execution
        if scan_result.execution_time < 60:  # Fast execution
            reward += 2.0

        # Context-based rewards
        if scan_result.context.get('target_type') == 'critical':
            reward *= 1.5  # Higher reward for critical targets

        if scan_result.context.get('compliance_required'):
            reward *= 1.2  # Bonus for compliance-related scans

        return reward

    def _get_context_hash(self, context: Dict[str, Any]) -> str:
        """Generate a hash for context features"""
        # Extract relevant features for context
        features = {
            'target_type': context.get('target_type', 'unknown'),
            'technology_stack': ','.join(sorted(context.get('technology_stack', []))),
            'risk_level': context.get('risk_level', 'medium'),
            'scan_type': context.get('scan_type', 'general'),
            'compliance_required': context.get('compliance_required', False)
        }

        # Create deterministic hash
        context_str = json.dumps(features, sort_keys=True)
        return str(hash(context_str))

    def select_optimal_tool(self, available_tools: List[str],
                          context: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        """
        Select the optimal tool using reinforcement learning.
        Uses epsilon-greedy strategy for exploration vs exploitation.
        """
        if not available_tools:
            return "", {}

        context_hash = self._get_context_hash(context)

        # Exploration: random selection
        if np.random.random() < self.exploration_rate:
            selected_tool = np.random.choice(available_tools)
            logger.info(f"RL Exploration: Selected {selected_tool} randomly")
        else:
            # Exploitation: select tool with highest Q-value for this context
            best_tool = None
            best_q_value = float('-inf')

            for tool in available_tools:
                q_value = self.q_table.get(tool, {}).get(context_hash, 0.5)
                if q_value > best_q_value:
                    best_q_value = q_value
                    best_tool = tool

            selected_tool = best_tool or np.random.choice(available_tools)
            logger.info(f"RL Exploitation: Selected {selected_tool} (Q-value: {best_q_value:.3f})")

        # Get optimized parameters for selected tool
        optimized_params = self._optimize_tool_parameters(selected_tool, context)

        return selected_tool, optimized_params

    def _optimize_tool_parameters(self, tool: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Optimize tool parameters based on learned performance"""
        base_params = self._get_base_parameters(tool, context)

        # Apply learned optimizations
        if tool in self.tool_performance:
            perf = self.tool_performance[tool]

            # Adjust timeout based on learned execution times
            if perf.average_execution_time > 0:
                suggested_timeout = int(perf.average_execution_time * 1.5)
                base_params['timeout'] = min(suggested_timeout, 1800)  # Max 30 minutes

            # Adjust intensity based on success rate
            success_rate = perf.successful_scans / perf.total_scans if perf.total_scans > 0 else 0.5
            if success_rate > 0.8:
                # High success rate - can be more aggressive
                base_params['intensity'] = 'high'
            elif success_rate < 0.3:
                # Low success rate - be more conservative
                base_params['intensity'] = 'low'

        return base_params

    def _get_base_parameters(self, tool: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Get base parameters for a tool based on context"""
        base_params = {
            'timeout': 300,
            'intensity': 'medium'
        }

        # Tool-specific base parameters
        tool_defaults = {
            'nmap': {'timeout': 600, 'scan_type': '-sV'},
            'nuclei': {'timeout': 600, 'severity': 'critical,high'},
            'gobuster': {'timeout': 300, 'wordlist': '/usr/share/wordlists/dirb/common.txt'},
            'ffuf': {'timeout': 300, 'wordlist': '/usr/share/wordlists/dirb/common.txt'},
            'sqlmap': {'timeout': 600, 'risk': 1, 'level': 1},
            'hydra': {'timeout': 600, 'tasks': 4},
            'hashcat': {'timeout': 1800, 'attack_mode': 0}
        }

        if tool in tool_defaults:
            base_params.update(tool_defaults[tool])

        # Context-specific adjustments
        if context.get('target_type') == 'web':
            if tool in ['gobuster', 'ffuf', 'nikto']:
                base_params['timeout'] = 600  # More time for web scanning

        if context.get('risk_level') == 'high':
            base_params['intensity'] = 'high'
            base_params['timeout'] = int(base_params.get('timeout', 300) * 1.5)

        return base_params

    async def learn_from_scan(self, scan_result: ScanResult) -> None:
        """
        Learn from a completed scan result.
        Updates Q-values and performance metrics.
        """
        try:
            # Calculate reward
            scan_result.reward = self._calculate_reward(scan_result)

            # Update tool performance
            self._update_tool_performance(scan_result)

            # Update Q-table
            self._update_q_table(scan_result)

            # Add to history
            self.history.append(scan_result)

            # Keep history manageable
            if len(self.history) > 10000:
                self.history = self.history[-5000:]

            # Update learning statistics
            self.learning_stats['total_scans_learned'] += 1
            self.learning_stats['average_reward'] = (
                (self.learning_stats['average_reward'] * (self.learning_stats['total_scans_learned'] - 1)) +
                scan_result.reward
            ) / self.learning_stats['total_scans_learned']

            # Save model periodically
            if self.learning_stats['total_scans_learned'] % 100 == 0:
                self._save_model()

            logger.info(f"Learned from scan: {scan_result.tool_name} -> reward: {scan_result.reward:.2f}")

        except Exception as e:
            logger.error(f"Failed to learn from scan: {e}")

    def _update_tool_performance(self, scan_result: ScanResult) -> None:
        """Update performance metrics for a tool"""
        tool = scan_result.tool_name

        if tool not in self.tool_performance:
            self.tool_performance[tool] = ToolPerformance(tool_name=tool)

        perf = self.tool_performance[tool]
        perf.total_scans += 1

        if scan_result.success:
            perf.successful_scans += 1

        # Update moving averages
        alpha = 0.1  # Learning rate for averages
        perf.average_execution_time = (
            (1 - alpha) * perf.average_execution_time +
            alpha * scan_result.execution_time
        )
        perf.average_vulnerabilities = (
            (1 - alpha) * perf.average_vulnerabilities +
            alpha * scan_result.vulnerabilities_found
        )

        perf.last_updated = datetime.now()

    def _update_q_table(self, scan_result: ScanResult) -> None:
        """Update Q-table using Q-learning algorithm"""
        tool = scan_result.tool_name
        context_hash = self._get_context_hash(scan_result.context)

        # Initialize if needed
        if tool not in self.q_table:
            self.q_table[tool] = {}
        if context_hash not in self.q_table[tool]:
            self.q_table[tool][context_hash] = 0.5

        # Q-learning update
        current_q = self.q_table[tool][context_hash]
        max_future_q = max(self.q_table.get(tool, {}).values()) if self.q_table.get(tool) else 0.5

        new_q = current_q + self.learning_rate * (
            scan_result.reward + self.discount_factor * max_future_q - current_q
        )

        self.q_table[tool][context_hash] = new_q

    def get_learning_insights(self) -> Dict[str, Any]:
        """Get insights about the learning process"""
        insights = {
            'learning_stats': self.learning_stats,
            'top_performing_tools': [],
            'tool_performance': {},
            'context_coverage': len(set(
                context_hash
                for tool_contexts in self.q_table.values()
                for context_hash in tool_contexts.keys()
            )),
            'model_size': {
                'q_table_entries': sum(len(contexts) for contexts in self.q_table.values()),
                'tools_tracked': len(self.tool_performance)
            }
        }

        # Top performing tools
        tool_scores = []
        for tool, perf in self.tool_performance.items():
            if perf.total_scans > 5:  # Minimum scans for reliable metrics
                success_rate = perf.successful_scans / perf.total_scans
                efficiency_score = 1.0 / (1.0 + perf.average_execution_time / 60)  # Normalize to 0-1
                vulnerability_score = min(perf.average_vulnerabilities / 10, 1.0)  # Normalize

                overall_score = (success_rate * 0.4 + efficiency_score * 0.3 + vulnerability_score * 0.3)
                tool_scores.append((tool, overall_score, perf.total_scans))

        tool_scores.sort(key=lambda x: x[1], reverse=True)
        insights['top_performing_tools'] = [
            {'tool': tool, 'score': score, 'scans': scans}
            for tool, score, scans in tool_scores[:10]
        ]

        # Tool performance summary
        for tool, perf in self.tool_performance.items():
            if perf.total_scans > 0:
                insights['tool_performance'][tool] = {
                    'success_rate': perf.successful_scans / perf.total_scans,
                    'average_time': perf.average_execution_time,
                    'average_vulns': perf.average_vulnerabilities,
                    'total_scans': perf.total_scans,
                    'q_value': perf.q_value
                }

        return insights

    def reset_learning(self) -> None:
        """Reset all learned data (for testing/debugging)"""
        self.q_table = {}
        self.tool_performance = {}
        self.history = []
        self.learning_stats = {
            "total_scans_learned": 0,
            "successful_predictions": 0,
            "average_reward": 0.0,
            "model_accuracy": 0.0
        }
        self._save_model()
        logger.info("Reinforcement learning model reset")

    def export_learning_data(self) -> Dict[str, Any]:
        """Export all learning data for analysis"""
        return {
            'q_table': self.q_table,
            'tool_performance': {
                name: {
                    'tool_name': perf.tool_name,
                    'total_scans': perf.total_scans,
                    'successful_scans': perf.successful_scans,
                    'average_execution_time': perf.average_execution_time,
                    'average_vulnerabilities': perf.average_vulnerabilities,
                    'q_value': perf.q_value
                }
                for name, perf in self.tool_performance.items()
            },
            'learning_stats': self.learning_stats,
            'history_summary': {
                'total_scans': len(self.history),
                'date_range': {
                    'start': min((h.timestamp for h in self.history), default=None),
                    'end': max((h.timestamp for h in self.history), default=None)
                } if self.history else None
            }
        }