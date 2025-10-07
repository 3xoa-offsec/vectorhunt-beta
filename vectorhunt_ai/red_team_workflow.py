"""
Red Team Workflow Integration for VectorHunt AI
Provides automated red team operations, attack chain management, and campaign orchestration.
"""

import asyncio
import json
import time
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
from datetime import datetime

from .utils.logging import get_logger
from .decision_engine import decision_engine
from .tools.core_tools import (
    NmapScanner, NucleiScanner, GobusterScanner, MetasploitInterface,
    HydraScanner, JohnTheRipperScanner, HashcatScanner, NetExecScanner,
    SMBMapScanner, RustScanScanner, MasscanScanner, WPScanAnalyzer
)
from .tools.web_app_tools import DirbScanner, NiktoScanner, FFUFScanner, SQLMapScanner
from .tools.http_tools import HTTPAnalyzer, WebCrawler
from .database import database_manager
from .advanced_ai import ReinforcementLearningEngine, PredictiveVulnerabilityDiscovery


logger = get_logger("red_team_workflow")


class AttackPhase(Enum):
    """Red team attack phases"""
    RECONNAISSANCE = "reconnaissance"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


class AttackTechnique(Enum):
    """MITRE ATT&CK techniques"""
    T1046 = "Network Service Scanning"
    T1049 = "System Network Connections Discovery"
    T1016 = "System Network Configuration Discovery"
    T1018 = "Remote System Discovery"
    T1082 = "System Information Discovery"
    T1087 = "Account Discovery"
    T1135 = "Network Share Discovery"
    T1201 = "Password Policy Discovery"
    T1069 = "Permission Groups Discovery"
    T1078 = "Valid Accounts"
    T1110 = "Brute Force"
    T1003 = "OS Credential Dumping"
    T1555 = "Credentials from Password Stores"
    T1074 = "Data Staged"
    T1041 = "Exfiltration Over C2 Channel"


@dataclass
class AttackStep:
    """Individual attack step in a chain"""
    id: str
    phase: AttackPhase
    technique: AttackTechnique
    tool: str
    target: str
    parameters: Dict[str, Any]
    dependencies: List[str] = None
    success_criteria: Dict[str, Any] = None
    status: str = "pending"
    result: Dict[str, Any] = None
    executed_at: str = None
    duration: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "phase": self.phase.value,
            "technique": self.technique.value,
            "tool": self.tool,
            "target": self.target,
            "parameters": self.parameters,
            "dependencies": self.dependencies or [],
            "success_criteria": self.success_criteria or {},
            "status": self.status,
            "result": self.result,
            "executed_at": self.executed_at,
            "duration": self.duration
        }


@dataclass
class AttackChain:
    """Complete attack chain"""
    id: str
    name: str
    target: str
    objective: str
    steps: List[AttackStep]
    status: str = "planning"
    progress: float = 0.0
    created_at: str = None
    started_at: str = None
    completed_at: str = None
    results: Dict[str, Any] = None

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "target": self.target,
            "objective": self.objective,
            "steps": [step.to_dict() for step in self.steps],
            "status": self.status,
            "progress": self.progress,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "results": self.results or {}
        }


class RedTeamWorkflowManager:
    """Manages red team operations and attack chains"""

    def __init__(self):
        self.logger = get_logger("red_team_manager")
        self.active_chains: Dict[str, AttackChain] = {}
        self.rl_engine = ReinforcementLearningEngine()
        self.predictive_ai = PredictiveVulnerabilityDiscovery()

        # Tool mappings for automated execution
        self.tool_mapping = {
            "nmap": NmapScanner,
            "nuclei": NucleiScanner,
            "gobuster": GobusterScanner,
            "dirb": DirbScanner,
            "nikto": NiktoScanner,
            "ffuf": FFUFScanner,
            "sqlmap": SQLMapScanner,
            "wpscan": WPScanAnalyzer,
            "hydra": HydraScanner,
            "john": JohnTheRipperScanner,
            "hashcat": HashcatScanner,
            "netexec": NetExecScanner,
            "smbmap": SMBMapScanner,
            "rustscan": RustScanScanner,
            "masscan": MasscanScanner,
            "metasploit": MetasploitInterface
        }

    async def create_attack_chain(self, target: str, objective: str = "comprehensive",
                                risk_level: str = "medium") -> AttackChain:
        """Create an intelligent attack chain based on target analysis"""

        # First analyze the target
        target_profile = await decision_engine.analyze_target(target)

        # Generate attack chain based on target profile
        chain_id = f"chain_{target.replace('.', '_')}_{int(time.time())}"
        chain_name = f"Red Team Campaign - {target}"

        steps = await self._generate_attack_steps(target, target_profile, objective, risk_level)

        chain = AttackChain(
            id=chain_id,
            name=chain_name,
            target=target,
            objective=objective,
            steps=steps
        )

        self.active_chains[chain_id] = chain
        self.logger.info(f"Created attack chain: {chain_id} for target {target}")

        return chain

    async def _generate_attack_steps(self, target: str, target_profile: Any,
                                   objective: str, risk_level: str) -> List[AttackStep]:
        """Generate intelligent attack steps based on target analysis"""

        steps = []
        step_id = 0

        # Phase 1: Reconnaissance
        if objective in ["comprehensive", "reconnaissance"]:
            # Network scanning
            steps.append(AttackStep(
                id=f"step_{step_id}",
                phase=AttackPhase.RECONNAISSANCE,
                technique=AttackTechnique.T1046,
                tool="nmap",
                target=target,
                parameters={"scan_type": "-sV -sC", "ports": "1-1000"},
                success_criteria={"min_ports": 1}
            ))
            step_id += 1

            # Vulnerability scanning
            steps.append(AttackStep(
                id=f"step_{step_id}",
                phase=AttackPhase.RECONNAISSANCE,
                technique=AttackTechnique.T1046,
                tool="nuclei",
                target=target,
                parameters={"severity": "critical,high", "tags": "cve"},
                dependencies=[f"step_{step_id-1}"]
            ))
            step_id += 1

        # Phase 2: Initial Access
        if objective in ["comprehensive", "initial_access"]:
            # Check for web applications
            if target_profile.has_web_services():
                steps.append(AttackStep(
                    id=f"step_{step_id}",
                    phase=AttackPhase.INITIAL_ACCESS,
                    technique=AttackTechnique.T1110,
                    tool="gobuster",
                    target=f"http://{target}",
                    parameters={"mode": "dir", "wordlist": "/usr/share/wordlists/dirb/common.txt"},
                    dependencies=[f"step_{step_id-2}"]
                ))
                step_id += 1

            # Check for SMB vulnerabilities
            if target_profile.has_smb():
                steps.append(AttackStep(
                    id=f"step_{step_id}",
                    phase=AttackPhase.INITIAL_ACCESS,
                    technique=AttackTechnique.T1078,
                    tool="smbmap",
                    target=target,
                    parameters={"username": "", "password": "", "domain": ""},
                    dependencies=[f"step_{step_id-3}"]
                ))
                step_id += 1

        # Phase 3: Privilege Escalation (if initial access gained)
        if objective in ["comprehensive", "privilege_escalation"] and risk_level in ["high", "critical"]:
            steps.append(AttackStep(
                id=f"step_{step_id}",
                phase=AttackPhase.PRIVILEGE_ESCALATION,
                technique=AttackTechnique.T1069,
                tool="netexec",
                target=target,
                parameters={"protocol": "smb", "module": "enum_domain_users"},
                dependencies=[f"step_{step_id-1}"]
            ))
            step_id += 1

        return steps

    async def execute_attack_chain(self, chain_id: str) -> Dict[str, Any]:
        """Execute an attack chain with intelligent orchestration"""

        if chain_id not in self.active_chains:
            raise ValueError(f"Attack chain {chain_id} not found")

        chain = self.active_chains[chain_id]
        chain.status = "executing"
        chain.started_at = datetime.now().isoformat()

        self.logger.info(f"Starting execution of attack chain: {chain_id}")

        results = []
        successful_steps = 0

        for i, step in enumerate(chain.steps):
            try:
                # Check dependencies
                if not await self._check_dependencies(step, chain.steps):
                    step.status = "skipped"
                    step.result = {"error": "Dependencies not met"}
                    continue

                # Execute step
                step.status = "executing"
                start_time = time.time()

                result = await self._execute_attack_step(step)

                step.duration = time.time() - start_time
                step.executed_at = datetime.now().isoformat()
                step.result = result
                step.status = "completed" if result.get("success") else "failed"

                if result.get("success"):
                    successful_steps += 1

                results.append({
                    "step_id": step.id,
                    "status": step.status,
                    "result": result,
                    "duration": step.duration
                })

                # Update progress
                chain.progress = (i + 1) / len(chain.steps) * 100

                # Adaptive decision making - learn from results
                if result.get("success"):
                    await self.rl_engine.learn_from_scan({
                        "target": step.target,
                        "tool": step.tool,
                        "success": True,
                        "technique": step.technique.value,
                        "phase": step.phase.value
                    })

            except Exception as e:
                self.logger.error(f"Step {step.id} failed: {e}")
                step.status = "error"
                step.result = {"error": str(e)}
                step.duration = time.time() - start_time if 'start_time' in locals() else 0

        # Complete chain
        chain.status = "completed"
        chain.completed_at = datetime.now().isoformat()
        chain.results = {
            "total_steps": len(chain.steps),
            "successful_steps": successful_steps,
            "success_rate": successful_steps / len(chain.steps) * 100,
            "step_results": results
        }

        self.logger.info(f"Completed attack chain: {chain_id} - {successful_steps}/{len(chain.steps)} steps successful")

        return chain.to_dict()

    async def _check_dependencies(self, step: AttackStep, all_steps: List[AttackStep]) -> bool:
        """Check if step dependencies are met"""

        if not step.dependencies:
            return True

        for dep_id in step.dependencies:
            dep_step = next((s for s in all_steps if s.id == dep_id), None)
            if not dep_step or dep_step.status != "completed":
                return False

        return True

    async def _execute_attack_step(self, step: AttackStep) -> Dict[str, Any]:
        """Execute individual attack step"""

        try:
            tool_class = self.tool_mapping.get(step.tool)
            if not tool_class:
                raise ValueError(f"Unknown tool: {step.tool}")

            # Get optimal parameters using AI
            optimal_params = await self.rl_engine.select_optimal_tool(
                [step.tool],
                {
                    "target": step.target,
                    "technique": step.technique.value,
                    "phase": step.phase.value
                }
            )

            # Merge with step parameters
            params = {**step.parameters}
            if optimal_params and step.tool in optimal_params:
                params.update(optimal_params[step.tool])

            # Execute tool
            tool_instance = tool_class()
            method_name = self._get_tool_method(step.tool)

            if hasattr(tool_instance, method_name):
                method = getattr(tool_instance, method_name)
                if asyncio.iscoroutinefunction(method):
                    result = await method(**params)
                else:
                    result = await asyncio.get_event_loop().run_in_executor(None, method, **params)
            else:
                raise ValueError(f"Method {method_name} not found in {step.tool}")

            return result

        except Exception as e:
            self.logger.error(f"Attack step execution failed: {e}")
            return {"success": False, "error": str(e)}

    def _get_tool_method(self, tool_name: str) -> str:
        """Get the appropriate method name for a tool"""

        method_mapping = {
            "nmap": "scan_target",
            "nuclei": "scan_target",
            "gobuster": "scan_directories",
            "dirb": "scan",
            "nikto": "scan",
            "ffuf": "scan",
            "sqlmap": "scan",
            "wpscan": "scan",
            "hydra": "crack_passwords",
            "john": "crack_hashes",
            "hashcat": "crack_hashes",
            "netexec": "enumerate_smb",
            "smbmap": "enumerate_shares",
            "rustscan": "fast_scan",
            "masscan": "high_speed_scan",
            "metasploit": "execute_exploit"
        }

        return method_mapping.get(tool_name, "scan")

    async def get_campaign_status(self, chain_id: str) -> Dict[str, Any]:
        """Get status of an attack campaign"""

        if chain_id not in self.active_chains:
            return {"error": "Campaign not found"}

        chain = self.active_chains[chain_id]
        return chain.to_dict()

    async def list_active_campaigns(self) -> List[Dict[str, Any]]:
        """List all active attack campaigns"""

        return [chain.to_dict() for chain in self.active_chains.values()]

    async def generate_campaign_report(self, chain_id: str) -> Dict[str, Any]:
        """Generate comprehensive campaign report"""

        if chain_id not in self.active_chains:
            return {"error": "Campaign not found"}

        chain = self.active_chains[chain_id]

        report = {
            "campaign_id": chain.id,
            "campaign_name": chain.name,
            "target": chain.target,
            "objective": chain.objective,
            "status": chain.status,
            "progress": chain.progress,
            "created_at": chain.created_at,
            "started_at": chain.started_at,
            "completed_at": chain.completed_at,
            "execution_summary": {
                "total_steps": len(chain.steps),
                "completed_steps": len([s for s in chain.steps if s.status == "completed"]),
                "failed_steps": len([s for s in chain.steps if s.status == "failed"]),
                "skipped_steps": len([s for s in chain.steps if s.status == "skipped"]),
                "total_duration": sum(s.duration for s in chain.steps)
            },
            "attack_phases_executed": list(set(s.phase.value for s in chain.steps if s.status == "completed")),
            "techniques_used": [s.technique.value for s in chain.steps if s.status == "completed"],
            "tools_utilized": list(set(s.tool for s in chain.steps if s.status == "completed")),
            "step_details": [step.to_dict() for step in chain.steps],
            "ai_insights": await self._generate_ai_insights(chain)
        }

        return report

    async def _generate_ai_insights(self, chain: AttackChain) -> Dict[str, Any]:
        """Generate AI-powered insights from campaign results"""

        insights = {
            "effectiveness_score": 0.0,
            "risk_assessment": "unknown",
            "recommendations": [],
            "learned_techniques": []
        }

        successful_steps = [s for s in chain.steps if s.status == "completed"]
        if successful_steps:
            insights["effectiveness_score"] = len(successful_steps) / len(chain.steps) * 100

            # Risk assessment based on successful techniques
            high_risk_techniques = [
                AttackTechnique.T1003,  # Credential dumping
                AttackTechnique.T1078,  # Valid accounts
                AttackTechnique.T1110,  # Brute force
            ]

            if any(s.technique in high_risk_techniques for s in successful_steps):
                insights["risk_assessment"] = "high"
            elif len(successful_steps) > len(chain.steps) * 0.7:
                insights["risk_assessment"] = "medium"
            else:
                insights["risk_assessment"] = "low"

            # Generate recommendations
            insights["recommendations"] = [
                "Consider implementing multi-factor authentication",
                "Regular security assessments recommended",
                "Monitor for unusual network activity",
                "Update vulnerability management processes"
            ]

        return insights


# Global red team workflow manager
red_team_manager = RedTeamWorkflowManager()