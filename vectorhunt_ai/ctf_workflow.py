"""
CTF Workflow Manager for VectorHunt AI - Specialized workflow manager for CTF competitions.
Provides comprehensive automation for Capture The Flag challenges with team coordination.
"""

from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .utils.logging import get_logger


class CTFCategory(Enum):
    """CTF challenge categories"""
    WEB = "web"
    CRYPTOGRAPHY = "cryptography"
    FORENSICS = "forensics"
    BINARY = "binary"
    MISC = "misc"
    NETWORK = "network"
    STEGANOGRAPHY = "steganography"


class CTFDifficulty(Enum):
    """CTF difficulty levels"""
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    INSANE = "insane"


@dataclass
class CTFChallenge:
    """Comprehensive CTF challenge information"""
    id: str
    title: str
    category: CTFCategory
    difficulty: CTFDifficulty
    description: str
    points: int
    tags: List[str] = field(default_factory=list)
    hints: List[str] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    solved: bool = False
    solved_by: Optional[str] = None
    solve_time: Optional[datetime] = None
    attempts: int = 0
    tools_used: List[str] = field(default_factory=list)
    flag_format: Optional[str] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = []
        if self.hints is None:
            self.hints = []
        if self.files is None:
            self.files = []
        if self.tools_used is None:
            self.tools_used = []


class CTFWorkflowManager:
    """Specialized workflow manager for CTF competitions"""

    def __init__(self):
        self.logger = get_logger("ctf_workflow")
        self.active_challenges: Dict[str, CTFChallenge] = {}
        self.category_tools = self._initialize_category_tools()
        self.challenge_templates = self._initialize_challenge_templates()

    def _initialize_category_tools(self) -> Dict[str, List[str]]:
        """Initialize recommended tools for each CTF category"""
        return {
            CTFCategory.WEB.value: [
                "burpsuite", "sqlmap", "dirsearch", "gobuster", "nikto",
                "nuclei", "ffuf", "xsstrike", "dalfox", "httpx"
            ],
            CTFCategory.CRYPTOGRAPHY.value: [
                "john", "hashcat", "rsactftool", "yafu", "sagemath",
                "python-crypto", "openssl", "gmpy2"
            ],
            CTFCategory.FORENSICS.value: [
                "binwalk", "foremost", "volatility", "strings", "hexedit",
                "exiftool", "steghide", "zsteg", "pngcheck", "wireshark"
            ],
            CTFCategory.BINARY.value: [
                "gdb", "radare2", "ghidra", "pwntools", "ropgadget",
                "one_gadget", "checksec", "pwninit", "angr", "ropper"
            ],
            CTFCategory.MISC.value: [
                "wireshark", "tcpdump", "netcat", "socat", "python",
                "bash", "perl", "ruby", "golang"
            ],
            CTFCategory.NETWORK.value: [
                "wireshark", "tcpdump", "nmap", "masscan", "hping3",
                "scapy", "netcat", "socat", "ettercap", "dsniff"
            ],
            CTFCategory.STEGANOGRAPHY.value: [
                "steghide", "zsteg", "pngcheck", "exiftool", "binwalk",
                "foremost", "strings", "hexedit", "outguess", "openstego"
            ]
        }

    def _initialize_challenge_templates(self) -> Dict[str, Dict[str, Any]]:
        """Initialize challenge solving templates"""
        return {
            "web_sql_injection": {
                "steps": [
                    {"tool": "sqlmap", "action": "basic_scan", "params": {"url": "{url}", "batch": True}},
                    {"tool": "burpsuite", "action": "intercept", "params": {"url": "{url}"}},
                    {"tool": "nuclei", "action": "scan", "params": {"template": "sqli", "url": "{url}"}}
                ],
                "flag_patterns": ["CTF{.*}", "flag{.*}", "FLAG{.*}"]
            },
            "web_xss": {
                "steps": [
                    {"tool": "dalfox", "action": "scan", "params": {"url": "{url}"}},
                    {"tool": "xsstrike", "action": "scan", "params": {"url": "{url}"}},
                    {"tool": "nuclei", "action": "scan", "params": {"template": "xss", "url": "{url}"}}
                ],
                "flag_patterns": ["<script>.*</script>", "javascript:.*"]
            },
            "crypto_rsa": {
                "steps": [
                    {"tool": "rsactftool", "action": "factor", "params": {"n": "{n_value}"}},
                    {"tool": "python", "action": "decrypt", "params": {"script": "rsa_decrypt.py"}},
                    {"tool": "yafu", "action": "factor", "params": {"number": "{n_value}"}}
                ],
                "flag_patterns": ["CTF{.*}", "flag{.*}"]
            },
            "forensics_stego": {
                "steps": [
                    {"tool": "zsteg", "action": "analyze", "params": {"file": "{file}"}},
                    {"tool": "steghide", "action": "extract", "params": {"file": "{file}"}},
                    {"tool": "binwalk", "action": "extract", "params": {"file": "{file}"}}
                ],
                "flag_patterns": ["CTF{.*}", "flag{.*}"]
            },
            "binary_pwn": {
                "steps": [
                    {"tool": "checksec", "action": "analyze", "params": {"binary": "{binary}"}},
                    {"tool": "ropgadget", "action": "find", "params": {"binary": "{binary}"}},
                    {"tool": "pwntools", "action": "exploit", "params": {"binary": "{binary}"}}
                ],
                "flag_patterns": ["CTF{.*}", "flag{.*}"]
            }
        }

    def create_ctf_challenge_workflow(self, challenge: CTFChallenge) -> Dict[str, Any]:
        """Create specialized workflow for CTF challenge"""
        workflow = {
            "challenge_id": challenge.id,
            "title": challenge.title,
            "category": challenge.category.value,
            "difficulty": challenge.difficulty.value,
            "created_at": datetime.now(),
            "steps": [],
            "estimated_time": 0,
            "priority_tools": [],
            "flag_hints": []
        }

        # Select tools for challenge category
        tools = self._select_tools_for_challenge(challenge)

        # Create workflow steps based on category
        steps = self._create_category_workflow(challenge)

        # Add advanced workflow for complex challenges
        if challenge.difficulty in [CTFDifficulty.HARD, CTFDifficulty.INSANE]:
            steps.extend(self._create_advanced_category_workflow(challenge))

        # Add parallel tasks if applicable
        parallel_tasks = self._identify_parallel_tasks(challenge.category.value)
        if parallel_tasks:
            steps.extend(parallel_tasks)

        # Calculate resource requirements
        resources = self._calculate_resource_requirements(challenge)

        # Generate expected artifacts
        artifacts = self._predict_expected_artifacts(challenge)

        # Create validation steps
        validation_steps = self._create_validation_steps(challenge.category.value)

        workflow.update({
            "steps": steps,
            "estimated_time": sum(step.get("estimated_time", 0) for step in steps),
            "priority_tools": tools,
            "resource_requirements": resources,
            "expected_artifacts": artifacts,
            "validation_steps": validation_steps
        })

        self.logger.info(f"Created CTF workflow for {challenge.title} ({challenge.category.value})")
        return workflow

    def _select_tools_for_challenge(self, challenge: CTFChallenge) -> List[str]:
        """Select optimal tools for challenge based on description and category"""
        base_tools = self.category_tools.get(challenge.category.value, [])

        # Analyze description for additional tool hints
        description_lower = challenge.description.lower()
        additional_tools = []

        # Web-specific analysis
        if challenge.category == CTFCategory.WEB:
            if any(word in description_lower for word in ["login", "auth", "session"]):
                additional_tools.extend(["hydra", "patator"])
            if any(word in description_lower for word in ["upload", "file"]):
                additional_tools.extend(["burpsuite", "nuclei"])
            if any(word in description_lower for word in ["api", "json", "rest"]):
                additional_tools.extend(["postman", "ffuf"])

        # Crypto-specific analysis
        elif challenge.category == CTFCategory.CRYPTOGRAPHY:
            if any(word in description_lower for word in ["rsa", "public key"]):
                additional_tools.extend(["rsactftool", "python-crypto"])
            if any(word in description_lower for word in ["hash", "md5", "sha"]):
                additional_tools.extend(["john", "hashcat"])

        # Forensics-specific analysis
        elif challenge.category == CTFCategory.FORENSICS:
            if any(word in description_lower for word in ["memory", "ram", "dump"]):
                additional_tools.extend(["volatility", "volatility3"])
            if any(word in description_lower for word in ["network", "pcap"]):
                additional_tools.extend(["wireshark", "tcpdump"])

        # Binary-specific analysis
        elif challenge.category == CTFCategory.BINARY:
            if any(word in description_lower for word in ["exploit", "pwn", "rop"]):
                additional_tools.extend(["pwntools", "ropgadget", "one_gadget"])

        # Combine and deduplicate
        all_tools = base_tools + additional_tools
        return list(set(all_tools))

    def _create_category_workflow(self, challenge: CTFChallenge) -> List[Dict[str, Any]]:
        """Create workflow steps based on challenge category"""
        steps = []

        if challenge.category == CTFCategory.WEB:
            steps = [
                {
                    "id": "recon",
                    "name": "Web Reconnaissance",
                    "tools": ["httpx", "whatweb", "gobuster"],
                    "description": "Gather information about the web application",
                    "estimated_time": 300,
                    "parallel": True
                },
                {
                    "id": "scan",
                    "name": "Vulnerability Scanning",
                    "tools": ["nuclei", "nikto", "dalfox"],
                    "description": "Scan for common web vulnerabilities",
                    "estimated_time": 600,
                    "parallel": False
                },
                {
                    "id": "test",
                    "name": "Manual Testing",
                    "tools": ["burpsuite", "postman"],
                    "description": "Manual verification and exploitation",
                    "estimated_time": 900,
                    "parallel": False
                }
            ]

        elif challenge.category == CTFCategory.CRYPTOGRAPHY:
            steps = [
                {
                    "id": "analyze",
                    "name": "Cryptographic Analysis",
                    "tools": ["python", "openssl"],
                    "description": "Analyze the cryptographic components",
                    "estimated_time": 600,
                    "parallel": False
                },
                {
                    "id": "attack",
                    "name": "Cryptanalysis",
                    "tools": ["john", "hashcat", "rsactftool"],
                    "description": "Attempt to break the cryptography",
                    "estimated_time": 1200,
                    "parallel": True
                }
            ]

        elif challenge.category == CTFCategory.FORENSICS:
            steps = [
                {
                    "id": "file_analysis",
                    "name": "File Analysis",
                    "tools": ["file", "binwalk", "strings"],
                    "description": "Analyze provided files",
                    "estimated_time": 300,
                    "parallel": True
                },
                {
                    "id": "stego_analysis",
                    "name": "Steganography Analysis",
                    "tools": ["zsteg", "steghide", "exiftool"],
                    "description": "Check for hidden data",
                    "estimated_time": 600,
                    "parallel": True
                },
                {
                    "id": "deep_analysis",
                    "name": "Deep Forensics",
                    "tools": ["volatility", "foremost", "wireshark"],
                    "description": "Advanced forensic analysis",
                    "estimated_time": 900,
                    "parallel": False
                }
            ]

        elif challenge.category == CTFCategory.BINARY:
            steps = [
                {
                    "id": "binary_analysis",
                    "name": "Binary Analysis",
                    "tools": ["checksec", "file", "strings"],
                    "description": "Initial binary examination",
                    "estimated_time": 300,
                    "parallel": True
                },
                {
                    "id": "reverse_engineering",
                    "name": "Reverse Engineering",
                    "tools": ["ghidra", "radare2", "gdb"],
                    "description": "Reverse engineer the binary",
                    "estimated_time": 1800,
                    "parallel": False
                },
                {
                    "id": "exploit_development",
                    "name": "Exploit Development",
                    "tools": ["pwntools", "ropgadget"],
                    "description": "Develop working exploit",
                    "estimated_time": 1200,
                    "parallel": False
                }
            ]

        return steps

    def _create_advanced_category_workflow(self, challenge: CTFChallenge) -> List[Dict[str, Any]]:
        """Create advanced workflow for complex challenges"""
        advanced_steps = []

        if challenge.category == CTFCategory.WEB:
            advanced_steps.extend([
                {
                    "id": "advanced_web",
                    "name": "Advanced Web Analysis",
                    "tools": ["sqlmap", "ffuf", "jaeles"],
                    "description": "Advanced web vulnerability assessment",
                    "estimated_time": 1200,
                    "parallel": True
                },
                {
                    "id": "api_testing",
                    "name": "API Testing",
                    "tools": ["postman", "ffuf", "arjun"],
                    "description": "Comprehensive API testing",
                    "estimated_time": 900,
                    "parallel": False
                }
            ])

        elif challenge.category == CTFCategory.CRYPTOGRAPHY:
            advanced_steps.extend([
                {
                    "id": "advanced_crypto",
                    "name": "Advanced Cryptanalysis",
                    "tools": ["sagemath", "yafu", "msieve"],
                    "description": "Advanced mathematical cryptanalysis",
                    "estimated_time": 2400,
                    "parallel": True
                }
            ])

        return advanced_steps

    def _identify_parallel_tasks(self, category: str) -> List[Dict[str, Any]]:
        """Identify tasks that can be run in parallel"""
        parallel_tasks = []

        if category == "web":
            parallel_tasks = [
                {
                    "id": "parallel_recon",
                    "name": "Parallel Reconnaissance",
                    "tools": ["amass", "subfinder", "gau"],
                    "description": "Run multiple reconnaissance tools simultaneously",
                    "estimated_time": 600,
                    "parallel": True
                }
            ]

        elif category == "forensics":
            parallel_tasks = [
                {
                    "id": "parallel_analysis",
                    "name": "Parallel File Analysis",
                    "tools": ["binwalk", "exiftool", "strings"],
                    "description": "Analyze files using multiple tools in parallel",
                    "estimated_time": 300,
                    "parallel": True
                }
            ]

        return parallel_tasks

    def _calculate_resource_requirements(self, challenge: CTFChallenge) -> Dict[str, Any]:
        """Calculate resource requirements for challenge"""
        base_resources = {
            "cpu_cores": 2,
            "memory_gb": 4,
            "disk_space_gb": 10,
            "network_bandwidth": "medium"
        }

        # Adjust based on difficulty
        if challenge.difficulty == CTFDifficulty.HARD:
            base_resources.update({
                "cpu_cores": 4,
                "memory_gb": 8,
                "disk_space_gb": 20
            })
        elif challenge.difficulty == CTFDifficulty.INSANE:
            base_resources.update({
                "cpu_cores": 8,
                "memory_gb": 16,
                "disk_space_gb": 50,
                "network_bandwidth": "high"
            })

        # Adjust based on category
        if challenge.category == CTFCategory.BINARY:
            base_resources["memory_gb"] = max(base_resources["memory_gb"], 8)
        elif challenge.category == CTFCategory.CRYPTOGRAPHY:
            base_resources["cpu_cores"] = max(base_resources["cpu_cores"], 4)

        return base_resources

    def _predict_expected_artifacts(self, challenge: CTFChallenge) -> List[Dict[str, str]]:
        """Predict expected artifacts from challenge solving"""
        artifacts = []

        if challenge.category == CTFCategory.WEB:
            artifacts.extend([
                {"type": "request_log", "description": "HTTP request/response logs"},
                {"type": "vulnerability_report", "description": "Found vulnerabilities documentation"},
                {"type": "exploit_code", "description": "Working exploit scripts"}
            ])

        elif challenge.category == CTFCategory.CRYPTOGRAPHY:
            artifacts.extend([
                {"type": "decryption_script", "description": "Cryptanalysis scripts"},
                {"type": "key_material", "description": "Recovered cryptographic keys"},
                {"type": "plaintext", "description": "Decrypted plaintext data"}
            ])

        elif challenge.category == CTFCategory.FORENSICS:
            artifacts.extend([
                {"type": "extracted_files", "description": "Files extracted from forensic analysis"},
                {"type": "analysis_report", "description": "Forensic analysis findings"},
                {"type": "timeline", "description": "Event timeline reconstruction"}
            ])

        elif challenge.category == CTFCategory.BINARY:
            artifacts.extend([
                {"type": "disassembly", "description": "Binary disassembly output"},
                {"type": "exploit_payload", "description": "Working exploit payload"},
                {"type": "patch_analysis", "description": "Binary patch analysis"}
            ])

        return artifacts

    def _create_validation_steps(self, category: str) -> List[Dict[str, str]]:
        """Create validation steps for flag submission"""
        validation_steps = [
            {
                "step": "format_check",
                "description": "Verify flag format matches expected pattern",
                "command": "Check against CTF{...}, flag{...}, or custom format"
            },
            {
                "step": "submission_test",
                "description": "Test flag submission without using attempt",
                "command": "Use practice submission or verify format"
            },
            {
                "step": "final_verification",
                "description": "Final verification before submission",
                "command": "Double-check all steps and flag accuracy"
            }
        ]

        return validation_steps

    def create_ctf_team_strategy(self, challenges: List[CTFChallenge], team_size: int = 4) -> Dict[str, Any]:
        """Create optimal team strategy for CTF competition"""
        strategy = {
            "team_size": team_size,
            "total_challenges": len(challenges),
            "strategy_overview": {},
            "role_assignments": {},
            "time_allocation": {},
            "priority_matrix": []
        }

        # Analyze challenge distribution
        category_distribution = {}
        difficulty_distribution = {}

        for challenge in challenges:
            category_distribution[challenge.category.value] = category_distribution.get(challenge.category.value, 0) + 1
            difficulty_distribution[challenge.difficulty.value] = difficulty_distribution.get(challenge.difficulty.value, 0) + 1

        # Generate fallback strategies
        fallback_strategies = self._generate_fallback_strategies()

        # Assign team roles
        role_assignments = self._assign_team_roles(challenges, team_size)

        strategy.update({
            "category_distribution": category_distribution,
            "difficulty_distribution": difficulty_distribution,
            "fallback_strategies": fallback_strategies,
            "role_assignments": role_assignments
        })

        self.logger.info(f"Created team strategy for {len(challenges)} challenges with {team_size} members")
        return strategy

    def _generate_fallback_strategies(self) -> List[Dict[str, str]]:
        """Generate fallback strategies for different scenarios"""
        return [
            {
                "scenario": "time_pressure",
                "strategy": "Focus on high-point, solvable challenges first",
                "actions": ["Skip difficult challenges", "Prioritize quick wins", "Use automated tools"]
            },
            {
                "scenario": "stuck_on_challenge",
                "strategy": "Switch to different challenge or seek team help",
                "actions": ["Take short break", "Ask teammate for fresh perspective", "Use hints if available"]
            },
            {
                "scenario": "tool_failures",
                "strategy": "Have backup tools and manual methods ready",
                "actions": ["Use alternative tools", "Manual testing", "Online resources"]
            },
            {
                "scenario": "network_issues",
                "strategy": "Work on local challenges and offline analysis",
                "actions": ["Focus on crypto/forensics", "Pre-download resources", "Use VPN alternatives"]
            }
        ]

    def _assign_team_roles(self, challenges: List[CTFChallenge], team_size: int) -> Dict[str, List[str]]:
        """Assign team roles based on challenge types"""
        roles = {
            "web_specialist": [],
            "crypto_specialist": [],
            "forensics_specialist": [],
            "binary_specialist": [],
            "generalist": []
        }

        # Simple role assignment logic
        web_challenges = [c for c in challenges if c.category == CTFCategory.WEB]
        crypto_challenges = [c for c in challenges if c.category == CTFCategory.CRYPTOGRAPHY]
        forensics_challenges = [c for c in challenges if c.category == CTFCategory.FORENSICS]
        binary_challenges = [c for c in challenges if c.category == CTFCategory.BINARY]

        # Assign specialists based on challenge counts
        if len(web_challenges) > 3:
            roles["web_specialist"] = ["Team member with web expertise"]
        if len(crypto_challenges) > 2:
            roles["crypto_specialist"] = ["Team member with crypto knowledge"]
        if len(forensics_challenges) > 2:
            roles["forensics_specialist"] = ["Team member with forensics skills"]
        if len(binary_challenges) > 2:
            roles["binary_specialist"] = ["Team member with binary exploitation experience"]

        # Assign generalists for remaining roles
        remaining_slots = team_size - sum(len(role) for role in roles.values())
        if remaining_slots > 0:
            roles["generalist"] = [f"Generalist {i+1}" for i in range(remaining_slots)]

        return roles

    def get_challenge_status(self, challenge_id: str) -> Optional[Dict[str, Any]]:
        """Get status of a specific challenge"""
        challenge = self.active_challenges.get(challenge_id)
        if not challenge:
            return None

        return {
            "id": challenge.id,
            "title": challenge.title,
            "solved": challenge.solved,
            "attempts": challenge.attempts,
            "tools_used": challenge.tools_used,
            "solve_time": challenge.solve_time.isoformat() if challenge.solve_time else None,
            "solved_by": challenge.solved_by
        }

    def update_challenge_status(self, challenge_id: str, solved: bool = False,
                               solved_by: str = None, tools_used: List[str] = None) -> bool:
        """Update challenge status"""
        if challenge_id not in self.active_challenges:
            return False

        challenge = self.active_challenges[challenge_id]
        challenge.attempts += 1

        if solved and not challenge.solved:
            challenge.solved = True
            challenge.solved_by = solved_by
            challenge.solve_time = datetime.now()

        if tools_used:
            challenge.tools_used.extend(tools_used)
            challenge.tools_used = list(set(challenge.tools_used))  # Remove duplicates

        self.logger.info(f"Updated challenge {challenge_id}: solved={solved}")
        return True

    def get_team_scoreboard(self, challenges: List[CTFChallenge]) -> Dict[str, Any]:
        """Generate team scoreboard"""
        solved_challenges = [c for c in challenges if c.solved]
        total_points = sum(c.points for c in solved_challenges)

        category_breakdown = {}
        for challenge in solved_challenges:
            category = challenge.category.value
            category_breakdown[category] = category_breakdown.get(category, 0) + challenge.points

        return {
            "total_points": total_points,
            "solved_challenges": len(solved_challenges),
            "total_challenges": len(challenges),
            "solve_rate": len(solved_challenges) / len(challenges) if challenges else 0,
            "category_breakdown": category_breakdown,
            "last_solve": max((c.solve_time for c in solved_challenges if c.solve_time), default=None)
        }


# Global CTF workflow manager instance
ctf_workflow_manager = CTFWorkflowManager()