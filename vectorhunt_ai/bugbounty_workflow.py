"""
Bug Bounty Workflow Manager for VectorHunt AI - Specialized workflow manager for bug bounty hunting.
Provides comprehensive workflows for systematic vulnerability discovery in bug bounty programs.
"""

from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from .utils.logging import get_logger


class BugBountyPhase(Enum):
    """Phases of bug bounty hunting"""
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY_HUNTING = "vulnerability_hunting"
    BUSINESS_LOGIC_TESTING = "business_logic_testing"
    OSINT_GATHERING = "osint_gathering"
    FILE_UPLOAD_TESTING = "file_upload_testing"
    COMPREHENSIVE_ASSESSMENT = "comprehensive_assessment"


@dataclass
class BugBountyTarget:
    """Comprehensive target information for bug bounty hunting"""
    domain: str
    program_name: str
    scope: List[str]
    out_of_scope: List[str] = None
    technologies: List[str] = None
    bounty_ranges: Dict[str, str] = None
    response_time: str = "unknown"
    past_findings: List[Dict[str, Any]] = None

    def __post_init__(self):
        if self.out_of_scope is None:
            self.out_of_scope = []
        if self.technologies is None:
            self.technologies = []
        if self.bounty_ranges is None:
            self.bounty_ranges = {}
        if self.past_findings is None:
            self.past_findings = []


class BugBountyWorkflowManager:
    """Specialized workflow manager for bug bounty hunting"""

    def __init__(self):
        self.logger = get_logger("bugbounty_workflow")
        self.active_workflows: Dict[str, Dict[str, Any]] = {}

    def create_reconnaissance_workflow(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Create comprehensive reconnaissance workflow for bug bounty hunting"""
        workflow = {
            "id": f"recon_{target.domain}_{int(datetime.now().timestamp())}",
            "target": target.domain,
            "phase": BugBountyPhase.RECONNAISSANCE.value,
            "created_at": datetime.now(),
            "steps": [],
            "estimated_time": 0,
            "priority_targets": []
        }

        steps = []

        # 1. Subdomain enumeration
        steps.append({
            "id": "subdomain_enum",
            "name": "Subdomain Enumeration",
            "tools": ["amass", "subfinder", "sublist3r", "crtsh"],
            "description": "Discover all subdomains within scope",
            "estimated_time": 600,  # 10 minutes
            "priority": "high",
            "success_criteria": ["subdomains_discovered", "ip_resolution"]
        })

        # 2. Technology detection
        steps.append({
            "id": "tech_detection",
            "name": "Technology Stack Analysis",
            "tools": ["httpx", "wappalyzer", "whatweb", "webtech"],
            "description": "Identify technologies, frameworks, and versions",
            "estimated_time": 300,
            "priority": "high",
            "success_criteria": ["technologies_identified", "versions_detected"]
        })

        # 3. Port scanning (scoped)
        steps.append({
            "id": "port_scanning",
            "name": "Port Scanning",
            "tools": ["rustscan", "masscan"],
            "description": "Scan for open ports on discovered assets",
            "estimated_time": 900,
            "priority": "medium",
            "success_criteria": ["ports_identified", "services_detected"]
        })

        # 4. Web application discovery
        steps.append({
            "id": "web_discovery",
            "name": "Web Application Discovery",
            "tools": ["httpx", "katana", "gau"],
            "description": "Discover web applications and endpoints",
            "estimated_time": 450,
            "priority": "high",
            "success_criteria": ["endpoints_discovered", "web_apps_mapped"]
        })

        # 5. Content discovery
        steps.append({
            "id": "content_discovery",
            "name": "Content Discovery",
            "tools": ["feroxbuster", "dirsearch", "gobuster"],
            "description": "Discover hidden files and directories",
            "estimated_time": 1200,
            "priority": "medium",
            "success_criteria": ["directories_found", "files_discovered"]
        })

        # 6. Parameter discovery
        steps.append({
            "id": "param_discovery",
            "name": "Parameter Discovery",
            "tools": ["arjun", "paramspider", "x8"],
            "description": "Find input parameters for testing",
            "estimated_time": 600,
            "priority": "medium",
            "success_criteria": ["parameters_found", "input_vectors_identified"]
        })

        # 7. JavaScript analysis
        steps.append({
            "id": "js_analysis",
            "name": "JavaScript Analysis",
            "tools": ["subjs", "jsluice", "nuclei"],
            "description": "Analyze JavaScript files for secrets and endpoints",
            "estimated_time": 300,
            "priority": "low",
            "success_criteria": ["secrets_found", "endpoints_extracted"]
        })

        workflow["steps"] = steps
        workflow["estimated_time"] = sum(step["estimated_time"] for step in steps)
        workflow["priority_targets"] = self._identify_priority_targets(target)

        self.active_workflows[workflow["id"]] = workflow
        self.logger.info(f"Created reconnaissance workflow for {target.domain}")

        return workflow

    def create_vulnerability_hunting_workflow(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Create vulnerability hunting workflow prioritized by impact"""
        workflow = {
            "id": f"vuln_hunt_{target.domain}_{int(datetime.now().timestamp())}",
            "target": target.domain,
            "phase": BugBountyPhase.VULNERABILITY_HUNTING.value,
            "created_at": datetime.now(),
            "steps": [],
            "estimated_time": 0,
            "high_value_targets": []
        }

        steps = []

        # 1. Critical vulnerability scanning
        steps.append({
            "id": "critical_vulns",
            "name": "Critical Vulnerability Scan",
            "tools": ["nuclei", "dalfox", "sqlmap"],
            "description": "Scan for high-impact vulnerabilities (RCE, SQLi, XSS)",
            "estimated_time": 1800,
            "priority": "critical",
            "focus_areas": ["rce", "sqli", "xss", "xxe"],
            "success_criteria": ["critical_vulns_found", "exploitable_issues"]
        })

        # 2. API testing
        steps.append({
            "id": "api_testing",
            "name": "API Security Testing",
            "tools": ["postman", "burpsuite", "nuclei"],
            "description": "Test APIs for common vulnerabilities",
            "estimated_time": 900,
            "priority": "high",
            "focus_areas": ["api", "graphql", "rest"],
            "success_criteria": ["api_endpoints_tested", "vulnerabilities_found"]
        })

        # 3. Authentication testing
        steps.append({
            "id": "auth_testing",
            "name": "Authentication & Authorization Testing",
            "tools": ["burpsuite", "hydra", "patator"],
            "description": "Test authentication mechanisms and authorization flaws",
            "estimated_time": 1200,
            "priority": "high",
            "focus_areas": ["auth_bypass", "session_management", "privilege_escalation"],
            "success_criteria": ["auth_flaws_found", "bypass_techniques_tested"]
        })

        # 4. Injection testing
        steps.append({
            "id": "injection_testing",
            "name": "Injection Vulnerability Testing",
            "tools": ["sqlmap", "nosqlmap", "xsstrike"],
            "description": "Test for various injection vulnerabilities",
            "estimated_time": 1500,
            "priority": "high",
            "focus_areas": ["sqli", "nosqli", "command_injection", "ldap_injection"],
            "success_criteria": ["injection_points_found", "exploits_successful"]
        })

        # 5. File upload testing
        steps.append({
            "id": "file_upload_test",
            "name": "File Upload Vulnerability Testing",
            "tools": ["burpsuite", "nuclei"],
            "description": "Test file upload functionality for vulnerabilities",
            "estimated_time": 600,
            "priority": "medium",
            "focus_areas": ["file_upload", "path_traversal", "rce"],
            "success_criteria": ["upload_endpoints_tested", "vulnerabilities_found"]
        })

        # 6. SSRF testing
        steps.append({
            "id": "ssrf_testing",
            "name": "SSRF Vulnerability Testing",
            "tools": ["nuclei", "burpsuite"],
            "description": "Test for Server-Side Request Forgery vulnerabilities",
            "estimated_time": 450,
            "priority": "medium",
            "focus_areas": ["ssrf", "blind_ssrf"],
            "success_criteria": ["ssrf_vectors_tested", "vulnerabilities_found"]
        })

        # 7. IDOR testing
        steps.append({
            "id": "idor_testing",
            "name": "IDOR Vulnerability Testing",
            "tools": ["burpsuite", "nuclei"],
            "description": "Test for Insecure Direct Object References",
            "estimated_time": 600,
            "priority": "medium",
            "focus_areas": ["idor", "access_control"],
            "success_criteria": ["idor_endpoints_tested", "vulnerabilities_found"]
        })

        workflow["steps"] = steps
        workflow["estimated_time"] = sum(step["estimated_time"] for step in steps)
        workflow["high_value_targets"] = self._get_test_scenarios(target)

        self.active_workflows[workflow["id"]] = workflow
        self.logger.info(f"Created vulnerability hunting workflow for {target.domain}")

        return workflow

    def _get_test_scenarios(self, vuln_type: str) -> List[Dict[str, Any]]:
        """Get test scenarios for specific vulnerability types"""
        scenarios = {
            "rce": [
                {"scenario": "Command injection via user input", "payloads": ["; ls", "| ls", "`ls`"]},
                {"scenario": "Deserialization RCE", "payloads": ["serialized_objects"]},
                {"scenario": "Template injection", "payloads": ["{{7*7}}", "${7*7}"]}
            ],
            "sqli": [
                {"scenario": "Classic SQL injection", "payloads": ["' OR '1'='1", "1' UNION SELECT"]},
                {"scenario": "Blind SQL injection", "payloads": ["AND 1=1", "AND 1=2"]},
                {"scenario": "Time-based SQL injection", "payloads": ["AND SLEEP(5)"]}
            ],
            "xss": [
                {"scenario": "Reflected XSS", "payloads": ["<script>alert(1)</script>", "javascript:alert(1)"]},
                {"scenario": "Stored XSS", "payloads": ["Persistent XSS payloads"]},
                {"scenario": "DOM-based XSS", "payloads": ["#<script>alert(1)</script>"]}
            ]
        }

        return scenarios.get(vuln_type, [])

    def create_business_logic_testing_workflow(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Create business logic testing workflow"""
        workflow = {
            "id": f"biz_logic_{target.domain}_{int(datetime.now().timestamp())}",
            "target": target.domain,
            "phase": BugBountyPhase.BUSINESS_LOGIC_TESTING.value,
            "created_at": datetime.now(),
            "steps": [],
            "estimated_time": 0,
            "logic_flaws": []
        }

        steps = []

        # 1. Application workflow analysis
        steps.append({
            "id": "workflow_analysis",
            "name": "Application Workflow Analysis",
            "tools": ["burpsuite", "postman"],
            "description": "Map out application workflows and business processes",
            "estimated_time": 900,
            "priority": "high",
            "focus_areas": ["user_registration", "password_reset", "payment_flow"],
            "success_criteria": ["workflows_mapped", "process_flows_identified"]
        })

        # 2. State manipulation testing
        steps.append({
            "id": "state_manipulation",
            "name": "State Manipulation Testing",
            "tools": ["burpsuite", "postman"],
            "description": "Test for state manipulation vulnerabilities",
            "estimated_time": 1200,
            "priority": "high",
            "focus_areas": ["parameter_manipulation", "race_conditions"],
            "success_criteria": ["state_flaws_found", "manipulation_vectors_tested"]
        })

        # 3. Access control testing
        steps.append({
            "id": "access_control",
            "name": "Access Control Testing",
            "tools": ["burpsuite", "nuclei"],
            "description": "Test horizontal and vertical privilege escalation",
            "estimated_time": 900,
            "priority": "high",
            "focus_areas": ["horizontal_escalation", "vertical_escalation", "idor"],
            "success_criteria": ["access_flaws_found", "privilege_escalation_tested"]
        })

        # 4. Payment logic testing
        steps.append({
            "id": "payment_logic",
            "name": "Payment Logic Testing",
            "tools": ["burpsuite", "postman"],
            "description": "Test payment and financial logic",
            "estimated_time": 600,
            "priority": "medium",
            "focus_areas": ["price_manipulation", "negative_payments", "duplicate_transactions"],
            "success_criteria": ["payment_flaws_found", "financial_logic_tested"]
        })

        workflow["steps"] = steps
        workflow["estimated_time"] = sum(step["estimated_time"] for step in steps)

        self.active_workflows[workflow["id"]] = workflow
        self.logger.info(f"Created business logic testing workflow for {target.domain}")

        return workflow

    def create_osint_workflow(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Create OSINT gathering workflow"""
        workflow = {
            "id": f"osint_{target.domain}_{int(datetime.now().timestamp())}",
            "target": target.domain,
            "phase": BugBountyPhase.OSINT_GATHERING.value,
            "created_at": datetime.now(),
            "steps": [],
            "estimated_time": 0,
            "intelligence_sources": []
        }

        steps = []

        # 1. Public records search
        steps.append({
            "id": "public_records",
            "name": "Public Records Search",
            "tools": ["theharvester", "maltego", "recon-ng"],
            "description": "Search public records for domain information",
            "estimated_time": 600,
            "priority": "medium",
            "sources": ["whois", "dns_records", "certificate_transparency"],
            "success_criteria": ["records_found", "domain_info_gathered"]
        })

        # 2. Social media analysis
        steps.append({
            "id": "social_media",
            "name": "Social Media Analysis",
            "tools": ["theharvester", "spiderfoot"],
            "description": "Analyze social media for target information",
            "estimated_time": 450,
            "priority": "low",
            "sources": ["linkedin", "twitter", "github"],
            "success_criteria": ["social_profiles_found", "employee_info_gathered"]
        })

        # 3. Code repository analysis
        steps.append({
            "id": "code_repos",
            "name": "Code Repository Analysis",
            "tools": ["gitrob", "gitleaks", "trufflehog"],
            "description": "Search code repositories for sensitive information",
            "estimated_time": 900,
            "priority": "medium",
            "sources": ["github", "gitlab", "bitbucket"],
            "success_criteria": ["repos_found", "secrets_discovered"]
        })

        # 4. Historical data analysis
        steps.append({
            "id": "historical_data",
            "name": "Historical Data Analysis",
            "tools": ["waybackmachine", "archive.org"],
            "description": "Analyze historical versions for vulnerabilities",
            "estimated_time": 600,
            "priority": "low",
            "sources": ["wayback_machine", "archive_org"],
            "success_criteria": ["historical_data_found", "version_changes_analyzed"]
        })

        workflow["steps"] = steps
        workflow["estimated_time"] = sum(step["estimated_time"] for step in steps)

        self.active_workflows[workflow["id"]] = workflow
        self.logger.info(f"Created OSINT workflow for {target.domain}")

        return workflow

    def _identify_priority_targets(self, target: BugBountyTarget) -> List[str]:
        """Identify priority targets based on scope and technologies"""
        priority_targets = []

        # Add main domain
        priority_targets.append(target.domain)

        # Add subdomains if any known
        if hasattr(target, 'known_subdomains') and target.known_subdomains:
            priority_targets.extend(target.known_subdomains[:5])  # Top 5

        # Add API endpoints if known
        if hasattr(target, 'api_endpoints') and target.api_endpoints:
            priority_targets.extend(target.api_endpoints[:3])  # Top 3

        return list(set(priority_targets))  # Remove duplicates

    def create_comprehensive_bugbounty_assessment(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Create comprehensive bug bounty assessment combining all workflows"""
        assessment = {
            "id": f"comprehensive_{target.domain}_{int(datetime.now().timestamp())}",
            "target": target,
            "phase": BugBountyPhase.COMPREHENSIVE_ASSESSMENT.value,
            "created_at": datetime.now(),
            "workflows": [],
            "total_estimated_time": 0,
            "risk_assessment": {},
            "recommendations": []
        }

        # Create all workflow types
        workflows = [
            self.create_reconnaissance_workflow(target),
            self.create_vulnerability_hunting_workflow(target),
            self.create_business_logic_testing_workflow(target),
            self.create_osint_workflow(target)
        ]

        assessment["workflows"] = workflows
        assessment["total_estimated_time"] = sum(w["estimated_time"] for w in workflows)
        assessment["risk_assessment"] = self._assess_overall_risk(target)
        assessment["recommendations"] = self._generate_recommendations(target)

        self.logger.info(f"Created comprehensive bug bounty assessment for {target.domain}")
        return assessment

    def _assess_overall_risk(self, target: BugBountyTarget) -> Dict[str, Any]:
        """Assess overall risk level for the target"""
        risk_factors = {
            "scope_size": len(target.scope) if target.scope else 1,
            "technologies": len(target.technologies) if target.technologies else 0,
            "past_findings": len(target.past_findings) if target.past_findings else 0,
            "response_time": 1 if target.response_time == "fast" else 0.5
        }

        # Calculate risk score (0-10)
        risk_score = min(10, (
            risk_factors["scope_size"] * 0.3 +
            risk_factors["technologies"] * 0.4 +
            risk_factors["past_findings"] * 0.2 +
            risk_factors["response_time"] * 0.1
        ))

        risk_level = "low" if risk_score < 4 else "medium" if risk_score < 7 else "high"

        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "factors": risk_factors,
            "recommendations": self._get_risk_based_recommendations(risk_level)
        }

    def _generate_recommendations(self, target: BugBountyTarget) -> List[str]:
        """Generate recommendations based on target analysis"""
        recommendations = []

        if target.technologies:
            if "wordpress" in [t.lower() for t in target.technologies]:
                recommendations.append("Focus on WordPress-specific vulnerabilities (plugins, themes)")
            if "api" in [t.lower() for t in target.technologies]:
                recommendations.append("Prioritize API testing (authentication, authorization)")
            if "javascript" in [t.lower() for t in target.technologies]:
                recommendations.append("Include client-side testing and JavaScript analysis")

        if target.scope and len(target.scope) > 10:
            recommendations.append("Large scope detected - prioritize high-value targets")

        if target.past_findings:
            categories = [f.get("category") for f in target.past_findings if f.get("category")]
            if categories:
                recommendations.append(f"Past findings show {max(set(categories), key=categories.count)} vulnerabilities - investigate similar issues")

        return recommendations

    def _get_risk_based_recommendations(self, risk_level: str) -> List[str]:
        """Get recommendations based on risk level"""
        recommendations = {
            "high": [
                "Immediate attention required for critical assets",
                "Consider coordinated disclosure for high-risk findings",
                "Allocate more time for thorough testing"
            ],
            "medium": [
                "Balanced approach between speed and thoroughness",
                "Focus on common vulnerability patterns",
                "Regular progress updates recommended"
            ],
            "low": [
                "Can proceed with standard testing methodologies",
                "Consider automation for efficiency",
                "Lower priority for immediate attention"
            ]
        }

        return recommendations.get(risk_level, [])

    def get_workflow_status(self, workflow_id: str) -> Optional[Dict[str, Any]]:
        """Get status of a specific workflow"""
        return self.active_workflows.get(workflow_id)

    def list_active_workflows(self) -> List[Dict[str, Any]]:
        """List all active workflows"""
        return list(self.active_workflows.values())

    def cancel_workflow(self, workflow_id: str) -> bool:
        """Cancel a workflow"""
        if workflow_id in self.active_workflows:
            self.active_workflows[workflow_id]["status"] = "cancelled"
            self.logger.info(f"Cancelled workflow {workflow_id}")
            return True
        return False


# Global bug bounty workflow manager instance
bugbounty_workflow_manager = BugBountyWorkflowManager()