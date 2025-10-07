"""
Compliance management for VectorHunt AI.
Maps findings to compliance frameworks and generates compliance reports.
"""

from dataclasses import asdict
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

from ..utils.logging import get_logger

logger = get_logger("compliance")


class ComplianceFramework(Enum):
    """Supported compliance frameworks"""
    PCI_DSS = "pci_dss"
    SOC2 = "soc2"
    ISO_27001 = "iso_27001"
    NIST_CSF = "nist_csf"
    HIPAA = "hipaa"
    GDPR = "gdpr"
    OWASP_TOP10 = "owasp_top10"
    CIS_CONTROLS = "cis_controls"
    NIST_800_53 = "nist_800_53"


@dataclass
class ComplianceControl:
    """Compliance control mapping"""
    framework: ComplianceFramework
    control_id: str
    control_name: str
    description: str
    category: str
    severity: str
    testing_procedures: List[str] = field(default_factory=list)
    related_vulnerabilities: List[str] = field(default_factory=list)


@dataclass
class ComplianceGap:
    """Compliance gap identified"""
    framework: ComplianceFramework
    control_id: str
    gap_description: str
    severity: str
    remediation_steps: List[str] = field(default_factory=list)
    estimated_effort: str = ""
    priority: int = 1


class ComplianceManager:
    """Manages compliance mappings and reporting"""
    
    def __init__(self):
        self.control_mappings = self._initialize_control_mappings()
        self.logger = get_logger("compliance_manager")
    
    def _initialize_control_mappings(self) -> Dict[ComplianceFramework, List[ComplianceControl]]:
        """Initialize compliance control mappings"""
        mappings = {}
        
        # PCI DSS Controls
        mappings[ComplianceFramework.PCI_DSS] = [
            ComplianceControl(
                framework=ComplianceFramework.PCI_DSS,
                control_id="2.2.1",
                control_name="Configuration Standards",
                description="Implement only one primary function per server",
                category="System Configuration",
                severity="HIGH",
                testing_procedures=[
                    "Scan for unnecessary services",
                    "Verify service configurations",
                    "Check for default accounts"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.PCI_DSS,
                control_id="6.5.1",
                control_name="Injection Flaws",
                description="Address common vulnerabilities in web applications",
                category="Application Security",
                severity="CRITICAL",
                testing_procedures=[
                    "SQL injection testing",
                    "Command injection testing",
                    "LDAP injection testing"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.PCI_DSS,
                control_id="11.2.1",
                control_name="Vulnerability Scanning",
                description="Run internal vulnerability scans quarterly",
                category="Vulnerability Management",
                severity="HIGH",
                testing_procedures=[
                    "Quarterly internal scans",
                    "Scan after significant changes",
                    "Remediate high-risk vulnerabilities"
                ]
            )
        ]
        
        # OWASP Top 10 Controls
        mappings[ComplianceFramework.OWASP_TOP10] = [
            ComplianceControl(
                framework=ComplianceFramework.OWASP_TOP10,
                control_id="A01",
                control_name="Broken Access Control",
                description="Access control enforces policy",
                category="Access Control",
                severity="CRITICAL",
                testing_procedures=[
                    "Test for privilege escalation",
                    "Test for IDOR vulnerabilities",
                    "Verify access controls"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.OWASP_TOP10,
                control_id="A03",
                control_name="Injection",
                description="Application is vulnerable to injection attacks",
                category="Input Validation",
                severity="CRITICAL",
                testing_procedures=[
                    "SQL injection testing",
                    "NoSQL injection testing",
                    "Command injection testing",
                    "LDAP injection testing"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.OWASP_TOP10,
                control_id="A06",
                control_name="Vulnerable Components",
                description="Using components with known vulnerabilities",
                category="Component Security",
                severity="HIGH",
                testing_procedures=[
                    "Component vulnerability scanning",
                    "Dependency analysis",
                    "Version management"
                ]
            )
        ]
        
        # ISO 27001 Controls
        mappings[ComplianceFramework.ISO_27001] = [
            ComplianceControl(
                framework=ComplianceFramework.ISO_27001,
                control_id="A.12.6.1",
                control_name="Management of Technical Vulnerabilities",
                description="Information about technical vulnerabilities",
                category="Vulnerability Management",
                severity="HIGH",
                testing_procedures=[
                    "Regular vulnerability assessments",
                    "Patch management process",
                    "Vulnerability disclosure handling"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.ISO_27001,
                control_id="A.14.2.1",
                control_name="Secure Development Policy",
                description="Rules for development of systems and software",
                category="Secure Development",
                severity="MEDIUM",
                testing_procedures=[
                    "Code review processes",
                    "Security testing in SDLC",
                    "Secure coding standards"
                ]
            )
        ]
        
        # NIST Cybersecurity Framework
        mappings[ComplianceFramework.NIST_CSF] = [
            ComplianceControl(
                framework=ComplianceFramework.NIST_CSF,
                control_id="ID.RA-1",
                control_name="Asset Vulnerabilities",
                description="Asset vulnerabilities are identified and documented",
                category="Risk Assessment",
                severity="HIGH",
                testing_procedures=[
                    "Asset inventory management",
                    "Vulnerability scanning",
                    "Risk assessment procedures"
                ]
            ),
            ComplianceControl(
                framework=ComplianceFramework.NIST_CSF,
                control_id="PR.IP-12",
                control_name="Vulnerability Response Plan",
                description="A vulnerability management plan is developed",
                category="Information Protection",
                severity="MEDIUM",
                testing_procedures=[
                    "Vulnerability response procedures",
                    "Patch management process",
                    "Emergency response capabilities"
                ]
            )
        ]
        
        return mappings
    
    def map_vulnerability_to_controls(self, vulnerability: Dict[str, Any]) -> List[ComplianceControl]:
        """Map vulnerability to relevant compliance controls"""
        relevant_controls = []
        
        vuln_category = vulnerability.get("category", "").lower()
        vuln_name = vulnerability.get("name", "").lower()
        vuln_description = vulnerability.get("description", "").lower()
        
        for framework, controls in self.control_mappings.items():
            for control in controls:
                # Check if vulnerability relates to this control
                if self._is_vulnerability_related(vulnerability, control):
                    relevant_controls.append(control)
        
        return relevant_controls
    
    def _is_vulnerability_related(self, vulnerability: Dict[str, Any], 
                                 control: ComplianceControl) -> bool:
        """Check if vulnerability is related to compliance control"""
        vuln_text = f"{vulnerability.get('name', '')} {vulnerability.get('description', '')}".lower()
        control_text = f"{control.control_name} {control.description}".lower()
        
        # Keyword matching for different control types
        if control.category.lower() == "application security":
            return any(keyword in vuln_text for keyword in 
                      ["injection", "xss", "csrf", "authentication", "authorization"])
        
        elif control.category.lower() == "vulnerability management":
            return any(keyword in vuln_text for keyword in 
                      ["vulnerability", "cve", "patch", "update"])
        
        elif control.category.lower() == "system configuration":
            return any(keyword in vuln_text for keyword in 
                      ["configuration", "default", "service", "port"])
        
        elif control.category.lower() == "access control":
            return any(keyword in vuln_text for keyword in 
                      ["access", "privilege", "authorization", "authentication"])
        
        # Generic matching
        return any(keyword in control_text for keyword in vuln_text.split()[:5])
    
    def generate_compliance_report(self, framework: ComplianceFramework, 
                                  vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate compliance report for specific framework"""
        try:
            controls = self.control_mappings.get(framework, [])
            
            report = {
                "framework": framework.value,
                "generated_at": datetime.now().isoformat(),
                "total_controls": len(controls),
                "controls_tested": 0,
                "controls_passed": 0,
                "controls_failed": 0,
                "compliance_score": 0.0,
                "gaps": [],
                "recommendations": [],
                "control_results": []
            }
            
            for control in controls:
                # Find related vulnerabilities
                related_vulns = []
                for vuln in vulnerabilities:
                    if self._is_vulnerability_related(vuln, control):
                        related_vulns.append(vuln)
                
                # Determine control status
                control_status = "PASS"
                if related_vulns:
                    # Check severity of related vulnerabilities
                    critical_vulns = [v for v in related_vulns if v.get("severity", "").lower() == "critical"]
                    high_vulns = [v for v in related_vulns if v.get("severity", "").lower() == "high"]
                    
                    if critical_vulns or len(high_vulns) > 2:
                        control_status = "FAIL"
                    elif high_vulns:
                        control_status = "PARTIAL"
                
                control_result = {
                    "control_id": control.control_id,
                    "control_name": control.control_name,
                    "status": control_status,
                    "related_vulnerabilities": len(related_vulns),
                    "critical_findings": len([v for v in related_vulns if v.get("severity", "").lower() == "critical"]),
                    "high_findings": len([v for v in related_vulns if v.get("severity", "").lower() == "high"])
                }
                
                report["control_results"].append(control_result)
                report["controls_tested"] += 1
                
                if control_status == "PASS":
                    report["controls_passed"] += 1
                else:
                    report["controls_failed"] += 1
                    
                    # Create compliance gap
                    gap = ComplianceGap(
                        framework=framework,
                        control_id=control.control_id,
                        gap_description=f"Control {control.control_id} failed due to {len(related_vulns)} related vulnerabilities",
                        severity=control.severity,
                        remediation_steps=[
                            f"Address {len(related_vulns)} related vulnerabilities",
                            "Implement additional security controls",
                            "Review and update security policies"
                        ],
                        priority=1 if control_status == "FAIL" else 2
                    )
                    report["gaps"].append(asdict(gap))
            
            # Calculate compliance score
            if report["controls_tested"] > 0:
                report["compliance_score"] = (report["controls_passed"] / report["controls_tested"]) * 100
            
            # Generate recommendations
            if report["compliance_score"] < 70:
                report["recommendations"] = [
                    "Immediate remediation required for critical compliance gaps",
                    "Implement comprehensive vulnerability management program",
                    "Enhance security testing and monitoring capabilities",
                    "Review and update security policies and procedures"
                ]
            elif report["compliance_score"] < 90:
                report["recommendations"] = [
                    "Address identified compliance gaps",
                    "Strengthen security controls in failing areas",
                    "Implement continuous monitoring",
                    "Regular compliance assessments"
                ]
            else:
                report["recommendations"] = [
                    "Maintain current security posture",
                    "Continue regular assessments",
                    "Monitor for new threats and vulnerabilities",
                    "Keep security controls updated"
                ]
            
            self.logger.info(f"Compliance report generated for {framework.value}: {report['compliance_score']:.1f}% compliant")
            return report
            
        except Exception as e:
            self.logger.error(f"Failed to generate compliance report: {e}")
            raise
    
    def get_framework_requirements(self, framework: ComplianceFramework) -> List[Dict[str, Any]]:
        """Get requirements for specific framework"""
        controls = self.control_mappings.get(framework, [])
        
        return [
            {
                "control_id": control.control_id,
                "control_name": control.control_name,
                "description": control.description,
                "category": control.category,
                "severity": control.severity,
                "testing_procedures": control.testing_procedures
            }
            for control in controls
        ]
    
    def suggest_testing_procedures(self, framework: ComplianceFramework, 
                                  target_type: str) -> List[str]:
        """Suggest testing procedures for framework and target type"""
        controls = self.control_mappings.get(framework, [])
        procedures = []
        
        for control in controls:
            if target_type.lower() in control.description.lower() or \
               target_type.lower() in control.category.lower():
                procedures.extend(control.testing_procedures)
        
        # Remove duplicates while preserving order
        return list(dict.fromkeys(procedures))
    
    def calculate_compliance_score(self, framework: ComplianceFramework, 
                                  vulnerabilities: List[Dict[str, Any]]) -> float:
        """Calculate compliance score for framework"""
        controls = self.control_mappings.get(framework, [])
        if not controls:
            return 0.0
        
        passed_controls = 0
        
        for control in controls:
            # Check if any vulnerabilities relate to this control
            has_related_vulns = any(
                self._is_vulnerability_related(vuln, control)
                for vuln in vulnerabilities
            )
            
            if not has_related_vulns:
                passed_controls += 1
        
        return (passed_controls / len(controls)) * 100 if controls else 0.0
    
    def get_compliance_dashboard(self, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate compliance dashboard for all frameworks"""
        dashboard = {
            "generated_at": datetime.now().isoformat(),
            "total_vulnerabilities": len(vulnerabilities),
            "framework_scores": {},
            "overall_compliance": 0.0,
            "critical_gaps": [],
            "recommendations": []
        }
        
        total_score = 0.0
        framework_count = 0
        
        for framework in ComplianceFramework:
            try:
                score = self.calculate_compliance_score(framework, vulnerabilities)
                dashboard["framework_scores"][framework.value] = {
                    "score": score,
                    "status": "COMPLIANT" if score >= 80 else "PARTIAL" if score >= 60 else "NON_COMPLIANT"
                }
                
                total_score += score
                framework_count += 1
                
                # Identify critical gaps
                if score < 60:
                    dashboard["critical_gaps"].append({
                        "framework": framework.value,
                        "score": score,
                        "urgency": "HIGH"
                    })
                    
            except Exception as e:
                self.logger.error(f"Error calculating compliance for {framework.value}: {e}")
        
        # Calculate overall compliance
        if framework_count > 0:
            dashboard["overall_compliance"] = total_score / framework_count
        
        # Generate recommendations
        if dashboard["overall_compliance"] < 60:
            dashboard["recommendations"] = [
                "Immediate compliance remediation required",
                "Implement comprehensive security program",
                "Engage compliance experts",
                "Prioritize critical vulnerability remediation"
            ]
        elif dashboard["overall_compliance"] < 80:
            dashboard["recommendations"] = [
                "Address identified compliance gaps",
                "Strengthen security controls",
                "Implement continuous monitoring",
                "Regular compliance assessments"
            ]
        else:
            dashboard["recommendations"] = [
                "Maintain current compliance posture",
                "Continue regular assessments",
                "Monitor regulatory changes",
                "Enhance security awareness training"
            ]
        
        return dashboard


# Global compliance manager
compliance_manager = ComplianceManager()