"""
Cloud security tools for VectorHunt AI platform.
Provides interfaces for cloud security assessment and container scanning.
"""

import asyncio
import json
import tempfile
from typing import Dict, List, Any, Optional
from pathlib import Path

from ..utils.logging import get_logger


class ProwlerScanner:
    """Prowler cloud security scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("prowler_scanner")
    
    async def scan_aws(self, profile: str = "default", region: str = None, 
                      checks: str = None, output_dir: str = None) -> Dict[str, Any]:
        """Execute Prowler AWS security assessment"""
        try:
            # Build command
            cmd = ["prowler", "aws"]
            
            if profile:
                cmd.extend(["--profile", profile])
            
            if region:
                cmd.extend(["--region", region])
            
            if checks:
                cmd.extend(["--checks", checks])
            
            if output_dir:
                cmd.extend(["--output-directory", output_dir])
                Path(output_dir).mkdir(parents=True, exist_ok=True)
            
            cmd.extend(["--output-format", "json"])
            
            self.logger.info(f"Executing Prowler AWS scan: {' '.join(cmd)}")
            
            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=1800  # 30 minutes
            )
            
            # Parse results
            findings = []
            if process.returncode == 0:
                try:
                    # Prowler outputs JSONL format
                    for line in stdout.decode().strip().split('\n'):
                        if line.strip():
                            finding = json.loads(line)
                            findings.append(self._parse_prowler_finding(finding))
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse Prowler output: {e}")
            
            return {
                "success": process.returncode == 0,
                "findings": findings,
                "total_findings": len(findings),
                "output_directory": output_dir,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Prowler scan failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "findings": [],
                "total_findings": 0
            }
    
    def _parse_prowler_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Parse individual Prowler finding"""
        return {
            "check_id": finding.get("CheckID", ""),
            "check_title": finding.get("CheckTitle", ""),
            "severity": finding.get("Severity", "INFO"),
            "service_name": finding.get("ServiceName", ""),
            "resource_id": finding.get("ResourceId", ""),
            "resource_arn": finding.get("ResourceArn", ""),
            "region": finding.get("Region", ""),
            "status": finding.get("Status", ""),
            "status_extended": finding.get("StatusExtended", ""),
            "risk": finding.get("Risk", ""),
            "related_url": finding.get("RelatedUrl", ""),
            "notes": finding.get("Notes", ""),
            "compliance": finding.get("Compliance", {}),
            "categories": finding.get("Categories", []),
            "description": finding.get("Description", ""),
            "remediation": finding.get("Remediation", {})
        }


class TrivyScanner:
    """Trivy vulnerability scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("trivy_scanner")
    
    async def scan_image(self, image: str, severity: str = "HIGH,CRITICAL",
                        format_type: str = "json") -> Dict[str, Any]:
        """Scan container image for vulnerabilities"""
        try:
            cmd = [
                "trivy", "image",
                "--format", format_type,
                "--severity", severity,
                image
            ]
            
            self.logger.info(f"Executing Trivy image scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=600  # 10 minutes
            )
            
            # Parse JSON output
            vulnerabilities = []
            if process.returncode == 0:
                try:
                    trivy_output = json.loads(stdout.decode())
                    vulnerabilities = self._parse_trivy_output(trivy_output)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse Trivy output: {e}")
            
            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_vulnerabilities": len(vulnerabilities),
                "image": image,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Trivy scan failed for {image}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_vulnerabilities": 0
            }
    
    async def scan_filesystem(self, path: str, severity: str = "HIGH,CRITICAL") -> Dict[str, Any]:
        """Scan filesystem for vulnerabilities"""
        try:
            cmd = [
                "trivy", "fs",
                "--format", "json",
                "--severity", severity,
                path
            ]
            
            self.logger.info(f"Executing Trivy filesystem scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            # Parse results
            vulnerabilities = []
            if process.returncode == 0:
                try:
                    trivy_output = json.loads(stdout.decode())
                    vulnerabilities = self._parse_trivy_output(trivy_output)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse Trivy output: {e}")
            
            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_vulnerabilities": len(vulnerabilities),
                "path": path,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Trivy filesystem scan failed for {path}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_vulnerabilities": 0
            }
    
    def _parse_trivy_output(self, trivy_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse Trivy JSON output"""
        vulnerabilities = []
        
        for result in trivy_output.get("Results", []):
            target = result.get("Target", "")
            
            for vuln in result.get("Vulnerabilities", []):
                vulnerabilities.append({
                    "vulnerability_id": vuln.get("VulnerabilityID", ""),
                    "package_name": vuln.get("PkgName", ""),
                    "installed_version": vuln.get("InstalledVersion", ""),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "title": vuln.get("Title", ""),
                    "description": vuln.get("Description", ""),
                    "references": vuln.get("References", []),
                    "published_date": vuln.get("PublishedDate", ""),
                    "last_modified_date": vuln.get("LastModifiedDate", ""),
                    "cvss": vuln.get("CVSS", {}),
                    "target": target
                })
        
        return vulnerabilities


class ScoutSuiteScanner:
    """Scout Suite multi-cloud security scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("scout_suite_scanner")
    
    async def scan_aws(self, profile: str = "default", report_dir: str = None) -> Dict[str, Any]:
        """Execute Scout Suite AWS assessment"""
        try:
            cmd = ["scout", "aws"]
            
            if profile:
                cmd.extend(["--profile", profile])
            
            if report_dir:
                cmd.extend(["--report-dir", report_dir])
                Path(report_dir).mkdir(parents=True, exist_ok=True)
            
            self.logger.info(f"Executing Scout Suite AWS scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=1800  # 30 minutes
            )
            
            return {
                "success": process.returncode == 0,
                "report_directory": report_dir,
                "command": " ".join(cmd),
                "stdout": stdout.decode(),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Scout Suite scan failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }


class KubeHunterScanner:
    """Kube-hunter Kubernetes security scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("kube_hunter_scanner")
    
    async def scan_kubernetes(self, target: str = None, active: bool = False,
                             report_format: str = "json") -> Dict[str, Any]:
        """Execute kube-hunter Kubernetes scan"""
        try:
            cmd = ["kube-hunter", "--report", report_format]
            
            if target:
                cmd.extend(["--remote", target])
            else:
                cmd.append("--pod")
            
            if active:
                cmd.append("--active")
            
            self.logger.info(f"Executing kube-hunter scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            # Parse JSON output
            findings = []
            if process.returncode == 0 and report_format == "json":
                try:
                    kube_output = json.loads(stdout.decode())
                    findings = self._parse_kube_hunter_output(kube_output)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse kube-hunter output: {e}")
            
            return {
                "success": process.returncode == 0,
                "findings": findings,
                "total_findings": len(findings),
                "target": target or "pod",
                "active_mode": active,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Kube-hunter scan failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "findings": [],
                "total_findings": 0
            }
    
    def _parse_kube_hunter_output(self, kube_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse kube-hunter JSON output"""
        findings = []
        
        for vulnerability in kube_output.get("vulnerabilities", []):
            findings.append({
                "id": vulnerability.get("id", ""),
                "location": vulnerability.get("location", ""),
                "vid": vulnerability.get("vid", ""),
                "category": vulnerability.get("category", ""),
                "severity": vulnerability.get("severity", ""),
                "vulnerability": vulnerability.get("vulnerability", ""),
                "description": vulnerability.get("description", ""),
                "evidence": vulnerability.get("evidence", ""),
                "hunter": vulnerability.get("hunter", ""),
                "avd_reference": vulnerability.get("avd_reference", "")
            })
        
        return findings


class CheckovScanner:
    """Checkov infrastructure as code security scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("checkov_scanner")
    
    async def scan_directory(self, directory: str, framework: str = None,
                           output_format: str = "json") -> Dict[str, Any]:
        """Scan directory for IaC security issues"""
        try:
            cmd = [
                "checkov",
                "-d", directory,
                "--output", output_format
            ]
            
            if framework:
                cmd.extend(["--framework", framework])
            
            self.logger.info(f"Executing Checkov scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            # Parse JSON output
            findings = []
            if process.returncode == 0 and output_format == "json":
                try:
                    checkov_output = json.loads(stdout.decode())
                    findings = self._parse_checkov_output(checkov_output)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse Checkov output: {e}")
            
            return {
                "success": process.returncode == 0,
                "findings": findings,
                "total_findings": len(findings),
                "directory": directory,
                "framework": framework,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Checkov scan failed for {directory}: {e}")
            return {
                "success": False,
                "error": str(e),
                "findings": [],
                "total_findings": 0
            }
    
    def _parse_checkov_output(self, checkov_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse Checkov JSON output"""
        findings = []
        
        for result in checkov_output.get("results", {}).get("failed_checks", []):
            findings.append({
                "check_id": result.get("check_id", ""),
                "check_name": result.get("check_name", ""),
                "check_result": result.get("check_result", {}).get("result", ""),
                "code_block": result.get("code_block", []),
                "file_path": result.get("file_path", ""),
                "file_line_range": result.get("file_line_range", []),
                "resource": result.get("resource", ""),
                "evaluations": result.get("evaluations", {}),
                "check_class": result.get("check_class", ""),
                "fixed_definition": result.get("fixed_definition", ""),
                "entity_tags": result.get("entity_tags", {}),
                "caller_file_path": result.get("caller_file_path", ""),
                "caller_file_line_range": result.get("caller_file_line_range", []),
                "guideline": result.get("guideline", "")
            })
        
        return findings


class TerrascanScanner:
    """Terrascan infrastructure as code security scanner interface"""
    
    def __init__(self):
        self.logger = get_logger("terrascan_scanner")
    
    async def scan_iac(self, directory: str, scan_type: str = "all",
                      output_format: str = "json") -> Dict[str, Any]:
        """Scan infrastructure as code for security issues"""
        try:
            cmd = [
                "terrascan", "scan",
                "-t", scan_type,
                "-d", directory,
                "-o", output_format
            ]
            
            self.logger.info(f"Executing Terrascan scan: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            # Parse JSON output
            findings = []
            if output_format == "json":
                try:
                    terrascan_output = json.loads(stdout.decode())
                    findings = self._parse_terrascan_output(terrascan_output)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Failed to parse Terrascan output: {e}")
            
            return {
                "success": process.returncode == 0,
                "findings": findings,
                "total_findings": len(findings),
                "directory": directory,
                "scan_type": scan_type,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Terrascan scan failed for {directory}: {e}")
            return {
                "success": False,
                "error": str(e),
                "findings": [],
                "total_findings": 0
            }
    
    def _parse_terrascan_output(self, terrascan_output: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse Terrascan JSON output"""
        findings = []
        
        for violation in terrascan_output.get("results", {}).get("violations", []):
            findings.append({
                "rule_name": violation.get("rule_name", ""),
                "description": violation.get("description", ""),
                "rule_id": violation.get("rule_id", ""),
                "severity": violation.get("severity", ""),
                "category": violation.get("category", ""),
                "resource_name": violation.get("resource_name", ""),
                "resource_type": violation.get("resource_type", ""),
                "file": violation.get("file", ""),
                "line": violation.get("line", 0),
                "resource_config": violation.get("resource_config", {}),
                "skip_comment": violation.get("skip_comment", ""),
                "violation_details": violation.get("violation_details", {})
            })
        
        return findings


class FalcoMonitor:
    """Falco runtime security monitoring interface"""
    
    def __init__(self):
        self.logger = get_logger("falco_monitor")
    
    async def start_monitoring(self, duration: int = 300, 
                              config_file: str = None,
                              rules_file: str = None) -> Dict[str, Any]:
        """Start Falco runtime monitoring"""
        try:
            cmd = ["timeout", str(duration), "falco", "--json"]
            
            if config_file:
                cmd.extend(["--config", config_file])
            
            if rules_file:
                cmd.extend(["--rules", rules_file])
            
            self.logger.info(f"Starting Falco monitoring for {duration}s: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            # Parse JSON events
            events = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        event = json.loads(line)
                        events.append(self._parse_falco_event(event))
                    except json.JSONDecodeError:
                        continue
            
            return {
                "success": True,
                "events": events,
                "total_events": len(events),
                "duration": duration,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }
            
        except Exception as e:
            self.logger.error(f"Falco monitoring failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "events": [],
                "total_events": 0
            }
    
    def _parse_falco_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Parse individual Falco event"""
        return {
            "time": event.get("time", ""),
            "rule": event.get("rule", ""),
            "priority": event.get("priority", ""),
            "message": event.get("output", ""),
            "output_fields": event.get("output_fields", {}),
            "source": event.get("source", ""),
            "tags": event.get("tags", []),
            "hostname": event.get("hostname", "")
        }