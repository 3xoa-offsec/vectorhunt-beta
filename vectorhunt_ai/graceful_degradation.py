"""
Graceful Degradation System for VectorHunt AI - Ensure system continues operating even with partial tool failures.
Provides fallback chains and alternative approaches for critical operations.
"""

import asyncio
import socket
import requests
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass
from datetime import datetime

from .utils.logging import get_logger
from .intelligent_error_handler import error_handler, ErrorType


@dataclass
class FallbackOperation:
    """Represents a fallback operation with its requirements and success criteria"""
    name: str
    tools: List[str]
    description: str
    estimated_time: int  # seconds
    resource_requirements: Dict[str, Any]
    success_criteria: Dict[str, Any]


class GracefulDegradation:
    """Ensure system continues operating even with partial tool failures"""

    def __init__(self):
        self.logger = get_logger("graceful_degradation")
        self.fallback_chains = self._initialize_fallback_chains()
        self.critical_operations = self._initialize_critical_operations()
        self.degradation_history: List[Dict[str, Any]] = []
        self.tool_cache: Dict[str, bool] = {}  # Cache tool availability

    async def check_tool_availability(self, tool_name: str) -> bool:
        """Check if a tool is available on the system"""
        if tool_name in self.tool_cache:
            return self.tool_cache[tool_name]

        try:
            # Check if tool is available using 'which' command
            process = await asyncio.create_subprocess_exec(
                "which", tool_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await process.wait()

            available = process.returncode == 0
            self.tool_cache[tool_name] = available

            if available:
                self.logger.debug(f"Tool '{tool_name}' is available")
            else:
                self.logger.warning(f"Tool '{tool_name}' is not available")

            return available

        except Exception as e:
            self.logger.error(f"Error checking availability of tool '{tool_name}': {e}")
            self.tool_cache[tool_name] = False
            return False

    async def get_tool_path(self, tool_name: str) -> Optional[str]:
        """Get the full path of a tool"""
        try:
            process = await asyncio.create_subprocess_exec(
                "which", tool_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                path = stdout.decode().strip()
                self.logger.debug(f"Tool '{tool_name}' found at: {path}")
                return path
            else:
                # For Go tools, also check common Go bin directories
                go_paths = ["~/go/bin", "$HOME/go/bin", "/usr/local/go/bin"]
                for go_path in go_paths:
                    expanded_path = go_path.replace("~", "/root").replace("$HOME", "/root")
                    full_path = f"{expanded_path}/{tool_name}"
                    if await self._check_file_exists(full_path):
                        self.logger.debug(f"Go tool '{tool_name}' found at: {full_path}")
                        return full_path

                self.logger.warning(f"Tool '{tool_name}' not found in PATH or Go directories")
                return None

        except Exception as e:
            self.logger.error(f"Error getting path for tool '{tool_name}': {e}")
            return None

    async def _check_file_exists(self, file_path: str) -> bool:
        """Check if a file exists"""
        try:
            process = await asyncio.create_subprocess_exec(
                "test", "-f", file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await process.wait()
            return process.returncode == 0
        except:
            return False

    async def get_available_tools(self, tool_list: List[str]) -> List[str]:
        """Get list of available tools from a given list"""
        available_tools = []
        for tool in tool_list:
            if await self.check_tool_availability(tool):
                available_tools.append(tool)
        return available_tools

    async def select_best_available_tool(self, operation: str) -> Optional[str]:
        """Select the best available tool for an operation"""
        if operation not in self.fallback_chains:
            self.logger.warning(f"No fallback chain defined for operation: {operation}")
            return None

        chains = self.fallback_chains[operation]

        # Try each chain in order
        for chain in chains:
            available_tools = await self.get_available_tools(chain)
            if available_tools:
                # Return the first available tool from the chain
                selected_tool = available_tools[0]
                self.logger.info(f"Selected tool '{selected_tool}' for operation '{operation}'")
                return selected_tool

        self.logger.warning(f"No available tools found for operation: {operation}")
        return None

    def _initialize_fallback_chains(self) -> Dict[str, List[List[str]]]:
        """Initialize fallback chains for different operations"""
        return {
            "port_scanning": [
                ["nmap", "masscan", "rustscan"],  # Full featured scanners
                ["nmap"],  # Single tool fallback
                ["basic_port_check"]  # Basic fallback
            ],
            "directory_discovery": [
                ["gobuster", "dirsearch", "feroxbuster"],
                ["gobuster", "dirb"],
                ["basic_directory_check"]
            ],
            "vulnerability_scanning": [
                ["nuclei", "nikto", "nessus"],
                ["nuclei", "nikto"],
                ["basic_security_check"]
            ],
            "subdomain_enumeration": [
                ["amass", "subfinder", "sublist3r"],
                ["amass", "subfinder"],
                ["basic_dns_check"]
            ],
            "web_crawling": [
                ["katana", "gau", "hakrawler"],
                ["katana", "gau"],
                ["basic_web_crawl"]
            ],
            "dns_enumeration": [
                ["dnsenum", "fierce", "dnsrecon"],
                ["dnsenum", "fierce"],
                ["basic_dns_lookup"]
            ]
        }

    def _initialize_critical_operations(self) -> Set[str]:
        """Initialize set of critical operations that must have fallbacks"""
        return {
            "target_discovery",
            "vulnerability_assessment",
            "port_scanning",
            "service_identification",
            "basic_connectivity_check"
        }

    async def create_fallback_chain(self, operation: str, failed_tools: List[str] = None) -> List[str]:
        """Create a fallback chain for an operation, using only available tools"""
        if operation not in self.fallback_chains:
            self.logger.warning(f"No fallback chain defined for operation: {operation}")
            return []

        chains = self.fallback_chains[operation]
        failed_tools = failed_tools or []

        # Find the first chain that has available tools (excluding failed ones)
        for chain in chains:
            # Filter out failed tools
            candidate_tools = [tool for tool in chain if tool not in failed_tools]

            if candidate_tools:
                # Check which of these tools are actually available
                available_tools = await self.get_available_tools(candidate_tools)
                if available_tools:
                    self.logger.info(f"Selected available tools for {operation}: {available_tools}")
                    return available_tools

        # If no chain works, try basic fallback with availability check
        basic_chain = chains[-1] if chains else []
        if basic_chain:
            available_basic = await self.get_available_tools(basic_chain)
            if available_basic:
                self.logger.warning(f"Using basic fallback for {operation}: {available_basic}")
                return available_basic

        self.logger.error(f"No available tools found for operation: {operation}")
        return []

    async def install_missing_tool(self, tool_name: str) -> bool:
        """Attempt to install a missing tool"""
        try:
            self.logger.info(f"Attempting to install missing tool: {tool_name}")

            # Define installation commands for common tools
            install_commands = {
                "nuclei": ["go", "install", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
                "gobuster": ["go", "install", "github.com/OJ/gobuster/v3@latest"],
                "subfinder": ["go", "install", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"],
                "amass": ["go", "install", "github.com/owasp-amass/amass/v3/...@master"],
                "ffuf": ["go", "install", "github.com/ffuf/ffuf@latest"],
                "dirsearch": ["pip3", "install", "dirsearch"],
                "nikto": ["apt-get", "update", "&&", "apt-get", "install", "-y", "nikto"],
                "nmap": ["apt-get", "update", "&&", "apt-get", "install", "-y", "nmap"],
                "masscan": ["apt-get", "update", "&&", "apt-get", "install", "-y", "masscan"],
                "rustscan": ["apt-get", "update", "&&", "apt-get", "install", "-y", "rustscan"],
                "hydra": ["apt-get", "update", "&&", "apt-get", "install", "-y", "hydra"],
                "john": ["apt-get", "update", "&&", "apt-get", "install", "-y", "john"],
                "hashcat": ["apt-get", "update", "&&", "apt-get", "install", "-y", "hashcat"],
                "smbmap": ["apt-get", "update", "&&", "apt-get", "install", "-y", "smbmap"],
                "enum4linux": ["apt-get", "update", "&&", "apt-get", "install", "-y", "enum4linux"],
                "wpscan": ["gem", "install", "wpscan"],
                "sqlmap": ["apt-get", "update", "&&", "apt-get", "install", "-y", "sqlmap"],
                "dirb": ["apt-get", "update", "&&", "apt-get", "install", "-y", "dirb"],
                "netexec": ["pip3", "install", "poetry", "&&", "git", "clone", "https://github.com/Pennyw0rth/NetExec", "&&", "cd", "NetExec", "&&", "poetry", "install"],
            }

            if tool_name not in install_commands:
                self.logger.warning(f"No installation command defined for tool: {tool_name}")
                return False

            cmd = install_commands[tool_name]

            # Execute installation
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=300  # 5 minutes timeout for installation
            )

            if process.returncode == 0:
                self.logger.info(f"Successfully installed tool: {tool_name}")
                # Clear cache for this tool
                if tool_name in self.tool_cache:
                    del self.tool_cache[tool_name]
                return True
            else:
                self.logger.error(f"Failed to install tool {tool_name}: {stderr.decode()}")
                return False

        except Exception as e:
            self.logger.error(f"Error installing tool {tool_name}: {e}")
            return False

    async def ensure_tool_available(self, tool_name: str) -> bool:
        """Ensure a tool is available, installing it if necessary"""
        if await self.check_tool_availability(tool_name):
            return True

        self.logger.info(f"Tool {tool_name} not available, attempting installation...")
        if await self.install_missing_tool(tool_name):
            # Check again after installation
            return await self.check_tool_availability(tool_name)

        return False

    def handle_partial_failure(self, operation: str, partial_results: Dict[str, Any],
                              failed_components: List[str] = None) -> Dict[str, Any]:
        """Handle partial failure by combining results and applying fallbacks"""
        failed_components = failed_components or []

        degradation_record = {
            "operation": operation,
            "timestamp": datetime.now(),
            "partial_results": partial_results,
            "failed_components": failed_components,
            "fallback_applied": False,
            "recovery_success": False
        }

        try:
            # Assess what we can recover
            recovery_plan = self._assess_recovery_potential(operation, partial_results, failed_components)

            if recovery_plan["can_recover"]:
                # Apply recovery strategies
                recovered_results = self._apply_recovery_strategies(operation, partial_results, recovery_plan)

                degradation_record.update({
                    "fallback_applied": True,
                    "recovery_success": True,
                    "recovered_data": recovered_results
                })

                self.logger.info(f"Successfully recovered partial failure for {operation}")
                return recovered_results
            else:
                # Apply minimal viable fallback
                minimal_results = self._apply_minimal_fallback(operation, partial_results)

                degradation_record.update({
                    "minimal_fallback": True,
                    "minimal_results": minimal_results
                })

                self.logger.warning(f"Applied minimal fallback for {operation}")
                return minimal_results

        finally:
            self.degradation_history.append(degradation_record)

    def _assess_recovery_potential(self, operation: str, partial_results: Dict[str, Any],
                                  failed_components: List[str]) -> Dict[str, Any]:
        """Assess how much of the operation can be recovered"""
        recovery_potential = {
            "can_recover": False,
            "recovery_percentage": 0.0,
            "strategies": [],
            "estimated_time": 0
        }

        # Operation-specific recovery assessment
        if operation == "port_scanning":
            recovery_potential = self._assess_port_scan_recovery(partial_results, failed_components)
        elif operation == "vulnerability_scanning":
            recovery_potential = self._assess_vuln_scan_recovery(partial_results, failed_components)
        elif operation == "web_crawling":
            recovery_potential = self._assess_web_crawl_recovery(partial_results, failed_components)
        else:
            # Generic assessment
            if len(partial_results.get("successful_scans", [])) > 0:
                recovery_potential["can_recover"] = True
                recovery_potential["recovery_percentage"] = 0.6
                recovery_potential["strategies"] = ["combine_results", "supplement_with_basic_checks"]

        return recovery_potential

    def _assess_port_scan_recovery(self, partial_results: Dict[str, Any], failed_components: List[str]) -> Dict[str, Any]:
        """Assess recovery potential for port scanning operations"""
        successful_scans = partial_results.get("successful_scans", [])
        total_expected_ports = partial_results.get("total_expected_ports", 1000)

        if successful_scans:
            scanned_ports = sum(len(scan.get("ports", [])) for scan in successful_scans)
            coverage = min(scanned_ports / total_expected_ports, 1.0)

            return {
                "can_recover": coverage > 0.3,  # Can recover if we have 30% coverage
                "recovery_percentage": coverage,
                "strategies": ["combine_scan_results", "fill_gaps_with_basic_check"],
                "estimated_time": 30
            }

        return {
            "can_recover": True,
            "recovery_percentage": 0.1,
            "strategies": ["basic_port_check"],
            "estimated_time": 10
        }

    def _assess_vuln_scan_recovery(self, partial_results: Dict[str, Any], failed_components: List[str]) -> Dict[str, Any]:
        """Assess recovery potential for vulnerability scanning"""
        found_vulns = partial_results.get("vulnerabilities", [])
        scanned_endpoints = partial_results.get("scanned_endpoints", 0)

        if scanned_endpoints > 0:
            coverage = min(scanned_endpoints / 100, 1.0)  # Assume 100 endpoints as baseline

            return {
                "can_recover": True,
                "recovery_percentage": coverage,
                "strategies": ["combine_vulnerability_data", "supplement_with_basic_checks"],
                "estimated_time": 45
            }

        return {
            "can_recover": True,
            "recovery_percentage": 0.2,
            "strategies": ["basic_security_check"],
            "estimated_time": 20
        }

    def _assess_web_crawl_recovery(self, partial_results: Dict[str, Any], failed_components: List[str]) -> Dict[str, Any]:
        """Assess recovery potential for web crawling operations"""
        discovered_urls = partial_results.get("urls", [])
        crawl_depth = partial_results.get("max_depth", 3)

        if discovered_urls:
            url_count = len(discovered_urls)
            coverage = min(url_count / 50, 1.0)  # Assume 50 URLs as good coverage

            return {
                "can_recover": coverage > 0.2,
                "recovery_percentage": coverage,
                "strategies": ["combine_crawl_results", "extend_with_basic_discovery"],
                "estimated_time": 25
            }

        return {
            "can_recover": True,
            "recovery_percentage": 0.1,
            "strategies": ["basic_web_discovery"],
            "estimated_time": 15
        }

    def _apply_recovery_strategies(self, operation: str, partial_results: Dict[str, Any],
                                  recovery_plan: Dict[str, Any]) -> Dict[str, Any]:
        """Apply recovery strategies to improve partial results"""
        strategies = recovery_plan.get("strategies", [])

        recovered_results = partial_results.copy()

        for strategy in strategies:
            if strategy == "combine_scan_results":
                recovered_results = self._combine_scan_results(recovered_results)
            elif strategy == "fill_gaps_with_basic_check":
                recovered_results = self._fill_gaps_with_basic_check(recovered_results)
            elif strategy == "combine_vulnerability_data":
                recovered_results = self._combine_vulnerability_data(recovered_results)
            elif strategy == "supplement_with_basic_checks":
                recovered_results = self._supplement_with_basic_checks(recovered_results)
            elif strategy == "combine_crawl_results":
                recovered_results = self._combine_crawl_results(recovered_results)
            elif strategy == "basic_port_check":
                recovered_results["basic_ports"] = self._basic_port_check(
                    recovered_results.get("target", "")
                )
            elif strategy == "basic_security_check":
                recovered_results["basic_security"] = self._basic_security_check(
                    recovered_results.get("target", "")
                )

        return recovered_results

    def _apply_minimal_fallback(self, operation: str, partial_results: Dict[str, Any]) -> Dict[str, Any]:
        """Apply minimal fallback when recovery is not possible"""
        fallback_results = {
            "operation": operation,
            "fallback_applied": True,
            "minimal_mode": True,
            "timestamp": datetime.now()
        }

        # Apply operation-specific minimal fallbacks
        if operation == "port_scanning":
            target = partial_results.get("target", "")
            fallback_results["open_ports"] = self._basic_port_check(target)
        elif operation == "vulnerability_scanning":
            target = partial_results.get("target", "")
            fallback_results["basic_findings"] = self._basic_security_check(target)
        elif operation == "directory_discovery":
            target = partial_results.get("target", "")
            fallback_results["basic_directories"] = self._basic_directory_check(target)

        return fallback_results

    def _combine_scan_results(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Combine results from multiple scanning tools"""
        combined = results.copy()
        all_ports = set()

        for scan_result in results.get("successful_scans", []):
            ports = scan_result.get("ports", [])
            all_ports.update(ports)

        combined["combined_ports"] = sorted(list(all_ports))
        combined["total_unique_ports"] = len(all_ports)

        return combined

    def _combine_vulnerability_data(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Combine vulnerability data from multiple sources"""
        combined = results.copy()
        all_vulns = []

        for scan_result in results.get("scan_results", []):
            vulns = scan_result.get("vulnerabilities", [])
            all_vulns.extend(vulns)

        # Remove duplicates based on CVE ID or title
        unique_vulns = []
        seen = set()
        for vuln in all_vulns:
            identifier = vuln.get("cve_id") or vuln.get("title", "").lower()
            if identifier not in seen:
                unique_vulns.append(vuln)
                seen.add(identifier)

        combined["combined_vulnerabilities"] = unique_vulns
        combined["total_unique_vulnerabilities"] = len(unique_vulns)

        return combined

    def _combine_crawl_results(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Combine web crawling results from multiple tools"""
        combined = results.copy()
        all_urls = set()

        for crawl_result in results.get("crawl_results", []):
            urls = crawl_result.get("urls", [])
            all_urls.update(urls)

        combined["combined_urls"] = sorted(list(all_urls))
        combined["total_unique_urls"] = len(all_urls)

        return combined

    def _fill_gaps_with_basic_check(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Fill gaps in results with basic checks"""
        enhanced = results.copy()

        # Add basic connectivity check if missing
        if "connectivity_check" not in enhanced:
            target = results.get("target", "")
            enhanced["connectivity_check"] = self._basic_connectivity_check(target)

        return enhanced

    def _supplement_with_basic_checks(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Supplement results with basic security checks"""
        enhanced = results.copy()

        target = results.get("target", "")
        if target:
            enhanced["basic_security_headers"] = self._basic_security_check(target)

        return enhanced

    def _basic_port_check(self, target: str) -> List[int]:
        """Basic port check for common ports"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 3389]
        open_ports = []

        try:
            # Extract hostname if URL
            if target.startswith(('http://', 'https://')):
                from urllib.parse import urlparse
                hostname = urlparse(target).hostname
            else:
                hostname = target

            if not hostname:
                return open_ports

            # Quick port check with timeout
            import socket
            socket.setdefaulttimeout(2)

            for port in common_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    result = sock.connect_ex((hostname, port))
                    if result == 0:
                        open_ports.append(port)
                    sock.close()
                except:
                    continue

        except Exception as e:
            self.logger.debug(f"Basic port check failed for {target}: {e}")

        return open_ports

    def _basic_directory_check(self, target: str) -> List[str]:
        """Basic directory check for common paths"""
        common_dirs = ["/admin", "/login", "/dashboard", "/api", "/admin.php", "/login.php"]
        found_dirs = []

        try:
            import requests
            session = requests.Session()
            session.timeout = 5

            for dir_path in common_dirs:
                try:
                    url = f"{target.rstrip('/')}{dir_path}"
                    response = session.head(url, allow_redirects=True)
                    if response.status_code in [200, 301, 302, 403]:
                        found_dirs.append(dir_path)
                except:
                    continue

        except Exception as e:
            self.logger.debug(f"Basic directory check failed for {target}: {e}")

        return found_dirs

    def _basic_security_check(self, target: str) -> List[Dict[str, Any]]:
        """Basic security headers check"""
        findings = []

        try:
            import requests
            response = requests.get(target, timeout=10, verify=False)

            # Check for missing security headers
            security_headers = {
                "X-Frame-Options": "Missing X-Frame-Options header",
                "X-Content-Type-Options": "Missing X-Content-Type-Options header",
                "Content-Security-Policy": "Missing Content-Security-Policy header",
                "Strict-Transport-Security": "Missing Strict-Transport-Security header"
            }

            for header, message in security_headers.items():
                if header not in response.headers:
                    findings.append({
                        "type": "missing_security_header",
                        "header": header,
                        "message": message,
                        "severity": "medium"
                    })

            # Check for insecure configurations
            if response.status_code == 200:
                # Check for directory listing
                if "Index of" in response.text:
                    findings.append({
                        "type": "directory_listing_enabled",
                        "message": "Directory listing appears to be enabled",
                        "severity": "medium"
                    })

        except Exception as e:
            self.logger.debug(f"Basic security check failed for {target}: {e}")

        return findings

    def _basic_connectivity_check(self, target: str) -> Dict[str, Any]:
        """Basic connectivity check"""
        result = {
            "reachable": False,
            "response_time": None,
            "status_code": None
        }

        try:
            import requests
            import time

            start_time = time.time()
            response = requests.get(target, timeout=10, verify=False, allow_redirects=True)
            end_time = time.time()

            result.update({
                "reachable": True,
                "response_time": round((end_time - start_time) * 1000, 2),  # ms
                "status_code": response.status_code
            })

        except requests.exceptions.RequestException as e:
            result["error"] = str(e)

        return result

    def _get_manual_recommendations(self, operation: str, failed_components: List[str]) -> List[str]:
        """Get manual recommendations when automatic recovery fails"""
        recommendations = []

        if operation == "port_scanning":
            recommendations.extend([
                "Manually verify firewall rules",
                "Check if target is behind a load balancer",
                "Consider using alternative scanning techniques",
                "Review network segmentation policies"
            ])

        elif operation == "vulnerability_scanning":
            recommendations.extend([
                "Manually review application source code",
                "Check for recent security patches",
                "Review third-party component versions",
                "Consider manual penetration testing"
            ])

        elif operation == "web_crawling":
            recommendations.extend([
                "Manually explore the application interface",
                "Check for JavaScript-rendered content",
                "Review API documentation",
                "Use browser developer tools for discovery"
            ])

        else:
            recommendations.append("Consider manual investigation of the target")
            recommendations.append("Review system and network configurations")
            recommendations.append("Consult with security experts for complex scenarios")

        return recommendations

    def get_degradation_statistics(self) -> Dict[str, Any]:
        """Get statistics about graceful degradation events"""
        if not self.degradation_history:
            return {"total_degradations": 0}

        total_events = len(self.degradation_history)
        successful_recoveries = len([d for d in self.degradation_history if d.get("recovery_success")])
        fallback_applications = len([d for d in self.degradation_history if d.get("fallback_applied")])

        operation_counts = {}
        for event in self.degradation_history:
            op = event.get("operation", "unknown")
            operation_counts[op] = operation_counts.get(op, 0) + 1

        return {
            "total_degradations": total_events,
            "successful_recoveries": successful_recoveries,
            "fallback_applications": fallback_applications,
            "recovery_rate": successful_recoveries / total_events if total_events > 0 else 0,
            "operations_affected": operation_counts,
            "most_affected_operation": max(operation_counts.items(), key=lambda x: x[1]) if operation_counts else None
        }


# Global graceful degradation instance
graceful_degradation = GracefulDegradation()