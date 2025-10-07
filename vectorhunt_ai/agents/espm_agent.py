"""
External Security Posture Management Agent for VectorHunt AI.
Handles comprehensive external attack surface assessment and management.
"""

import asyncio
import socket
import uuid
from typing import Dict, List, Any, Optional
from datetime import datetime
from dataclasses import dataclass

from .base_agent import BaseAgent, AgentTask, AgentCapability, AgentStatus
from ..tools.core_tools import NmapScanner, SecurityTrailsScanner, LeakIXScanner, ShodanScanner, GobusterScanner, AmassScanner, SubfinderScanner
from ..tools.web_app_tools import NucleiScanner, HTTPxScanner
from ..tools.http_tools import HTTPAnalyzer
from ..ai_vulnerability_detector import AIVulnerabilityDetector
from ..utils.validators import InputValidator
from ..database import database_manager
from ..knowledge_base import knowledge_base


@dataclass
class AssetDiscovery:
    """Asset discovery results."""
    subdomains: List[str]
    ip_addresses: List[str]
    discovered_at: str
    discovery_method: str


@dataclass
class PortScanResult:
    """Port scan results."""
    target: str
    open_ports: List[int]
    services: Dict[int, Dict]
    scanned_at: str


@dataclass
class VulnerabilityFinding:
    """Vulnerability finding."""
    asset: str
    vulnerability: str
    severity: str
    description: str
    found_at: str


class ESPMAgent(BaseAgent):
    """
    External Security Posture Management Agent.
    Discovers and assesses the external attack surface of targets.
    """

    def __init__(self, agent_id: str = None):
        super().__init__(agent_id, "ESPMAgent")
        self.capabilities = [
            AgentCapability.RECONNAISSANCE,
            AgentCapability.VULNERABILITY_SCANNING,
            AgentCapability.ANALYSIS,
            AgentCapability.REPORTING,
            AgentCapability.THREAT_INTELLIGENCE
        ]

        # Initialize tools
        self.amass_scanner = AmassScanner()
        self.subfinder_scanner = SubfinderScanner()
        self.securitytrails_scanner = SecurityTrailsScanner()
        self.leakix_scanner = LeakIXScanner()
        self.shodan_scanner = ShodanScanner()
        self.gobuster_scanner = GobusterScanner()
        self.nmap_scanner = NmapScanner()
        self.nuclei_scanner = NucleiScanner()
        self.http_analyzer = HTTPAnalyzer()
        self.httpx_scanner = HTTPxScanner()
        self.ai_detector = AIVulnerabilityDetector()

        # ESPM-specific attributes
        self.discovered_assets: Dict[str, AssetDiscovery] = {}
        self.port_scan_results: Dict[str, PortScanResult] = {}
        self.vulnerability_findings: List[VulnerabilityFinding] = []
        self.misconfiguration_findings: List[Dict] = []

        # Configuration
        self.max_concurrent_scans = 5
        self.scan_timeout = 1800  # 30 minutes

        self.logger.info("ESPMAgent initialized with comprehensive external assessment capabilities")

    def get_capabilities(self) -> List[AgentCapability]:
        """Return ESPM capabilities."""
        return self.capabilities

    async def execute_task(self, task: AgentTask) -> Dict[str, Any]:
        """Execute ESPM task."""
        task_type = task.parameters.get('type', 'comprehensive_espm')

        task_handlers = {
            'comprehensive_espm': self._execute_comprehensive_espm,
            'asset_discovery': self._execute_asset_discovery,
            'port_scanning': self._execute_port_scanning,
            'vulnerability_assessment': self._execute_vulnerability_assessment,
            'misconfiguration_check': self._execute_misconfiguration_check,
            'espm_report_generation': self._execute_espm_report_generation,
            'attack_surface_analysis': self._execute_attack_surface_analysis,
        }

        handler = task_handlers.get(task_type)
        if not handler:
            raise ValueError(f"Unknown ESPM task type: {task_type}")

        return await handler(task)

    async def _execute_comprehensive_espm(self, task: AgentTask) -> Dict[str, Any]:
        """Execute comprehensive ESPM assessment."""
        target = task.parameters.get('target')

        if not target:
            raise ValueError("Target is required for ESPM assessment")

        if not InputValidator.validate_domain(target):
            raise ValueError(f"Invalid domain target: {target}")

        self.logger.info(f"Starting comprehensive ESPM assessment for {target}")

        results = {
            'target': target,
            'assessment_id': task.id,
            'start_time': datetime.utcnow().isoformat(),
            'phases': {},
            'summary': {}
        }

        try:
            # Phase 1: Asset Discovery
            self.logger.info("Phase 1: Asset Discovery")
            asset_results = await self._execute_asset_discovery(task)
            results['phases']['asset_discovery'] = asset_results

            # Phase 1.5: Subdomain Probing with HTTPx
            self.logger.info("Phase 1.5: Subdomain Probing with HTTPx")
            discovered_subdomains = asset_results.get('discovered_assets', {}).get('subdomains', [])
            if discovered_subdomains:
                probing_results = await self._execute_subdomain_probing(
                    AgentTask(id=str(uuid.uuid4()), name="subdomain_probing", description="HTTPx subdomain probing",
                             parameters={'subdomains': discovered_subdomains, 'target': target})
                )
                results['phases']['subdomain_probing'] = probing_results
                # Update asset discovery with alive subdomains
                alive_subdomains = probing_results.get('alive_subdomains', [])
                if alive_subdomains:
                    asset_results['discovered_assets']['alive_subdomains'] = alive_subdomains
                    asset_results['discovered_assets']['alive_count'] = len(alive_subdomains)

            # Phase 2: Port Scanning
            self.logger.info("Phase 2: Port Scanning")
            discovered_assets = asset_results.get('discovered_assets', {})
            all_targets = [target] + discovered_assets.get('subdomains', [])

            port_results = await self._execute_port_scanning(
                AgentTask(id=str(uuid.uuid4()), name="port_scan", description="Port scanning phase",
                         parameters={'targets': all_targets, 'profile': 'comprehensive'})
            )
            results['phases']['port_scanning'] = port_results

            # Phase 3: Vulnerability Assessment
            self.logger.info("Phase 3: Vulnerability Assessment")
            vuln_results = await self._execute_vulnerability_assessment(
                AgentTask(id=str(uuid.uuid4()), name="vuln_scan", description="Vulnerability scanning phase",
                         parameters={'targets': all_targets})
            )
            results['phases']['vulnerability_assessment'] = vuln_results

            # Phase 3.5: Leak Identification
            self.logger.info("Phase 3.5: Leak Identification")
            leak_results = await self._execute_leak_identification(
                AgentTask(id=str(uuid.uuid4()), name="leak_scan", description="Leak identification phase",
                         parameters={'target': target, 'subdomains': discovered_assets.get('subdomains', [])})
            )
            results['phases']['leak_identification'] = leak_results

            # Phase 4: Misconfiguration Check
            self.logger.info("Phase 4: Misconfiguration Check")
            misconfig_results = await self._execute_misconfiguration_check(
                AgentTask(id=str(uuid.uuid4()), name="misconfig_check", description="Misconfiguration checking phase",
                         parameters={'targets': all_targets})
            )
            results['phases']['misconfiguration_check'] = misconfig_results

            # Phase 4.5: Security Header Scanning
            self.logger.info("Phase 4.5: Security Header Scanning")
            header_results = await self._execute_security_header_scan(
                AgentTask(id=str(uuid.uuid4()), name="header_scan", description="Security header scanning phase",
                         parameters={'targets': all_targets})
            )
            results['phases']['security_header_scan'] = header_results

            # Phase 5: Domain Scoring
            self.logger.info("Phase 5: Domain Scoring")
            scoring_results = await self._execute_domain_scoring(
                AgentTask(id=str(uuid.uuid4()), name="domain_scoring", description="Domain risk scoring",
                         parameters={'assessment_data': results})
            )
            results['phases']['domain_scoring'] = scoring_results

            # Phase 6: Directory Bruteforcing with AI Analysis
            self.logger.info("Phase 6: Directory Bruteforcing with AI Analysis")
            dirb_results = await self._execute_directory_bruteforcing(
                AgentTask(id=str(uuid.uuid4()), name="dir_bruteforce", description="Directory bruteforcing with AI analysis",
                         parameters={'targets': all_targets[:5]})  # Limit to first 5 targets
            )
            results['phases']['directory_bruteforcing'] = dirb_results

            # Phase 7: Attack Surface Analysis
            self.logger.info("Phase 7: Attack Surface Analysis")
            analysis_results = await self._execute_attack_surface_analysis(
                AgentTask(id=str(uuid.uuid4()), name="surface_analysis", description="Attack surface analysis",
                         parameters={'assessment_data': results})
            )
            results['phases']['attack_surface_analysis'] = analysis_results

            # Generate comprehensive report
            report_results = await self._execute_espm_report_generation(
                AgentTask(id=str(uuid.uuid4()), name="report_gen", description="Report generation",
                         parameters={'assessment_results': results})
            )
            results['report'] = report_results

            results['end_time'] = datetime.utcnow().isoformat()
            results['summary'] = self._generate_espm_summary(results)

            # Store results in knowledge base
            await self._store_espm_findings(results)

            self.logger.info(f"Comprehensive ESPM assessment completed for {target}")

        except Exception as e:
            self.logger.error(f"ESPM assessment failed: {e}")
            results['error'] = str(e)
            results['end_time'] = datetime.utcnow().isoformat()

        return results

    async def _execute_asset_discovery(self, task: AgentTask) -> Dict[str, Any]:
        """Execute asset discovery."""
        target = task.parameters.get('target')

        if not target:
            raise ValueError("Target is required for asset discovery")

        self.logger.info(f"Discovering assets for {target}")

        results = {
            'target': target,
            'discovered_assets': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Run multiple discovery methods concurrently
        discovery_tasks = []

        # Amass discovery
        if hasattr(self, 'amass_scanner'):
            discovery_tasks.append(self._run_amass_discovery(target))

        # Subfinder discovery
        if hasattr(self, 'subfinder_scanner'):
            discovery_tasks.append(self._run_subfinder_discovery(target))

        # SecurityTrails discovery
        if hasattr(self, 'securitytrails_scanner'):
            discovery_tasks.append(self._run_securitytrails_discovery(target))

        # LeakIX discovery (for leaked subdomains)
        if hasattr(self, 'leakix_scanner'):
            discovery_tasks.append(self._run_leakix_discovery(target))

        # Execute discoveries
        discovery_results = await asyncio.gather(*discovery_tasks, return_exceptions=True)

        # Process results
        all_subdomains = []
        all_ips = set()

        for result in discovery_results:
            if isinstance(result, dict) and result.get('success'):
                all_subdomains.extend(result.get('subdomains', []))
                all_ips.update(result.get('ips', []))

        # Remove duplicates and validate
        unique_subdomains = list(set(all_subdomains))
        valid_subdomains = [sub for sub in unique_subdomains if InputValidator.validate_domain(sub)]

        # Resolve IPs for valid subdomains
        resolved_ips = set()
        for subdomain in valid_subdomains:
            try:
                ip = socket.gethostbyname(subdomain)
                resolved_ips.add(ip)
            except socket.gaierror:
                continue

        results['discovered_assets'] = {
            'subdomains': valid_subdomains,
            'ip_addresses': list(resolved_ips),
            'total_subdomains': len(valid_subdomains),
            'total_ips': len(resolved_ips)
        }

        results['end_time'] = datetime.utcnow().isoformat()

        # Store in agent state
        self.discovered_assets[target] = AssetDiscovery(
            subdomains=valid_subdomains,
            ip_addresses=list(resolved_ips),
            discovered_at=datetime.utcnow().isoformat(),
            discovery_method='multi_tool'
        )

        return results

    async def _execute_subdomain_probing(self, task: AgentTask) -> Dict[str, Any]:
        """Execute subdomain probing with httpx after discovery."""
        subdomains = task.parameters.get('subdomains', [])
        target = task.parameters.get('target', '')

        if not subdomains:
            return {"success": True, "message": "No subdomains to probe", "alive_subdomains": []}

        self.logger.info(f"Probing {len(subdomains)} subdomains for {target}")

        # Convert subdomains to URLs for httpx
        urls_to_probe = []
        for subdomain in subdomains:
            if not subdomain.startswith(('http://', 'https://')):
                urls_to_probe.extend([f"http://{subdomain}", f"https://{subdomain}"])
            else:
                urls_to_probe.append(subdomain)

        try:
            # Use httpx to probe subdomains
            httpx_result = await self.httpx_scanner.scan(urls_to_probe)

            if httpx_result.get("success"):
                alive_subdomains = []
                for entry in httpx_result.get("report", []):
                    if entry.get("status_code") and entry.get("status_code") < 400:
                        alive_subdomains.append({
                            "url": entry.get("url", ""),
                            "status_code": entry.get("status_code"),
                            "title": entry.get("title", ""),
                            "content_length": entry.get("content_length", 0),
                            "technologies": entry.get("technologies", [])
                        })

                self.logger.info(f"Found {len(alive_subdomains)} alive subdomains")
                return {
                    "success": True,
                    "total_probed": len(urls_to_probe),
                    "alive_subdomains": alive_subdomains,
                    "alive_count": len(alive_subdomains)
                }
            else:
                return {"success": False, "error": httpx_result.get("error", "HTTPx scan failed")}

        except Exception as e:
            self.logger.error(f"Subdomain probing failed: {e}")
            return {"success": False, "error": str(e)}

    async def _run_amass_discovery(self, target: str) -> Dict[str, Any]:
        """Run Amass subdomain discovery."""
        try:
            result = await self.amass_scanner.scan(target, timeout=600)
            if result.get('success'):
                return {
                    'success': True,
                    'subdomains': result.get('subdomains', []),
                    'ips': [],
                    'method': 'amass'
                }
            return {'success': False, 'error': 'Amass scan failed'}
        except Exception as e:
            return {'success': False, 'error': str(e)}

    async def _run_subfinder_discovery(self, target: str) -> Dict[str, Any]:
        """Run Subfinder subdomain discovery."""
        try:
            result = await self.subfinder_scanner.scan(target, timeout=600)
            if result.get('success'):
                return {
                    'success': True,
                    'subdomains': result.get('subdomains', []),
                    'ips': [],
                    'method': 'subfinder'
                }
            return {'success': False, 'error': 'Subfinder scan failed'}
        except Exception as e:
            return {'success': False, 'error': str(e)}

    async def _run_securitytrails_discovery(self, target: str) -> Dict[str, Any]:
        """Run SecurityTrails subdomain discovery."""
        try:
            result = await self.securitytrails_scanner.scan(target, timeout=30)
            if result.get('success'):
                return {
                    'success': True,
                    'subdomains': result.get('subdomains', []),
                    'ips': [],
                    'method': 'securitytrails'
                }
            return {'success': False, 'error': result.get('error', 'SecurityTrails scan failed')}
        except Exception as e:
            return {'success': False, 'error': str(e)}

    async def _run_leakix_discovery(self, target: str) -> Dict[str, Any]:
        """Run LeakIX leak discovery for subdomains."""
        try:
            result = await self.leakix_scanner.scan(domain=target, timeout=30)
            if result.get('success'):
                # Extract subdomains from leaks
                subdomains = []
                for leak in result.get('leaks', []):
                    host = leak.get('host', '')
                    if host and host.endswith(f'.{target}'):
                        subdomains.append(host)
                return {
                    'success': True,
                    'subdomains': list(set(subdomains)),  # Remove duplicates
                    'ips': [],
                    'method': 'leakix'
                }
            return {'success': False, 'error': result.get('error', 'LeakIX scan failed')}
        except Exception as e:
            return {'success': False, 'error': str(e)}

    async def _execute_port_scanning(self, task: AgentTask) -> Dict[str, Any]:
        """Execute port scanning."""
        targets = task.parameters.get('targets', [])
        profile = task.parameters.get('profile', 'quick')

        if not targets:
            raise ValueError("Targets required for port scanning")

        self.logger.info(f"Port scanning {len(targets)} targets with profile {profile}")

        results = {
            'targets': targets,
            'profile': profile,
            'scan_results': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Scan each target
        for target in targets:
            try:
                scan_result = await self.nmap_scanner.scan_target(
                    target=target,
                    ports="1-1000" if profile == 'quick' else "1-65535",
                    arguments="-T4 -F" if profile == 'quick' else "-T4 -A -sV -sC",
                    timeout=300 if profile == 'quick' else 1800
                )

                results['scan_results'][target] = {
                    'success': scan_result.get('success', False),
                    'open_ports': scan_result.get('open_ports', []),
                    'services': scan_result.get('services', {}),
                    'os_info': scan_result.get('os_info', {}),
                    'vulnerabilities': scan_result.get('vulnerabilities', [])
                }

                # Store in agent state
                self.port_scan_results[target] = PortScanResult(
                    target=target,
                    open_ports=scan_result.get('open_ports', []),
                    services=scan_result.get('services', {}),
                    scanned_at=datetime.utcnow().isoformat()
                )

            except Exception as e:
                self.logger.error(f"Port scan failed for {target}: {e}")
                results['scan_results'][target] = {'success': False, 'error': str(e)}

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_port_scan_results(results)

        return results

    async def _execute_vulnerability_assessment(self, task: AgentTask) -> Dict[str, Any]:
        """Execute enhanced vulnerability assessment with technology-specific scanning."""
        targets = task.parameters.get('targets', [])
        assessment_data = task.parameters.get('assessment_data', {})

        if not targets:
            raise ValueError("Targets required for vulnerability assessment")

        self.logger.info(f"Enhanced vulnerability assessment for {len(targets)} targets")

        results = {
            'targets': targets,
            'vulnerability_findings': [],
            'technology_specific_scans': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Get technology information from previous phases
        subdomain_probing = assessment_data.get('phases', {}).get('subdomain_probing', {})
        alive_subdomains = subdomain_probing.get('alive_subdomains', [])

        # Scan each target with Nuclei
        for target in targets:
            try:
                # Determine technology-specific tags based on detected technologies
                tech_tags = self._determine_technology_tags(target, assessment_data)

                # Base vulnerability scan
                scan_result = await self.nuclei_scanner.scan_target(
                    target=target,
                    severity="critical,high,medium",
                    tags=tech_tags,
                    timeout=600
                )

                if scan_result.get('success'):
                    vulnerabilities = scan_result.get('vulnerabilities', [])
                    for vuln in vulnerabilities:
                        finding = VulnerabilityFinding(
                            asset=target,
                            vulnerability=vuln.get('name', 'Unknown'),
                            severity=vuln.get('severity', 'medium'),
                            description=vuln.get('description', ''),
                            found_at=datetime.utcnow().isoformat()
                        )
                        results['vulnerability_findings'].append(finding.__dict__)
                        self.vulnerability_findings.append(finding)

                # Technology-specific scans
                tech_scan_results = await self._run_technology_specific_scans(target, assessment_data)
                results['technology_specific_scans'][target] = tech_scan_results

                # Add technology-specific vulnerabilities
                for vuln in tech_scan_results.get('vulnerabilities', []):
                    finding = VulnerabilityFinding(
                        asset=target,
                        vulnerability=vuln.get('name', 'Unknown'),
                        severity=vuln.get('severity', 'medium'),
                        description=vuln.get('description', ''),
                        found_at=datetime.utcnow().isoformat()
                    )
                    results['vulnerability_findings'].append(finding.__dict__)
                    self.vulnerability_findings.append(finding)

            except Exception as e:
                self.logger.error(f"Vulnerability scan failed for {target}: {e}")

        # Scan alive subdomains for additional vulnerabilities
        if alive_subdomains:
            subdomain_vulns = await self._scan_subdomain_vulnerabilities(alive_subdomains)
            results['subdomain_vulnerabilities'] = subdomain_vulns
            results['vulnerability_findings'].extend(subdomain_vulns)

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_vulnerability_findings(results)

        return results

    def _determine_technology_tags(self, target: str, assessment_data: Dict) -> str:
        """Determine technology-specific Nuclei tags based on assessment data."""
        tags = []

        # Get technology information from subdomain probing
        subdomain_probing = assessment_data.get('phases', {}).get('subdomain_probing', {})
        alive_subdomains = subdomain_probing.get('alive_subdomains', [])

        # Find technology info for this target
        target_tech_info = None
        for subdomain in alive_subdomains:
            if subdomain.get('url', '').startswith(f"https://{target}") or subdomain.get('url', '').startswith(f"http://{target}"):
                target_tech_info = subdomain
                break

        if target_tech_info:
            technologies = target_tech_info.get('technologies', [])
            if 'wordpress' in ' '.join(technologies).lower():
                tags.extend(['wordpress', 'wp-plugin', 'wp-theme', 'wp-core'])
            if 'drupal' in ' '.join(technologies).lower():
                tags.extend(['drupal', 'drupal-core', 'drupal-module'])
            if 'joomla' in ' '.join(technologies).lower():
                tags.extend(['joomla', 'joomla-extension'])
            if 'apache' in ' '.join(technologies).lower():
                tags.extend(['apache', 'misconfig'])
            if 'nginx' in ' '.join(technologies).lower():
                tags.extend(['nginx', 'misconfig'])
            if 'iis' in ' '.join(technologies).lower():
                tags.extend(['iis', 'misconfig'])

        # Default tags if no technology detected
        if not tags:
            tags = ['cve', 'default-login', 'exposure', 'misconfig', 'vulnerable']

        return ','.join(tags)

    async def _run_technology_specific_scans(self, target: str, assessment_data: Dict) -> Dict[str, Any]:
        """Run technology-specific vulnerability scans."""
        results = {'vulnerabilities': []}

        try:
            # Check if target is WordPress
            if self._is_wordpress_target(target, assessment_data):
                wp_vulns = await self._scan_wordpress_vulnerabilities(target)
                results['vulnerabilities'].extend(wp_vulns)

            # Check if target is Drupal
            if self._is_drupal_target(target, assessment_data):
                drupal_vulns = await self._scan_drupal_vulnerabilities(target)
                results['vulnerabilities'].extend(drupal_vulns)

            # Check if target is Joomla
            if self._is_joomla_target(target, assessment_data):
                joomla_vulns = await self._scan_joomla_vulnerabilities(target)
                results['vulnerabilities'].extend(joomla_vulns)

        except Exception as e:
            self.logger.error(f"Technology-specific scan failed for {target}: {e}")

        return results

    def _is_wordpress_target(self, target: str, assessment_data: Dict) -> bool:
        """Check if target is a WordPress installation."""
        subdomain_probing = assessment_data.get('phases', {}).get('subdomain_probing', {})
        alive_subdomains = subdomain_probing.get('alive_subdomains', [])

        for subdomain in alive_subdomains:
            url = subdomain.get('url', '')
            if target in url and 'wordpress' in ' '.join(subdomain.get('technologies', [])).lower():
                return True
        return False

    def _is_drupal_target(self, target: str, assessment_data: Dict) -> bool:
        """Check if target is a Drupal installation."""
        subdomain_probing = assessment_data.get('phases', {}).get('subdomain_probing', {})
        alive_subdomains = subdomain_probing.get('alive_subdomains', [])

        for subdomain in alive_subdomains:
            url = subdomain.get('url', '')
            if target in url and 'drupal' in ' '.join(subdomain.get('technologies', [])).lower():
                return True
        return False

    def _is_joomla_target(self, target: str, assessment_data: Dict) -> bool:
        """Check if target is a Joomla installation."""
        subdomain_probing = assessment_data.get('phases', {}).get('subdomain_probing', {})
        alive_subdomains = subdomain_probing.get('alive_subdomains', [])

        for subdomain in alive_subdomains:
            url = subdomain.get('url', '')
            if target in url and 'joomla' in ' '.join(subdomain.get('technologies', [])).lower():
                return True
        return False

    async def _scan_wordpress_vulnerabilities(self, target: str) -> List[Dict]:
        """Scan for WordPress-specific vulnerabilities."""
        vulnerabilities = []
        try:
            # Use nuclei with WordPress-specific templates
            result = await self.nuclei_scanner.scan_target(
                target=target,
                severity="critical,high",
                tags="wordpress,wp-plugin,wp-theme",
                timeout=300
            )

            if result.get('success'):
                vulnerabilities = result.get('vulnerabilities', [])

        except Exception as e:
            self.logger.error(f"WordPress vulnerability scan failed: {e}")

        return vulnerabilities

    async def _scan_drupal_vulnerabilities(self, target: str) -> List[Dict]:
        """Scan for Drupal-specific vulnerabilities."""
        vulnerabilities = []
        try:
            result = await self.nuclei_scanner.scan_target(
                target=target,
                severity="critical,high",
                tags="drupal,drupal-core,drupal-module",
                timeout=300
            )

            if result.get('success'):
                vulnerabilities = result.get('vulnerabilities', [])

        except Exception as e:
            self.logger.error(f"Drupal vulnerability scan failed: {e}")

        return vulnerabilities

    async def _scan_joomla_vulnerabilities(self, target: str) -> List[Dict]:
        """Scan for Joomla-specific vulnerabilities."""
        vulnerabilities = []
        try:
            result = await self.nuclei_scanner.scan_target(
                target=target,
                severity="critical,high",
                tags="joomla,joomla-extension",
                timeout=300
            )

            if result.get('success'):
                vulnerabilities = result.get('vulnerabilities', [])

        except Exception as e:
            self.logger.error(f"Joomla vulnerability scan failed: {e}")

        return vulnerabilities

    async def _scan_subdomain_vulnerabilities(self, alive_subdomains: List[Dict]) -> List[Dict]:
        """Scan alive subdomains for vulnerabilities."""
        vulnerabilities = []

        for subdomain in alive_subdomains[:10]:  # Limit to first 10 subdomains
            try:
                url = subdomain.get('url', '')
                if url:
                    result = await self.nuclei_scanner.scan_target(
                        target=url,
                        severity="critical,high",
                        tags="subdomain-takeover,exposed-panel",
                        timeout=180
                    )

                    if result.get('success'):
                        subdomain_vulns = result.get('vulnerabilities', [])
                        for vuln in subdomain_vulns:
                            vuln['asset'] = url  # Override asset to be the subdomain URL
                        vulnerabilities.extend(subdomain_vulns)

            except Exception as e:
                self.logger.error(f"Subdomain vulnerability scan failed for {subdomain.get('url')}: {e}")

        return vulnerabilities

    async def _execute_leak_identification(self, task: AgentTask) -> Dict[str, Any]:
        """Execute leak identification."""
        target = task.parameters.get('target')
        subdomains = task.parameters.get('subdomains', [])

        if not target:
            raise ValueError("Target is required for leak identification")

        self.logger.info(f"Leak identification for {target} and {len(subdomains)} subdomains")

        results = {
            'target': target,
            'leaks_found': [],
            'start_time': datetime.utcnow().isoformat()
        }

        # Search for leaks related to the main domain
        try:
            leak_result = await self.leakix_scanner.scan(domain=target, timeout=30)
            if leak_result.get('success'):
                results['leaks_found'].extend(leak_result.get('leaks', []))
        except Exception as e:
            self.logger.error(f"LeakIX scan failed for {target}: {e}")

        # Search for leaks on discovered subdomains
        for subdomain in subdomains[:10]:  # Limit to first 10 subdomains to avoid rate limits
            try:
                leak_result = await self.leakix_scanner.scan(domain=subdomain, timeout=30)
                if leak_result.get('success'):
                    results['leaks_found'].extend(leak_result.get('leaks', []))
            except Exception as e:
                self.logger.error(f"LeakIX scan failed for {subdomain}: {e}")

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_leaks(results)

        return results

    async def _execute_misconfiguration_check(self, task: AgentTask) -> Dict[str, Any]:
        """Execute misconfiguration check."""
        targets = task.parameters.get('targets', [])

        if not targets:
            raise ValueError("Targets required for misconfiguration check")

        self.logger.info(f"Misconfiguration check for {len(targets)} targets")

        results = {
            'targets': targets,
            'misconfigurations': [],
            'start_time': datetime.utcnow().isoformat()
        }

        # Check each target for common misconfigurations
        for target in targets:
            try:
                # HTTP security headers check
                if target.startswith(('http://', 'https://')):
                    analysis = await self.http_analyzer.analyze_target(target)
                    security_headers = analysis.get('security_headers', {})

                    # Check for missing security headers
                    missing_headers = []
                    recommended_headers = [
                        'X-Frame-Options', 'X-Content-Type-Options',
                        'Strict-Transport-Security', 'Content-Security-Policy'
                    ]

                    for header in recommended_headers:
                        if header.lower() not in [h.lower() for h in security_headers.keys()]:
                            missing_headers.append(header)

                    if missing_headers:
                        misconfig = {
                            'asset': target,
                            'type': 'Missing Security Headers',
                            'severity': 'medium',
                            'description': f"Missing recommended security headers: {', '.join(missing_headers)}",
                            'found_at': datetime.utcnow().isoformat()
                        }
                        results['misconfigurations'].append(misconfig)
                        self.misconfiguration_findings.append(misconfig)

                # SSL/TLS configuration check (simplified)
                if target.startswith('https://'):
                    # This would use a proper SSL scanner in production
                    pass

            except Exception as e:
                self.logger.error(f"Misconfiguration check failed for {target}: {e}")

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_misconfigurations(results)

        return results

    async def _execute_security_header_scan(self, task: AgentTask) -> Dict[str, Any]:
        """Execute security header scanning for all targets."""
        targets = task.parameters.get('targets', [])

        if not targets:
            raise ValueError("Targets required for security header scanning")

        self.logger.info(f"Security header scanning for {len(targets)} targets")

        results = {
            'targets': targets,
            'header_analysis': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Scan each target for security headers
        for target in targets:
            try:
                # Convert to HTTPS URL if not already
                if not target.startswith(('http://', 'https://')):
                    url = f"https://{target}"
                else:
                    url = target

                analysis = await self.http_analyzer.analyze_target(url)
                security_headers = analysis.get('security_headers', {})

                # Analyze security headers
                header_score = self._calculate_security_header_score(security_headers)
                missing_critical = self._identify_missing_critical_headers(security_headers)

                results['header_analysis'][target] = {
                    'security_headers': security_headers,
                    'header_score': header_score,
                    'missing_critical_headers': missing_critical,
                    'recommendations': self._generate_header_recommendations(security_headers)
                }

            except Exception as e:
                self.logger.error(f"Security header scan failed for {target}: {e}")
                results['header_analysis'][target] = {
                    'error': str(e),
                    'header_score': 0,
                    'missing_critical_headers': [],
                    'recommendations': []
                }

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_security_headers(results)

        return results

    async def _execute_attack_surface_analysis(self, task: AgentTask) -> Dict[str, Any]:
        """Execute attack surface analysis."""
        assessment_data = task.parameters.get('assessment_data', {})

        self.logger.info("Performing attack surface analysis")

        analysis = {
            'attack_surface_score': 0.0,
            'risk_assessment': {},
            'key_findings': [],
            'recommendations': [],
            'start_time': datetime.utcnow().isoformat()
        }

        # Calculate attack surface score
        phases = assessment_data.get('phases', {})

        # Factor in discovered assets
        asset_discovery = phases.get('asset_discovery', {})
        discovered_assets = asset_discovery.get('discovered_assets', {})
        subdomain_count = len(discovered_assets.get('subdomains', []))
        ip_count = len(discovered_assets.get('ip_addresses', []))

        # Factor in open ports
        port_scanning = phases.get('port_scanning', {})
        scan_results = port_scanning.get('scan_results', {})
        total_open_ports = sum(len(result.get('open_ports', [])) for result in scan_results.values())

        # Factor in vulnerabilities
        vuln_assessment = phases.get('vulnerability_assessment', {})
        vuln_count = len(vuln_assessment.get('vulnerability_findings', []))

        # Calculate score (simplified formula)
        asset_score = min(subdomain_count + ip_count, 50)  # Cap at 50
        port_score = min(total_open_ports, 50)  # Cap at 50
        vuln_score = min(vuln_count * 2, 100)  # Vulnerabilities have higher weight

        total_score = (asset_score + port_score + vuln_score) / 2  # Normalize to 0-100
        analysis['attack_surface_score'] = min(total_score, 100)

        # Risk assessment
        if total_score >= 80:
            analysis['risk_assessment'] = {'level': 'Critical', 'description': 'Extensive attack surface with high vulnerability exposure'}
        elif total_score >= 60:
            analysis['risk_assessment'] = {'level': 'High', 'description': 'Significant attack surface requiring immediate attention'}
        elif total_score >= 40:
            analysis['risk_assessment'] = {'level': 'Medium', 'description': 'Moderate attack surface with some vulnerabilities'}
        else:
            analysis['risk_assessment'] = {'level': 'Low', 'description': 'Limited attack surface exposure'}

        # Key findings
        analysis['key_findings'] = [
            f"Discovered {subdomain_count} subdomains and {ip_count} IP addresses",
            f"Found {total_open_ports} open ports across all targets",
            f"Identified {vuln_count} potential vulnerabilities"
        ]

        # Recommendations
        if total_score >= 60:
            analysis['recommendations'].extend([
                "Implement network segmentation to reduce attack surface",
                "Conduct regular vulnerability assessments",
                "Review and harden exposed services"
            ])
        else:
            analysis['recommendations'].append("Maintain regular security monitoring")

        analysis['end_time'] = datetime.utcnow().isoformat()

        return analysis

    async def _execute_domain_scoring(self, task: AgentTask) -> Dict[str, Any]:
        """Execute domain risk scoring based on all collected data."""
        assessment_data = task.parameters.get('assessment_data', {})

        self.logger.info("Calculating domain risk scores")

        scoring_results = {
            'domain_scores': {},
            'risk_categories': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Get all discovered domains
        asset_discovery = assessment_data.get('phases', {}).get('asset_discovery', {})
        discovered_assets = asset_discovery.get('discovered_assets', {})
        all_domains = [assessment_data.get('target')] + discovered_assets.get('subdomains', [])

        # Get data from all phases
        port_scan_data = assessment_data.get('phases', {}).get('port_scanning', {})
        vuln_data = assessment_data.get('phases', {}).get('vulnerability_assessment', {})
        leak_data = assessment_data.get('phases', {}).get('leak_identification', {})
        header_data = assessment_data.get('phases', {}).get('security_header_scan', {})

        for domain in all_domains:
            score = await self._calculate_domain_risk_score(
                domain,
                port_scan_data,
                vuln_data,
                leak_data,
                header_data
            )
            scoring_results['domain_scores'][domain] = score

        # Categorize domains by risk level
        scoring_results['risk_categories'] = self._categorize_domain_risks(scoring_results['domain_scores'])

        scoring_results['end_time'] = datetime.utcnow().isoformat()
        scoring_results['summary'] = self._summarize_domain_scoring(scoring_results)

        return scoring_results

    async def _calculate_domain_risk_score(self, domain: str, port_data: Dict, vuln_data: Dict,
                                         leak_data: Dict, header_data: Dict) -> Dict[str, Any]:
        """Calculate risk score for a specific domain."""
        score = 0
        factors = []

        # Port scanning score (0-30 points)
        port_score = 0
        scan_results = port_data.get('scan_results', {})
        if domain in scan_results:
            domain_ports = scan_results[domain]
            open_ports = len(domain_ports.get('open_ports', []))
            port_score = min(open_ports * 2, 30)  # 2 points per open port, max 30
            factors.append(f"Open ports: {open_ports} (+{port_score})")

        # Vulnerability score (0-40 points)
        vuln_score = 0
        vuln_findings = vuln_data.get('vulnerability_findings', [])
        domain_vulns = [v for v in vuln_findings if v.get('asset') == domain]
        vuln_score = min(len(domain_vulns) * 10, 40)  # 10 points per vuln, max 40
        if vuln_score > 0:
            factors.append(f"Vulnerabilities: {len(domain_vulns)} (+{vuln_score})")

        # Leak score (0-20 points)
        leak_score = 0
        leaks_found = leak_data.get('leaks_found', [])
        domain_leaks = [l for l in leaks_found if l.get('host') == domain]
        leak_score = min(len(domain_leaks) * 5, 20)  # 5 points per leak, max 20
        if leak_score > 0:
            factors.append(f"Leaks found: {len(domain_leaks)} (+{leak_score})")

        # Security header score (0-10 points, inverse)
        header_score = 10  # Start with max points
        header_analysis = header_data.get('header_analysis', {})
        if domain in header_analysis:
            domain_headers = header_analysis[domain]
            header_security_score = domain_headers.get('header_score', 0)
            # Convert to penalty: lower header score = higher risk
            header_penalty = (100 - header_security_score) / 10  # Max 10 points penalty
            header_score = max(0, 10 - header_penalty)
            factors.append(f"Security headers: {header_security_score:.1f}% (-{10-header_score:.1f})")

        total_score = port_score + vuln_score + leak_score + (10 - header_score)

        # Determine risk level
        if total_score >= 70:
            risk_level = "Critical"
        elif total_score >= 50:
            risk_level = "High"
        elif total_score >= 30:
            risk_level = "Medium"
        elif total_score >= 15:
            risk_level = "Low"
        else:
            risk_level = "Minimal"

        return {
            'total_score': total_score,
            'risk_level': risk_level,
            'breakdown': {
                'port_score': port_score,
                'vuln_score': vuln_score,
                'leak_score': leak_score,
                'header_penalty': 10 - header_score
            },
            'factors': factors,
            'recommendations': self._generate_domain_recommendations(total_score, factors)
        }

    def _categorize_domain_risks(self, domain_scores: Dict[str, Dict]) -> Dict[str, List[str]]:
        """Categorize domains by risk level."""
        categories = {
            'Critical': [],
            'High': [],
            'Medium': [],
            'Low': [],
            'Minimal': []
        }

        for domain, score_data in domain_scores.items():
            risk_level = score_data.get('risk_level', 'Unknown')
            if risk_level in categories:
                categories[risk_level].append(domain)

        return categories

    def _generate_domain_recommendations(self, total_score: float, factors: List[str]) -> List[str]:
        """Generate recommendations based on domain score and factors."""
        recommendations = []

        if total_score >= 70:
            recommendations.append("Immediate attention required - high risk domain")
            recommendations.append("Consider taking domain offline or implementing emergency security measures")
        elif total_score >= 50:
            recommendations.append("High priority - address security issues promptly")
        elif total_score >= 30:
            recommendations.append("Medium priority - review and improve security posture")
        elif total_score >= 15:
            recommendations.append("Low priority - monitor for changes")
        else:
            recommendations.append("Minimal risk - maintain regular monitoring")

        # Specific recommendations based on factors
        for factor in factors:
            if "Vulnerabilities:" in factor:
                recommendations.append("Patch identified vulnerabilities immediately")
            if "Leaks found:" in factor:
                recommendations.append("Investigate and remediate data leaks")
            if "Open ports:" in factor and "Open ports: 0" not in factor:
                recommendations.append("Review and secure exposed services")
            if "Security headers:" in factor:
                recommendations.append("Implement missing security headers")

        return recommendations

    def _summarize_domain_scoring(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize domain scoring results."""
        domain_scores = results.get('domain_scores', {})
        risk_categories = results.get('risk_categories', {})

        scores = [data.get('total_score', 0) for data in domain_scores.values()]

        return {
            'total_domains_scored': len(domain_scores),
            'average_risk_score': sum(scores) / len(scores) if scores else 0,
            'highest_risk_score': max(scores) if scores else 0,
            'risk_distribution': {level: len(domains) for level, domains in risk_categories.items()},
            'critical_domains': len(risk_categories.get('Critical', [])),
            'high_risk_domains': len(risk_categories.get('High', []))
        }

    async def _execute_directory_bruteforcing(self, task: AgentTask) -> Dict[str, Any]:
        """Execute enhanced directory bruteforcing with multiple tools and AI analysis."""
        targets = task.parameters.get('targets', [])

        if not targets:
            raise ValueError("Targets required for directory bruteforcing")

        self.logger.info(f"Enhanced directory bruteforcing with multiple tools for {len(targets)} targets")

        results = {
            'targets': targets,
            'bruteforce_results': {},
            'nuclei_scan_results': {},
            'ai_analysis': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Enhanced wordlists for better coverage
        wordlists = [
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
        ]

        # Perform directory bruteforcing on each target
        for target in targets:
            try:
                # Convert to HTTPS URL
                if not target.startswith(('http://', 'https://')):
                    base_url = f"https://{target}"
                else:
                    base_url = target

                target_results = {
                    'gobuster': {},
                    'dirsearch': {},
                    'combined_paths': [],
                    'unique_paths': []
                }

                # Run multiple directory bruteforcing tools
                bruteforce_tasks = []

                # Gobuster with different wordlists
                for wordlist in wordlists[:2]:  # Limit to first 2 wordlists for performance
                    if self.gobuster_scanner:
                        bruteforce_tasks.append(self._run_gobuster_scan(base_url, wordlist))

                # Dirsearch if available
                if hasattr(self, 'dirsearch_scanner'):
                    bruteforce_tasks.append(self._run_dirsearch_scan(base_url))

                # Execute all bruteforce tasks for this target
                bruteforce_results = await asyncio.gather(*bruteforce_tasks, return_exceptions=True)

                # Process results
                all_paths = []
                for result in bruteforce_results:
                    if isinstance(result, dict) and result.get('success'):
                        paths = result.get('found_paths', [])
                        all_paths.extend(paths)
                        target_results[result.get('tool', 'unknown')] = result

                # Remove duplicates and filter
                unique_paths = self._deduplicate_paths(all_paths)
                target_results['combined_paths'] = all_paths
                target_results['unique_paths'] = unique_paths

                results['bruteforce_results'][target] = target_results

                # Run Nuclei scan on discovered paths
                if unique_paths:
                    nuclei_result = await self._run_nuclei_on_discovered_paths(base_url, unique_paths)
                    results['nuclei_scan_results'][target] = nuclei_result

                # Analyze results with AI if paths were found
                if unique_paths:
                    ai_analysis = await self._analyze_directory_results_with_ai(
                        target, unique_paths
                    )
                    results['ai_analysis'][target] = ai_analysis

            except Exception as e:
                self.logger.error(f"Directory bruteforcing failed for {target}: {e}")
                results['bruteforce_results'][target] = {
                    'success': False,
                    'error': str(e),
                    'found_paths': []
                }

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_directory_bruteforcing(results)

        return results

    async def _run_gobuster_scan(self, url: str, wordlist: str) -> Dict[str, Any]:
        """Run Gobuster directory scan with specific wordlist."""
        try:
            result = await self.gobuster_scanner.scan_directories(
                url=url,
                wordlist=wordlist,
                extensions="php,html,txt,js,xml,json,asp,aspx,jsp",
                threads=20,
                timeout=180
            )
            result['tool'] = 'gobuster'
            return result
        except Exception as e:
            return {'success': False, 'error': str(e), 'tool': 'gobuster', 'found_paths': []}

    async def _run_dirsearch_scan(self, url: str) -> Dict[str, Any]:
        """Run Dirsearch directory scan."""
        try:
            # This would use a dirsearch scanner if available
            # For now, return a mock result
            return {
                'success': True,
                'tool': 'dirsearch',
                'found_paths': [],
                'total_found': 0
            }
        except Exception as e:
            return {'success': False, 'error': str(e), 'tool': 'dirsearch', 'found_paths': []}

    def _deduplicate_paths(self, paths: List[Dict]) -> List[Dict]:
        """Remove duplicate paths from bruteforcing results."""
        seen = set()
        unique_paths = []

        for path in paths:
            path_url = path.get('url', path.get('path', ''))
            if path_url and path_url not in seen:
                seen.add(path_url)
                unique_paths.append(path)

        return unique_paths

    async def _run_nuclei_on_discovered_paths(self, base_url: str, discovered_paths: List[Dict]) -> Dict[str, Any]:
        """Run Nuclei scan on discovered directory paths."""
        try:
            # Create URLs for discovered paths
            urls_to_scan = []
            for path_info in discovered_paths[:20]:  # Limit to first 20 paths
                path = path_info.get('url', path_info.get('path', ''))
                if path:
                    if not path.startswith(('http://', 'https://')):
                        # Construct full URL
                        if path.startswith('/'):
                            urls_to_scan.append(base_url + path)
                        else:
                            urls_to_scan.append(base_url + '/' + path)
                    else:
                        urls_to_scan.append(path)

            if not urls_to_scan:
                return {'success': True, 'message': 'No URLs to scan', 'vulnerabilities': []}

            # Run Nuclei on the discovered URLs
            nuclei_result = await self.nuclei_scanner.scan_target(
                target=base_url,
                severity="critical,high,medium",
                tags="directory-traversal,file-upload,backup-files,config-exposure",
                timeout=300
            )

            return nuclei_result

        except Exception as e:
            self.logger.error(f"Nuclei scan on discovered paths failed: {e}")
            return {'success': False, 'error': str(e), 'vulnerabilities': []}

    async def _analyze_directory_results_with_ai(self, target: str, found_paths: List[Dict]) -> Dict[str, Any]:
        """Analyze directory bruteforcing results with AI (Gemma v1beta)."""
        try:
            # Prepare analysis prompt
            paths_text = "\n".join([f"- {path.get('path', '')} (Status: {path.get('status_code', 'Unknown')})"
                                   for path in found_paths])

            analysis_prompt = f"""
            Analyze the following directory bruteforcing results for target: {target}

            Found paths:
            {paths_text}

            Please provide:
            1. Security assessment of discovered directories/files
            2. Potential vulnerabilities or misconfigurations
            3. Recommendations for remediation
            4. Risk level assessment (Low/Medium/High/Critical)

            Focus on security implications and prioritize findings.
            """

            # Use AI detector for analysis
            analysis_result = await self.ai_detector.analyze_with_gemma(analysis_prompt)

            return {
                'analysis': analysis_result.get('analysis', ''),
                'risk_level': analysis_result.get('risk_level', 'Unknown'),
                'recommendations': analysis_result.get('recommendations', []),
                'vulnerabilities': analysis_result.get('vulnerabilities', [])
            }

        except Exception as e:
            self.logger.error(f"AI analysis failed for {target}: {e}")
            return {
                'analysis': 'AI analysis failed',
                'risk_level': 'Unknown',
                'recommendations': [],
                'vulnerabilities': [],
                'error': str(e)
            }

    def _summarize_directory_bruteforcing(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize directory bruteforcing results."""
        bruteforce_results = results.get('bruteforce_results', {})
        ai_analysis = results.get('ai_analysis', {})

        total_paths_found = 0
        successful_scans = 0
        ai_analyzed_targets = len(ai_analysis)

        for target, result in bruteforce_results.items():
            if result.get('success'):
                successful_scans += 1
                total_paths_found += result.get('total_found', 0)

        return {
            'total_targets_scanned': len(bruteforce_results),
            'successful_scans': successful_scans,
            'total_paths_discovered': total_paths_found,
            'ai_analyzed_targets': ai_analyzed_targets,
            'average_paths_per_target': total_paths_found / successful_scans if successful_scans > 0 else 0
        }

    async def _execute_espm_report_generation(self, task: AgentTask) -> Dict[str, Any]:
        """Generate ESPM report."""
        assessment_results = task.parameters.get('assessment_results', {})

        self.logger.info("Generating ESPM report")

        report = {
            'report_type': 'ESPM Assessment',
            'target': assessment_results.get('target'),
            'generated_at': datetime.utcnow().isoformat(),
            'executive_summary': self._generate_espm_executive_summary(assessment_results),
            'detailed_findings': assessment_results.get('phases', {}),
            'attack_surface_analysis': assessment_results.get('phases', {}).get('attack_surface_analysis', {}),
            'recommendations': self._generate_espm_recommendations(assessment_results),
            'conclusion': self._generate_espm_conclusion(assessment_results)
        }

        return report

    # Helper methods

    def _generate_espm_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate ESPM assessment summary."""
        phases = results.get('phases', {})

        summary = {
            'total_phases_completed': len(phases),
            'assessment_duration': self._calculate_duration(results),
            'key_metrics': {}
        }

        # Extract key metrics from phases
        asset_discovery = phases.get('asset_discovery', {})
        if asset_discovery:
            discovered = asset_discovery.get('discovered_assets', {})
            summary['key_metrics']['subdomains_discovered'] = len(discovered.get('subdomains', []))
            summary['key_metrics']['ips_discovered'] = len(discovered.get('ip_addresses', []))

        port_scanning = phases.get('port_scanning', {})
        if port_scanning:
            scan_results = port_scanning.get('scan_results', {})
            summary['key_metrics']['total_open_ports'] = sum(
                len(result.get('open_ports', [])) for result in scan_results.values()
            )

        vuln_assessment = phases.get('vulnerability_assessment', {})
        if vuln_assessment:
            summary['key_metrics']['vulnerabilities_found'] = len(
                vuln_assessment.get('vulnerability_findings', [])
            )

        return summary

    def _calculate_duration(self, results: Dict[str, Any]) -> float:
        """Calculate assessment duration."""
        try:
            start = datetime.fromisoformat(results.get('start_time', ''))
            end = datetime.fromisoformat(results.get('end_time', ''))
            return (end - start).total_seconds()
        except:
            return 0.0

    def _summarize_port_scan_results(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize port scan results."""
        scan_results = results.get('scan_results', {})
        total_targets = len(scan_results)
        successful_scans = sum(1 for r in scan_results.values() if r.get('success'))
        total_open_ports = sum(len(r.get('open_ports', [])) for r in scan_results.values())

        return {
            'targets_scanned': total_targets,
            'successful_scans': successful_scans,
            'total_open_ports': total_open_ports,
            'scan_success_rate': successful_scans / total_targets if total_targets > 0 else 0
        }

    def _summarize_vulnerability_findings(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize vulnerability findings."""
        findings = results.get('vulnerability_findings', [])
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}

        for finding in findings:
            severity = finding.get('severity', 'medium').lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        return {
            'total_findings': len(findings),
            'severity_breakdown': severity_counts,
            'critical_findings': severity_counts['critical'],
            'high_findings': severity_counts['high']
        }

    def _summarize_misconfigurations(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize misconfiguration findings."""
        misconfigs = results.get('misconfigurations', [])

        return {
            'total_misconfigurations': len(misconfigs),
            'severity_breakdown': self._categorize_misconfig_severity(misconfigs),
            'affected_assets': len(set(m.get('asset') for m in misconfigs))
        }

    def _summarize_leaks(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize leak findings."""
        leaks = results.get('leaks_found', [])

        # Categorize leaks by type
        leak_types = {}
        for leak in leaks:
            leak_type = leak.get('leak_type', 'unknown')
            if leak_type not in leak_types:
                leak_types[leak_type] = 0
            leak_types[leak_type] += 1

        return {
            'total_leaks': len(leaks),
            'leak_types': leak_types,
            'affected_hosts': len(set(leak.get('host', '') for leak in leaks if leak.get('host')))
        }

    def _calculate_security_header_score(self, security_headers: Dict[str, str]) -> float:
        """Calculate a security score based on present security headers."""
        critical_headers = [
            'Strict-Transport-Security',
            'X-Content-Type-Options',
            'X-Frame-Options',
            'X-XSS-Protection',
            'Content-Security-Policy'
        ]

        important_headers = [
            'Referrer-Policy',
            'Permissions-Policy',
            'Cross-Origin-Embedder-Policy',
            'Cross-Origin-Opener-Policy',
            'Cross-Origin-Resource-Policy'
        ]

        score = 0
        max_score = len(critical_headers) * 2 + len(important_headers) * 1

        # Check critical headers (2 points each)
        for header in critical_headers:
            if header.lower() in [h.lower() for h in security_headers.keys()]:
                score += 2

        # Check important headers (1 point each)
        for header in important_headers:
            if header.lower() in [h.lower() for h in security_headers.keys()]:
                score += 1

        return (score / max_score) * 100 if max_score > 0 else 0

    def _identify_missing_critical_headers(self, security_headers: Dict[str, str]) -> List[str]:
        """Identify missing critical security headers."""
        critical_headers = [
            'Strict-Transport-Security',
            'X-Content-Type-Options',
            'X-Frame-Options',
            'X-XSS-Protection',
            'Content-Security-Policy'
        ]

        present_headers = [h.lower() for h in security_headers.keys()]
        missing = []

        for header in critical_headers:
            if header.lower() not in present_headers:
                missing.append(header)

        return missing

    def _generate_header_recommendations(self, security_headers: Dict[str, str]) -> List[str]:
        """Generate recommendations for missing or weak security headers."""
        recommendations = []

        # Check for missing critical headers
        missing_critical = self._identify_missing_critical_headers(security_headers)
        if missing_critical:
            recommendations.append(f"Add missing critical security headers: {', '.join(missing_critical)}")

        # Check HSTS max-age
        hsts = security_headers.get('Strict-Transport-Security', '')
        if hsts and 'max-age=' in hsts:
            try:
                max_age = int(hsts.split('max-age=')[1].split(';')[0].split()[0])
                if max_age < 31536000:  # Less than 1 year
                    recommendations.append("Consider increasing HSTS max-age to at least 31536000 (1 year)")
            except (ValueError, IndexError):
                recommendations.append("HSTS max-age value appears malformed")

        # Check CSP
        csp = security_headers.get('Content-Security-Policy', '')
        if not csp:
            recommendations.append("Implement a Content Security Policy (CSP) header")
        elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
            recommendations.append("Review CSP to avoid 'unsafe-inline' and 'unsafe-eval' directives")

        return recommendations

    def _summarize_security_headers(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize security header scan results."""
        header_analysis = results.get('header_analysis', {})

        scores = []
        missing_critical_count = 0
        total_targets = len(header_analysis)

        for target, analysis in header_analysis.items():
            if 'header_score' in analysis:
                scores.append(analysis['header_score'])
            if 'missing_critical_headers' in analysis:
                missing_critical_count += len(analysis['missing_critical_headers'])

        avg_score = sum(scores) / len(scores) if scores else 0

        return {
            'total_targets_scanned': total_targets,
            'average_header_score': avg_score,
            'total_missing_critical_headers': missing_critical_count,
            'targets_with_good_security': len([s for s in scores if s >= 80]),
            'targets_with_poor_security': len([s for s in scores if s < 50])
        }

    def _categorize_misconfig_severity(self, misconfigs: List[Dict]) -> Dict[str, int]:
        """Categorize misconfigurations by severity."""
        severity_counts = {'high': 0, 'medium': 0, 'low': 0}
        for misconfig in misconfigs:
            severity = misconfig.get('severity', 'medium').lower()
            if severity in severity_counts:
                severity_counts[severity] += 1
        return severity_counts

    async def _store_espm_findings(self, results: Dict[str, Any]) -> None:
        """Store ESPM findings in knowledge base."""
        try:
            # Store discovered assets
            phases = results.get('phases', {})
            asset_discovery = phases.get('asset_discovery', {})
            discovered = asset_discovery.get('discovered_assets', {})

            for subdomain in discovered.get('subdomains', []):
                # Store subdomain in knowledge base
                self.logger.debug(f"Storing discovered subdomain: {subdomain}")

            # Store vulnerability findings
            vuln_assessment = phases.get('vulnerability_assessment', {})
            for finding in vuln_assessment.get('vulnerability_findings', []):
                # Store vulnerability in knowledge base
                self.logger.debug(f"Storing vulnerability finding: {finding.get('vulnerability')}")

        except Exception as e:
            self.logger.error(f"Failed to store ESPM findings: {e}")

    def _generate_espm_executive_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate ESPM executive summary."""
        summary = results.get('summary', {})

        return {
            'overview': f"External Security Posture Management assessment completed for {results.get('target')}",
            'key_findings': [
                f"Discovered {summary.get('key_metrics', {}).get('subdomains_discovered', 0)} subdomains",
                f"Found {summary.get('key_metrics', {}).get('total_open_ports', 0)} open ports",
                f"Identified {summary.get('key_metrics', {}).get('vulnerabilities_found', 0)} potential vulnerabilities"
            ],
            'risk_level': 'High' if summary.get('key_metrics', {}).get('vulnerabilities_found', 0) > 5 else 'Medium',
            'assessment_duration': f"{summary.get('assessment_duration', 0):.1f} seconds"
        }

    def _generate_espm_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Generate ESPM recommendations."""
        summary = results.get('summary', {})
        metrics = summary.get('key_metrics', {})

        recommendations = []

        if metrics.get('vulnerabilities_found', 0) > 0:
            recommendations.append("Address identified vulnerabilities promptly")

        if metrics.get('total_open_ports', 0) > 20:
            recommendations.append("Review and minimize exposed services")

        if metrics.get('subdomains_discovered', 0) > 10:
            recommendations.append("Implement subdomain monitoring and management")

        recommendations.append("Conduct regular ESPM assessments")

        return recommendations

    def _generate_espm_conclusion(self, results: Dict[str, Any]) -> str:
        """Generate ESPM conclusion."""
        return "ESPM assessment provides comprehensive visibility into external attack surface. Regular assessments are crucial for maintaining security posture."

