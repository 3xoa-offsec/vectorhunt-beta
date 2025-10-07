"""
Reconnaissance Agent for VectorHunt AI.
Handles target discovery, port scanning, service enumeration, and intelligence gathering.
"""

import asyncio
import json
import subprocess
from typing import Dict, List, Any, Optional
from datetime import datetime

from .base_agent import BaseAgent, AgentTask, AgentCapability, AgentStatus
from ..tools.core_tools import NmapScanner, DNSEnumerator, SubdomainFinder, SubfinderScanner
from ..tools.osint_tools import TheHarvesterScanner
from ..tools.http_tools import HTTPAnalyzer, WebCrawler
from ..tools.web_app_tools import NucleiScanner
from ..utils.validators import InputValidator
from ..knowledge_base import knowledge_base
from ..mcp.adapters import adapter_manager
from ..dispatcher import execute_tool_from_json, TOOL_REGISTRY


class ReconAgent(BaseAgent):
    """Specialized agent for reconnaissance and target discovery."""
    
    def __init__(self, agent_id: str = None):
        super().__init__(agent_id, "ReconAgent")
        self.capabilities = [
            AgentCapability.RECONNAISSANCE,
            AgentCapability.ANALYSIS,
            AgentCapability.VULNERABILITY_SCANNING,
            AgentCapability.OSINT,
        ]
        
        # Initialize tools
        self.nmap_scanner = NmapScanner()
        self.dns_enumerator = DNSEnumerator()
        self.subdomain_finder = SubdomainFinder()
        self.http_analyzer = HTTPAnalyzer()
        self.web_crawler = WebCrawler()
        self.nuclei_scanner = NucleiScanner()
        self.subfinder_scanner = SubfinderScanner()
        self.harvester_scanner = TheHarvesterScanner()
        
        # Reconnaissance configuration
        self.scan_profiles = {
            "quick": {
                "nmap_args": "-T4 -F",
                "port_range": "1-1000",
                "timeout": 300
            },
            "comprehensive": {
                "nmap_args": "-T4 -A -sV -sC",
                "port_range": "1-65535",
                "timeout": 3600
            },
            "stealth": {
                "nmap_args": "-T2 -sS -f",
                "port_range": "1-1000",
                "timeout": 1800
            }
        }
        
        self.logger.info("ReconAgent initialized with scanning capabilities")
    
    def get_capabilities(self) -> List[AgentCapability]:
        """Return reconnaissance capabilities."""
        return self.capabilities
    
    async def execute_task(self, task: AgentTask) -> Dict[str, Any]:
        """Execute reconnaissance task."""
        task_type = task.parameters.get('type', 'port_scan')
        
        task_handlers = {
            'port_scan': self._execute_port_scan,
            'service_enum': self._execute_service_enumeration,
            'subdomain_discovery': self._execute_subdomain_discovery,
            'web_analysis': self._execute_web_analysis,
            'dns_enumeration': self._execute_dns_enumeration,
            'comprehensive_recon': self._execute_comprehensive_recon,
            'ai_driven_recon': self._execute_ai_driven_recon,
            'osint_gathering': self._execute_osint_gathering,
            'web_vuln_scan': self._execute_web_vuln_scan,
        }
        
        handler = task_handlers.get(task_type)
        if not handler:
            raise ValueError(f"Unknown reconnaissance task type: {task_type}")
        
        return await handler(task)

    async def _execute_osint_gathering(self, task: AgentTask) -> Dict[str, Any]:
        """Execute OSINT gathering task using Subfinder and theHarvester."""
        domain = task.parameters.get('domain')
        if not domain or not InputValidator.validate_domain(domain):
            raise ValueError("A valid domain is required for OSINT gathering.")

        self.logger.info(f"Starting OSINT gathering for domain: {domain}")

        # Run scanners concurrently
        subfinder_task = self.subfinder_scanner.scan(domain)
        harvester_task = self.harvester_scanner.scan(domain)

        results = {
            "domain": domain,
            "success": True,
            "subdomains": [],
            "emails": [],
            "hosts": [],
            "ips": [],
            "errors": []
        }

        scan_results = await asyncio.gather(subfinder_task, harvester_task, return_exceptions=True)

        # Process Subfinder results
        subfinder_result = scan_results[0]
        if isinstance(subfinder_result, dict) and subfinder_result.get("success"):
            results["subdomains"] = subfinder_result.get("subdomains", [])
        else:
            error_msg = f"Subfinder scan failed: {subfinder_result.get('error', str(subfinder_result))}"
            self.logger.error(error_msg)
            results["errors"].append(error_msg)
            results["success"] = False

        # Process theHarvester results
        harvester_result = scan_results[1]
        if isinstance(harvester_result, dict) and harvester_result.get("success"):
            results["emails"] = harvester_result.get("emails", [])
            results["hosts"] = harvester_result.get("hosts", [])
            results["ips"] = harvester_result.get("ips", [])
        else:
            error_msg = f"theHarvester scan failed: {harvester_result.get('error', str(harvester_result))}"
            self.logger.error(error_msg)
            results["errors"].append(error_msg)
            results["success"] = False

        self.logger.info(f"OSINT gathering for {domain} complete. Found {len(results['subdomains'])} subdomains, {len(results['emails'])} emails.")

        return results

    async def _execute_web_vuln_scan(self, task: AgentTask) -> Dict[str, Any]:
        """Execute a web vulnerability scan on a target URL using Nuclei."""
        url = task.parameters.get('url')
        if not url:
            raise ValueError("URL is required for web vulnerability scan.")

        self.logger.info(f"Starting Nuclei web vulnerability scan for {url}")

        results = await self.nuclei_scanner.scan_target(url)

        return {
            "url": url,
            "findings": results.get("vulnerabilities", []),
            "summary": f"Found {results.get('total_found', 0)} potential vulnerabilities."
        }

    async def _execute_ai_driven_recon(self, task: AgentTask) -> Dict[str, Any]:
        """
        Execute a reconnaissance task using an AI model to decide the best tool.
        """
        self.logger.info(f"Starting AI-driven reconnaissance for task: {task.name}")

        target = task.parameters.get('target')
        goal = task.parameters.get('goal', f"Perform general reconnaissance on {target}")
        provider = task.parameters.get('provider', 'local_llama')

        if not target:
            raise ValueError("Target is required for AI-driven reconnaissance.")

        # Construct a prompt for the AI
        available_tools = list(TOOL_REGISTRY.keys())
        prompt = (
            f"You are a master reconnaissance agent. Your goal is to achieve the following: '{goal}'.\n"
            f"The target is: {target}.\n"
            f"Based on the goal, choose the single best tool to run from the following list: {available_tools}.\n"
            f"Respond with a single JSON object containing the 'tool_name' and 'parameters' for your chosen tool."
        )

        self.logger.debug(f"Sending prompt to AI provider '{provider}': {prompt}")

        # Ensure adapters are initialized
        if not adapter_manager.adapters.get(provider) or not adapter_manager.adapters[provider].session:
             await adapter_manager.initialize_all()

        # Call the AI
        ai_response = await adapter_manager.send_to_provider(provider, prompt)

        if not ai_response.get("success"):
            error_msg = f"AI provider '{provider}' failed: {ai_response.get('error')}"
            self.logger.error(error_msg)
            return {"success": False, "error": error_msg}

        # Dispatch the tool based on the AI's response
        if "structured_response" in ai_response:
            tool_call = ai_response["structured_response"]
            self.logger.info(f"AI recommended tool: {tool_call.get('tool_name')}")
            return await execute_tool_from_json(tool_call)
        elif "function_call" in ai_response:
            # This would be for Gemini's native function calling
            tool_call = ai_response["function_call"]
            self.logger.info(f"AI recommended tool: {tool_call.get('name')}")
            # The dispatcher would need to be updated to handle this slightly different format
            # For now, we return a message.
            return {"success": True, "message": "AI recommended a tool via function call.", "details": tool_call}
        else:
            no_tool_msg = "AI did not recommend a tool to run."
            self.logger.warning(no_tool_msg)
            return {"success": False, "error": no_tool_msg, "ai_response": ai_response.get("response")}

    async def _execute_port_scan(self, task: AgentTask) -> Dict[str, Any]:
        """Execute port scanning task."""
        targets = task.parameters.get('targets', [])
        profile = task.parameters.get('profile', 'quick')
        custom_ports = task.parameters.get('ports')
        
        # Validate targets
        valid_targets = InputValidator.validate_scan_targets(targets)
        if not valid_targets:
            raise ValueError("No valid targets provided")
        
        results = {
            'scan_id': task.id,
            'targets': valid_targets,
            'profile': profile,
            'start_time': datetime.utcnow().isoformat(),
            'results': {}
        }
        
        scan_config = self.scan_profiles.get(profile, self.scan_profiles['quick'])
        
        for target in valid_targets:
            self.logger.info(f"Scanning target: {target}")
            
            try:
                # Perform port scan
                scan_result = await self.nmap_scanner.scan_target(
                    target=target,
                    ports=custom_ports or scan_config['port_range'],
                    arguments=scan_config['nmap_args'],
                    timeout=scan_config['timeout']
                )
                
                results['results'][target] = {
                    'status': 'completed',
                    'open_ports': scan_result.get('open_ports', []),
                    'services': scan_result.get('services', {}),
                    'os_detection': scan_result.get('os_info', {}),
                    'scan_stats': scan_result.get('stats', {}),
                    'vulnerabilities': scan_result.get('vulnerabilities', [])
                }
                
                # Store findings in knowledge base
                await self._store_scan_findings(target, scan_result)
                
            except Exception as e:
                self.logger.error(f"Failed to scan {target}: {e}")
                results['results'][target] = {
                    'status': 'failed',
                    'error': str(e)
                }
        
        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._generate_scan_summary(results)
        
        return results
    
    async def _execute_service_enumeration(self, task: AgentTask) -> Dict[str, Any]:
        """Execute service enumeration task."""
        target = task.parameters.get('target')
        ports = task.parameters.get('ports', [])
        
        if not target or not ports:
            raise ValueError("Target and ports required for service enumeration")
        
        results = {
            'target': target,
            'ports': ports,
            'services': {},
            'start_time': datetime.utcnow().isoformat()
        }
        
        for port in ports:
            try:
                service_info = await self.nmap_scanner.enumerate_service(target, port)
                results['services'][str(port)] = service_info
                
                # Analyze service for vulnerabilities
                vuln_analysis = await self._analyze_service_vulnerabilities(
                    target, port, service_info
                )
                results['services'][str(port)]['vulnerability_analysis'] = vuln_analysis
                
            except Exception as e:
                self.logger.error(f"Failed to enumerate service on {target}:{port}: {e}")
                results['services'][str(port)] = {'error': str(e)}
        
        results['end_time'] = datetime.utcnow().isoformat()
        return results
    
    async def _execute_subdomain_discovery(self, task: AgentTask) -> Dict[str, Any]:
        """Execute subdomain discovery task."""
        domain = task.parameters.get('domain')
        methods = task.parameters.get('methods', ['dns', 'certificate', 'bruteforce'])
        
        if not domain:
            raise ValueError("Domain required for subdomain discovery")
        
        if not InputValidator.validate_domain(domain):
            raise ValueError(f"Invalid domain format: {domain}")
        
        results = {
            'domain': domain,
            'methods': methods,
            'subdomains': [],
            'start_time': datetime.utcnow().isoformat()
        }
        
        # DNS enumeration
        if 'dns' in methods:
            dns_subdomains = await self.dns_enumerator.enumerate_subdomains(domain)
            results['subdomains'].extend(dns_subdomains)
        
        # Certificate transparency logs
        if 'certificate' in methods:
            cert_subdomains = await self.subdomain_finder.find_from_certificates(domain)
            results['subdomains'].extend(cert_subdomains)
        
        # Bruteforce discovery
        if 'bruteforce' in methods:
            bf_subdomains = await self.subdomain_finder.bruteforce_subdomains(domain)
            results['subdomains'].extend(bf_subdomains)
        
        # Remove duplicates and validate
        unique_subdomains = list(set(results['subdomains']))
        valid_subdomains = [
            sub for sub in unique_subdomains 
            if InputValidator.validate_domain(sub)
        ]
        
        results['subdomains'] = valid_subdomains
        results['total_found'] = len(valid_subdomains)
        results['end_time'] = datetime.utcnow().isoformat()
        
        return results
    
    async def _execute_web_analysis(self, task: AgentTask) -> Dict[str, Any]:
        """Execute web application analysis."""
        url = task.parameters.get('url')
        depth = task.parameters.get('depth', 2)
        
        if not url:
            raise ValueError("URL required for web analysis")
        
        if not InputValidator.validate_url(url):
            raise ValueError(f"Invalid URL format: {url}")
        
        results = {
            'url': url,
            'depth': depth,
            'start_time': datetime.utcnow().isoformat()
        }
        
        # HTTP analysis
        http_analysis = await self.http_analyzer.analyze_target(url)
        results['http_analysis'] = http_analysis
        
        # Web crawling
        crawl_results = await self.web_crawler.crawl_site(url, depth)
        results['crawl_results'] = crawl_results
        
        # Technology detection
        tech_stack = await self.http_analyzer.detect_technologies(url)
        results['technology_stack'] = tech_stack
        
        # Security headers analysis
        security_headers = await self.http_analyzer.analyze_security_headers(url)
        results['security_headers'] = security_headers
        
        results['end_time'] = datetime.utcnow().isoformat()
        return results
    
    async def _execute_dns_enumeration(self, task: AgentTask) -> Dict[str, Any]:
        """Execute DNS enumeration task."""
        domain = task.parameters.get('domain')
        record_types = task.parameters.get('record_types', ['A', 'AAAA', 'MX', 'NS', 'TXT'])
        
        if not domain:
            raise ValueError("Domain required for DNS enumeration")
        
        results = {
            'domain': domain,
            'record_types': record_types,
            'dns_records': {},
            'start_time': datetime.utcnow().isoformat()
        }
        
        for record_type in record_types:
            try:
                records = await self.dns_enumerator.query_records(domain, record_type)
                results['dns_records'][record_type] = records
            except Exception as e:
                self.logger.error(f"Failed to query {record_type} records for {domain}: {e}")
                results['dns_records'][record_type] = {'error': str(e)}
        
        # DNS zone transfer attempt
        zone_transfer = await self.dns_enumerator.attempt_zone_transfer(domain)
        results['zone_transfer'] = zone_transfer
        
        results['end_time'] = datetime.utcnow().isoformat()
        return results
    
    async def _execute_comprehensive_recon(self, task: AgentTask) -> Dict[str, Any]:
        """Execute comprehensive reconnaissance combining multiple techniques."""
        target = task.parameters.get('target')
        
        if not target:
            raise ValueError("Target required for comprehensive reconnaissance")
        
        results = {
            'target': target,
            'start_time': datetime.utcnow().isoformat(),
            'phases': {}
        }
        
        # Phase 1: Initial discovery
        self.logger.info(f"Phase 1: Initial discovery for {target}")
        if InputValidator.validate_domain(target):
            # Domain-based reconnaissance
            subdomain_task = AgentTask(
                id=str(uuid.uuid4()),
                name="subdomain_discovery",
                description=f"Discover subdomains for {target}",
                parameters={'domain': target, 'methods': ['dns', 'certificate']}
            )
            subdomain_results = await self._execute_subdomain_discovery(subdomain_task)
            results['phases']['subdomain_discovery'] = subdomain_results
            
            # Collect all targets (domain + subdomains)
            all_targets = [target] + subdomain_results.get('subdomains', [])
        else:
            all_targets = [target]
        
        # Phase 2: Port scanning
        self.logger.info(f"Phase 2: Port scanning {len(all_targets)} targets")
        port_scan_task = AgentTask(
            id=str(uuid.uuid4()),
            name="port_scan",
            description=f"Port scan for {len(all_targets)} targets",
            parameters={'targets': all_targets, 'profile': 'comprehensive'}
        )
        port_results = await self._execute_port_scan(port_scan_task)
        results['phases']['port_scanning'] = port_results
        
        # Phase 3: Service enumeration for discovered services
        self.logger.info("Phase 3: Service enumeration")
        service_results = {}
        
        for target_name, target_data in port_results.get('results', {}).items():
            if target_data.get('status') == 'completed':
                open_ports = target_data.get('open_ports', [])
                if open_ports:
                    service_task = AgentTask(
                        id=str(uuid.uuid4()),
                        name="service_enumeration",
                        description=f"Enumerate services for {target_name}",
                        parameters={'target': target_name, 'ports': open_ports}
                    )
                    service_result = await self._execute_service_enumeration(service_task)
                    service_results[target_name] = service_result
        
        results['phases']['service_enumeration'] = service_results
        
        # Phase 4: Web analysis for HTTP services
        self.logger.info("Phase 4: Web application analysis")
        web_results = {}
        
        for target_name, target_data in port_results.get('results', {}).items():
            if target_data.get('status') == 'completed':
                services = target_data.get('services', {})
                for port, service_info in services.items():
                    if 'http' in service_info.get('service', '').lower():
                        protocol = 'https' if 'ssl' in service_info.get('service', '').lower() else 'http'
                        url = f"{protocol}://{target_name}:{port}"
                        
                        import uuid
                        web_task = AgentTask(
                            id=str(uuid.uuid4()),
                            name="web_analysis",
                            description=f"Analyze web application at {url}",
                            parameters={'url': url, 'depth': 1}
                        )
                        web_result = await self._execute_web_analysis(web_task)
                        web_results[url] = web_result
        
        results['phases']['web_analysis'] = web_results
        
        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._generate_comprehensive_summary(results)
        
        return results
    
    async def _store_scan_findings(self, target: str, scan_result: Dict[str, Any]) -> None:
        """Store scan findings in knowledge base."""
        try:
            # Extract and store discovered services
            services = scan_result.get('services', {})
            for port, service_info in services.items():
                service_record = {
                    'target': target,
                    'port': port,
                    'service': service_info.get('service', 'unknown'),
                    'version': service_info.get('version', ''),
                    'state': service_info.get('state', 'unknown'),
                    'discovered_at': datetime.utcnow().isoformat(),
                    'scan_id': task.id if hasattr(self, 'current_task') and self.current_task else None
                }
                
                # Store in knowledge base (simplified - in real implementation,
                # you'd have a proper service collection)
                self.logger.debug(f"Storing service finding: {target}:{port} - {service_info.get('service')}")
            
            # Store potential vulnerabilities
            vulnerabilities = scan_result.get('vulnerabilities', [])
            for vuln in vulnerabilities:
                # Create vulnerability record and store
                vuln_record = {
                    'name': vuln.get('name', 'Unknown Vulnerability'),
                    'description': vuln.get('description', ''),
                    'severity': vuln.get('severity', 'medium'),
                    'category': 'network',
                    'affected_systems': [target],
                    'discovered_at': datetime.utcnow().isoformat(),
                    'metadata': {
                        'port': vuln.get('port'),
                        'service': vuln.get('service'),
                        'scan_method': 'nmap'
                    }
                }
                
                self.logger.info(f"Potential vulnerability found: {vuln_record['name']} on {target}")
                
        except Exception as e:
            self.logger.error(f"Failed to store scan findings: {e}")
    
    async def _analyze_service_vulnerabilities(self, target: str, port: int, 
                                             service_info: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze service for known vulnerabilities."""
        try:
            service_name = service_info.get('service', '').lower()
            version = service_info.get('version', '')
            
            # Search knowledge base for known vulnerabilities
            query = f"{service_name} {version}"
            similar_vulns = knowledge_base.search_vulnerabilities(query, limit=5)
            
            analysis = {
                'service': service_name,
                'version': version,
                'potential_vulnerabilities': [],
                'risk_score': 0.0,
                'recommendations': []
            }
            
            for vuln in similar_vulns:
                analysis['potential_vulnerabilities'].append({
                    'id': vuln.id,
                    'name': vuln.name,
                    'severity': vuln.severity,
                    'description': vuln.description[:200] + '...' if len(vuln.description) > 200 else vuln.description
                })
            
            # Calculate risk score
            severity_weights = {'critical': 10, 'high': 7, 'medium': 4, 'low': 1}
            total_score = sum(severity_weights.get(v.severity.lower(), 0) for v in similar_vulns)
            analysis['risk_score'] = min(total_score / 10.0, 10.0)  # Normalize to 0-10
            
            # Generate recommendations
            if analysis['risk_score'] > 7:
                analysis['recommendations'].append("Immediate patching required")
                analysis['recommendations'].append("Consider isolating this service")
            elif analysis['risk_score'] > 4:
                analysis['recommendations'].append("Schedule patching within 30 days")
                analysis['recommendations'].append("Monitor service logs for suspicious activity")
            else:
                analysis['recommendations'].append("Regular monitoring recommended")
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"Failed to analyze service vulnerabilities: {e}")
            return {'error': str(e)}
    
    def _generate_scan_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate summary of scan results."""
        summary = {
            'total_targets': len(results.get('targets', [])),
            'successful_scans': 0,
            'failed_scans': 0,
            'total_open_ports': 0,
            'unique_services': set(),
            'high_risk_findings': 0,
            'recommendations': []
        }
        
        for target, target_results in results.get('results', {}).items():
            if target_results.get('status') == 'completed':
                summary['successful_scans'] += 1
                summary['total_open_ports'] += len(target_results.get('open_ports', []))
                
                # Collect unique services
                services = target_results.get('services', {})
                for service_info in services.values():
                    service_name = service_info.get('service', 'unknown')
                    summary['unique_services'].add(service_name)
                
                # Count high-risk findings
                vulnerabilities = target_results.get('vulnerabilities', [])
                high_risk = [v for v in vulnerabilities if v.get('severity', '').lower() in ['critical', 'high']]
                summary['high_risk_findings'] += len(high_risk)
            else:
                summary['failed_scans'] += 1
        
        summary['unique_services'] = list(summary['unique_services'])
        
        # Generate recommendations
        if summary['high_risk_findings'] > 0:
            summary['recommendations'].append(f"Address {summary['high_risk_findings']} high-risk findings immediately")
        
        if summary['total_open_ports'] > 50:
            summary['recommendations'].append("Consider reducing attack surface by closing unnecessary ports")
        
        if 'ftp' in summary['unique_services'] or 'telnet' in summary['unique_services']:
            summary['recommendations'].append("Replace insecure protocols (FTP, Telnet) with secure alternatives")
        
        return summary
    
    def _generate_comprehensive_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive reconnaissance summary."""
        summary = {
            'target': results.get('target'),
            'total_phases': len(results.get('phases', {})),
            'discovery_stats': {},
            'risk_assessment': {},
            'key_findings': [],
            'next_steps': []
        }
        
        phases = results.get('phases', {})
        
        # Subdomain discovery stats
        if 'subdomain_discovery' in phases:
            subdomain_data = phases['subdomain_discovery']
            summary['discovery_stats']['subdomains_found'] = subdomain_data.get('total_found', 0)
        
        # Port scanning stats
        if 'port_scanning' in phases:
            port_data = phases['port_scanning']
            port_summary = port_data.get('summary', {})
            summary['discovery_stats'].update({
                'targets_scanned': port_summary.get('successful_scans', 0),
                'total_open_ports': port_summary.get('total_open_ports', 0),
                'unique_services': len(port_summary.get('unique_services', []))
            })
        
        # Risk assessment
        total_high_risk = 0
        if 'port_scanning' in phases:
            port_summary = phases['port_scanning'].get('summary', {})
            total_high_risk += port_summary.get('high_risk_findings', 0)
        
        summary['risk_assessment'] = {
            'overall_risk': 'HIGH' if total_high_risk > 5 else 'MEDIUM' if total_high_risk > 0 else 'LOW',
            'high_risk_findings': total_high_risk,
            'attack_surface_score': min(summary['discovery_stats'].get('total_open_ports', 0) / 10, 10)
        }
        
        # Key findings
        if summary['discovery_stats'].get('subdomains_found', 0) > 10:
            summary['key_findings'].append("Large subdomain footprint discovered")
        
        if summary['discovery_stats'].get('total_open_ports', 0) > 20:
            summary['key_findings'].append("Extensive open port exposure detected")
        
        # Next steps
        if total_high_risk > 0:
            summary['next_steps'].append("Proceed with vulnerability assessment")
            summary['next_steps'].append("Prioritize high-risk findings for exploitation testing")
        
        summary['next_steps'].append("Generate detailed reconnaissance report")
        
        return summary
    
    async def generate_recon_report(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed reconnaissance report."""
        report = {
            'report_id': str(uuid.uuid4()),
            'generated_at': datetime.utcnow().isoformat(),
            'target': scan_results.get('target'),
            'scan_duration': self._calculate_duration(scan_results),
            'executive_summary': '',
            'technical_findings': {},
            'risk_matrix': {},
            'recommendations': []
        }
        
        # Generate executive summary
        summary = scan_results.get('summary', {})
        report['executive_summary'] = f"""
        Reconnaissance completed for target {report['target']}. 
        Discovered {summary.get('total_open_ports', 0)} open ports across 
        {summary.get('successful_scans', 0)} accessible hosts. 
        Identified {len(summary.get('unique_services', []))} unique services.
        Risk level: {summary.get('risk_assessment', {}).get('overall_risk', 'UNKNOWN')}.
        """
        
        # Technical findings
        report['technical_findings'] = {
            'network_topology': self._analyze_network_topology(scan_results),
            'service_inventory': self._create_service_inventory(scan_results),
            'security_posture': self._assess_security_posture(scan_results)
        }
        
        return report
    
    def _calculate_duration(self, results: Dict[str, Any]) -> float:
        """Calculate scan duration in seconds."""
        try:
            start_time = datetime.fromisoformat(results.get('start_time', ''))
            end_time = datetime.fromisoformat(results.get('end_time', ''))
            return (end_time - start_time).total_seconds()
        except:
            return 0.0
    
    def _analyze_network_topology(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze network topology from scan results."""
        topology = {
            'subnets_identified': [],
            'network_segments': [],
            'potential_gateways': [],
            'isolated_hosts': []
        }
        
        # Analyze IP ranges and subnets
        targets = results.get('targets', [])
        for target in targets:
            if InputValidator.validate_ip_address(target):
                # Extract subnet information
                ip_parts = target.split('.')
                subnet = '.'.join(ip_parts[:3]) + '.0/24'
                if subnet not in topology['subnets_identified']:
                    topology['subnets_identified'].append(subnet)
        
        return topology
    
    def _create_service_inventory(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Create comprehensive service inventory."""
        inventory = []
        
        scan_results = results.get('results', {})
        for target, target_data in scan_results.items():
            if target_data.get('status') == 'completed':
                services = target_data.get('services', {})
                for port, service_info in services.items():
                    inventory.append({
                        'target': target,
                        'port': port,
                        'service': service_info.get('service', 'unknown'),
                        'version': service_info.get('version', ''),
                        'state': service_info.get('state', 'unknown'),
                        'risk_level': self._assess_service_risk(service_info)
                    })
        
        return inventory
    
    def _assess_service_risk(self, service_info: Dict[str, Any]) -> str:
        """Assess risk level of a service."""
        service_name = service_info.get('service', '').lower()
        version = service_info.get('version', '')
        
        # High-risk services
        high_risk_services = ['ftp', 'telnet', 'rsh', 'rlogin', 'tftp']
        if any(risky in service_name for risky in high_risk_services):
            return 'HIGH'
        
        # Medium-risk services
        medium_risk_services = ['ssh', 'rdp', 'vnc', 'snmp']
        if any(risky in service_name for risky in medium_risk_services):
            return 'MEDIUM'
        
        # Check for outdated versions (simplified)
        if version and any(old in version.lower() for old in ['1.0', '2.0', '2.1']):
            return 'HIGH'
        
        return 'LOW'
    
    def _assess_security_posture(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Assess overall security posture."""
        posture = {
            'score': 0,
            'grade': 'F',
            'strengths': [],
            'weaknesses': [],
            'critical_issues': []
        }
        
        # Calculate security score (0-100)
        score = 100
        
        summary = results.get('summary', {})
        high_risk_findings = summary.get('high_risk_findings', 0)
        total_open_ports = summary.get('total_open_ports', 0)
        
        # Deduct points for high-risk findings
        score -= high_risk_findings * 15
        
        # Deduct points for excessive open ports
        if total_open_ports > 50:
            score -= 20
        elif total_open_ports > 20:
            score -= 10
        
        # Deduct points for insecure services
        unique_services = summary.get('unique_services', [])
        insecure_services = ['ftp', 'telnet', 'rsh', 'tftp']
        for service in insecure_services:
            if service in unique_services:
                score -= 25
                posture['critical_issues'].append(f"Insecure service detected: {service}")
        
        # Ensure score is within bounds
        score = max(0, min(100, score))
        posture['score'] = score
        
        # Assign grade
        if score >= 90:
            posture['grade'] = 'A'
        elif score >= 80:
            posture['grade'] = 'B'
        elif score >= 70:
            posture['grade'] = 'C'
        elif score >= 60:
            posture['grade'] = 'D'
        else:
            posture['grade'] = 'F'
        
        # Identify strengths and weaknesses
        if total_open_ports < 10:
            posture['strengths'].append("Minimal attack surface")
        
        if high_risk_findings == 0:
            posture['strengths'].append("No immediate high-risk vulnerabilities")
        
        if total_open_ports > 30:
            posture['weaknesses'].append("Large attack surface")
        
        if 'ssh' not in unique_services and 'rdp' not in unique_services:
            posture['weaknesses'].append("No secure remote access detected")
        
        return posture