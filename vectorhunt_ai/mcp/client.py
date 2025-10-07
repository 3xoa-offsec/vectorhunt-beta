"""
MCP Client for VectorHunt AI platform.
Handles communication with AI agents and tool orchestration.
"""

import asyncio
import json
from typing import Dict, List, Any, Optional
import aiohttp

from vectorhunt_ai.utils.logging import get_logger
from vectorhunt_ai.config import config


class VectorHuntMCPClient:
    """MCP client for VectorHunt AI platform"""
    
    def __init__(self, server_url: str = None):
        self.logger = get_logger("mcp_client")
        self.server_url = server_url or f"http://{config.host}:{config.port}"
        self.session = None
        
    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()
    
    async def execute_scan(self, tool_name: str, target: str, 
                          parameters: Dict[str, Any] = None) -> Dict[str, Any]:
        """Execute security scan using specified tool"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            endpoint_map = {
                "nmap": "/api/scans/nmap",
                "nuclei": "/api/scans/nuclei",
                "gobuster": "/api/scans/gobuster",
                "prowler": "/api/cloud/prowler/scan",
                "trivy": "/api/cloud/trivy/scan"
            }
            
            endpoint = endpoint_map.get(tool_name)
            if not endpoint:
                return {
                    "success": False,
                    "error": f"Unknown tool: {tool_name}"
                }
            
            # Prepare request data
            request_data = {"target": target}
            if parameters:
                request_data.update(parameters)
            
            # Make request
            url = f"{self.server_url}{endpoint}"
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                
                self.logger.info(f"Executed {tool_name} scan for {target}")
                return result
                
        except Exception as e:
            self.logger.error(f"Scan execution failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def get_scan_status(self, scan_id: str) -> Dict[str, Any]:
        """Get status of running scan"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/scans/{scan_id}/status"
            async with self.session.get(url) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"Get scan status failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def analyze_target(self, target: str) -> Dict[str, Any]:
        """Analyze target using intelligent decision engine"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/targets/analyze"
            async with self.session.post(url, json={"target": target}) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"Target analysis failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def create_attack_chain(self, target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """Create intelligent attack chain"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/targets/attack-chain"
            request_data = {
                "target": target,
                "objective": objective
            }
            
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"Attack chain creation failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def search_vulnerabilities(self, query: str, limit: int = 10) -> Dict[str, Any]:
        """Search vulnerabilities in knowledge base"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/knowledge-base/vulnerabilities/search"
            request_data = {
                "query": query,
                "limit": limit
            }
            
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"Vulnerability search failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def generate_report(self, target: str, report_type: str = "comprehensive",
                            format_type: str = "html") -> Dict[str, Any]:
        """Generate security assessment report"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/reports/generate"
            request_data = {
                "target": target,
                "report_type": report_type,
                "format": format_type
            }
            
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"Report generation failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def run_portswigger_test(self, lab_id: str, automated: bool = True) -> Dict[str, Any]:
        """Run PortSwigger lab test"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()
            
            url = f"{self.server_url}/api/benchmarks/portswigger/test/{lab_id}"
            request_data = {"automated": automated}
            
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result
                
        except Exception as e:
            self.logger.error(f"PortSwigger test failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def get_system_health(self) -> Dict[str, Any]:
        """Get comprehensive system health"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/health"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Health check failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }

    # ============================================================================
    # ADDITIONAL METHODS FOR MCP TOOLS
    # ============================================================================

    async def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/cache/stats"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Cache stats failed: {e}")
            return {"success": False, "error": str(e)}

    async def clear_cache(self) -> Dict[str, Any]:
        """Clear cache"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/cache/clear"
            async with self.session.post(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Cache clear failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_telemetry(self) -> Dict[str, Any]:
        """Get system telemetry"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/telemetry"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Telemetry failed: {e}")
            return {"success": False, "error": str(e)}

    async def list_processes(self) -> Dict[str, Any]:
        """List active processes"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/list"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"List processes failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_process_status(self, pid: int) -> Dict[str, Any]:
        """Get process status"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/status/{pid}"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Get process status failed: {e}")
            return {"success": False, "error": str(e)}

    async def terminate_process(self, pid: int) -> Dict[str, Any]:
        """Terminate process"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/terminate/{pid}"
            async with self.session.post(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Terminate process failed: {e}")
            return {"success": False, "error": str(e)}

    async def pause_process(self, pid: int) -> Dict[str, Any]:
        """Pause process"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/pause/{pid}"
            async with self.session.post(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Pause process failed: {e}")
            return {"success": False, "error": str(e)}

    async def resume_process(self, pid: int) -> Dict[str, Any]:
        """Resume process"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/resume/{pid}"
            async with self.session.post(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Resume process failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_process_dashboard(self) -> Dict[str, Any]:
        """Get process dashboard"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/processes/dashboard"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Process dashboard failed: {e}")
            return {"success": False, "error": str(e)}

    async def monitor_cve_feeds(self, hours: int = 24, severity_filter: str = "HIGH,CRITICAL",
                               keywords: str = "") -> Dict[str, Any]:
        """Monitor CVE feeds"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/cve-monitor"
            request_data = {
                "hours": hours,
                "severity_filter": severity_filter,
                "keywords": keywords
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"CVE monitoring failed: {e}")
            return {"success": False, "error": str(e)}

    async def generate_exploit_from_cve(self, cve_id: str, target_os: str = "",
                                       target_arch: str = "x64", exploit_type: str = "poc",
                                       evasion_level: str = "none") -> Dict[str, Any]:
        """Generate exploit from CVE"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/exploit-generate"
            request_data = {
                "cve_id": cve_id,
                "target_os": target_os,
                "target_arch": target_arch,
                "exploit_type": exploit_type,
                "evasion_level": evasion_level
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Exploit generation failed: {e}")
            return {"success": False, "error": str(e)}

    async def discover_attack_chains(self, target_software: str, attack_depth: int = 3,
                                    include_zero_days: bool = False) -> Dict[str, Any]:
        """Discover attack chains"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/attack-chains"
            request_data = {
                "target_software": target_software,
                "attack_depth": attack_depth,
                "include_zero_days": include_zero_days
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Attack chain discovery failed: {e}")
            return {"success": False, "error": str(e)}

    async def research_zero_day_opportunities(self, target_software: str, analysis_depth: str = "standard",
                                             source_code_url: str = "") -> Dict[str, Any]:
        """Research zero-day opportunities"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/zero-day-research"
            request_data = {
                "target_software": target_software,
                "analysis_depth": analysis_depth,
                "source_code_url": source_code_url
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Zero-day research failed: {e}")
            return {"success": False, "error": str(e)}

    async def correlate_threat_intelligence(self, indicators: str, timeframe: str = "30d",
                                           sources: str = "all") -> Dict[str, Any]:
        """Correlate threat intelligence"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/threat-feeds"
            request_data = {
                "indicators": indicators,
                "timeframe": timeframe,
                "sources": sources
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Threat intelligence correlation failed: {e}")
            return {"success": False, "error": str(e)}

    async def advanced_payload_generation(self, attack_type: str, target_context: str = "",
                                        evasion_level: str = "standard", custom_constraints: str = "") -> Dict[str, Any]:
        """Generate advanced payloads"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/advanced-payload-generation"
            request_data = {
                "attack_type": attack_type,
                "target_context": target_context,
                "evasion_level": evasion_level,
                "custom_constraints": custom_constraints
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Advanced payload generation failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_vulnerability_intelligence_dashboard(self) -> Dict[str, Any]:
        """Get vulnerability intelligence dashboard"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/vuln-intel/dashboard"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Vulnerability intelligence dashboard failed: {e}")
            return {"success": False, "error": str(e)}

    async def threat_hunting_assistant(self, target_environment: str, threat_indicators: str = "",
                                      hunt_focus: str = "general") -> Dict[str, Any]:
        """Threat hunting assistant"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/threat-hunting/assistant"
            request_data = {
                "target_environment": target_environment,
                "threat_indicators": threat_indicators,
                "hunt_focus": hunt_focus
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Threat hunting assistant failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_live_dashboard(self) -> Dict[str, Any]:
        """Get live dashboard"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/dashboard/live"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Live dashboard failed: {e}")
            return {"success": False, "error": str(e)}

    async def create_vulnerability_report(self, vulnerabilities: str, target: str = "",
                                        scan_type: str = "comprehensive") -> Dict[str, Any]:
        """Create vulnerability report"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/reports/vulnerability"
            request_data = {
                "vulnerabilities": vulnerabilities,
                "target": target,
                "scan_type": scan_type
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Vulnerability report creation failed: {e}")
            return {"success": False, "error": str(e)}

    async def format_tool_output_visual(self, tool_name: str, output: str, success: bool = True) -> Dict[str, Any]:
        """Format tool output visually"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/visual/tool-output"
            request_data = {
                "tool": tool_name,
                "output": output,
                "success": success
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Tool output formatting failed: {e}")
            return {"success": False, "error": str(e)}

    async def create_scan_summary(self, target: str, tools_used: str, vulnerabilities_found: int = 0,
                                 execution_time: float = 0.0, findings: str = "") -> Dict[str, Any]:
        """Create scan summary"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/reports/scan-summary"
            request_data = {
                "target": target,
                "tools_used": tools_used,
                "vulnerabilities_found": vulnerabilities_found,
                "execution_time": execution_time,
                "findings": findings
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Scan summary creation failed: {e}")
            return {"success": False, "error": str(e)}

    async def display_system_metrics(self) -> Dict[str, Any]:
        """Display system metrics"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/metrics/system"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"System metrics display failed: {e}")
            return {"success": False, "error": str(e)}

    async def analyze_target_intelligence(self, target: str) -> Dict[str, Any]:
        """Analyze target intelligence"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/analyze-target"
            request_data = {"target": target}
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Target intelligence analysis failed: {e}")
            return {"success": False, "error": str(e)}

    async def select_optimal_tools_ai(self, target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """Select optimal tools using AI"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/select-tools"
            request_data = {
                "target": target,
                "objective": objective
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI tool selection failed: {e}")
            return {"success": False, "error": str(e)}

    async def optimize_tool_parameters_ai(self, target: str, tool: str, context: str = "{}") -> Dict[str, Any]:
        """Optimize tool parameters using AI"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/optimize-parameters"
            request_data = {
                "target": target,
                "tool": tool,
                "context": context
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI parameter optimization failed: {e}")
            return {"success": False, "error": str(e)}

    async def create_attack_chain_ai(self, target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """Create AI-driven attack chain"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/create-attack-chain"
            request_data = {
                "target": target,
                "objective": objective
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI attack chain creation failed: {e}")
            return {"success": False, "error": str(e)}

    async def intelligent_smart_scan(self, target: str, objective: str = "comprehensive",
                                    max_tools: int = 5) -> Dict[str, Any]:
        """Execute intelligent smart scan"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/smart-scan"
            request_data = {
                "target": target,
                "objective": objective,
                "max_tools": max_tools
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Intelligent smart scan failed: {e}")
            return {"success": False, "error": str(e)}

    async def detect_technologies_ai(self, target: str) -> Dict[str, Any]:
        """Detect technologies using AI"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/technology-detection"
            request_data = {"target": target}
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI technology detection failed: {e}")
            return {"success": False, "error": str(e)}

    async def ai_reconnaissance_workflow(self, target: str, depth: str = "standard") -> Dict[str, Any]:
        """Execute AI reconnaissance workflow"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/reconnaissance-workflow"
            request_data = {
                "target": target,
                "depth": depth
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI reconnaissance workflow failed: {e}")
            return {"success": False, "error": str(e)}

    async def ai_vulnerability_assessment(self, target: str, focus_areas: str = "all") -> Dict[str, Any]:
        """Perform AI vulnerability assessment"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/intelligence/vulnerability-assessment"
            request_data = {
                "target": target,
                "focus_areas": focus_areas
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI vulnerability assessment failed: {e}")
            return {"success": False, "error": str(e)}

    # Bug bounty workflow methods
    async def bugbounty_reconnaissance_workflow(self, domain: str, scope: str = "", out_of_scope: str = "",
                                              program_type: str = "web") -> Dict[str, Any]:
        """Bug bounty reconnaissance workflow"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/reconnaissance-workflow"
            request_data = {
                "domain": domain,
                "scope": scope,
                "out_of_scope": out_of_scope,
                "program_type": program_type
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty reconnaissance workflow failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_vulnerability_hunting(self, domain: str, priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                             bounty_range: str = "unknown") -> Dict[str, Any]:
        """Bug bounty vulnerability hunting"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/vulnerability-hunting-workflow"
            request_data = {
                "domain": domain,
                "priority_vulns": priority_vulns,
                "bounty_range": bounty_range
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty vulnerability hunting failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_business_logic_testing(self, domain: str, program_type: str = "web") -> Dict[str, Any]:
        """Bug bounty business logic testing"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/business-logic-workflow"
            request_data = {
                "domain": domain,
                "program_type": program_type
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty business logic testing failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_osint_gathering(self, domain: str) -> Dict[str, Any]:
        """Bug bounty OSINT gathering"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/osint-workflow"
            request_data = {"domain": domain}
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty OSINT gathering failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_file_upload_testing(self, target_url: str) -> Dict[str, Any]:
        """Bug bounty file upload testing"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/file-upload-testing"
            request_data = {"target_url": target_url}
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty file upload testing failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_comprehensive_assessment(self, domain: str, scope: str = "",
                                                priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                                include_osint: bool = True,
                                                include_business_logic: bool = True) -> Dict[str, Any]:
        """Bug bounty comprehensive assessment"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/comprehensive-assessment"
            request_data = {
                "domain": domain,
                "scope": scope,
                "priority_vulns": priority_vulns,
                "include_osint": include_osint,
                "include_business_logic": include_business_logic
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty comprehensive assessment failed: {e}")
            return {"success": False, "error": str(e)}

    async def bugbounty_authentication_bypass_testing(self, target_url: str, auth_type: str = "form") -> Dict[str, Any]:
        """Bug bounty authentication bypass testing"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/bugbounty/auth-bypass-testing"
            request_data = {
                "target_url": target_url,
                "auth_type": auth_type
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Bug bounty authentication bypass testing failed: {e}")
            return {"success": False, "error": str(e)}

    # HTTP framework and browser agent methods
    async def http_framework_test(self, url: str, method: str = "GET", data: dict = {},
                                 headers: dict = {}, cookies: dict = {}, action: str = "request") -> Dict[str, Any]:
        """HTTP framework test"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url_endpoint = f"{self.server_url}/api/tools/http-framework"
            request_data = {
                "url": url,
                "method": method,
                "data": data,
                "headers": headers,
                "cookies": cookies,
                "action": action
            }
            async with self.session.post(url_endpoint, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"HTTP framework test failed: {e}")
            return {"success": False, "error": str(e)}

    async def browser_agent_inspect(self, url: str, headless: bool = True, wait_time: int = 5,
                                   action: str = "navigate", proxy_port: int = None,
                                   active_tests: bool = False) -> Dict[str, Any]:
        """Browser agent inspection"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url_endpoint = f"{self.server_url}/api/tools/browser-agent"
            request_data = {
                "url": url,
                "headless": headless,
                "wait_time": wait_time,
                "action": action,
                "proxy_port": proxy_port,
                "active_tests": active_tests
            }
            async with self.session.post(url_endpoint, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Browser agent inspection failed: {e}")
            return {"success": False, "error": str(e)}

    async def burpsuite_alternative_scan(self, target: str, scan_type: str = "comprehensive",
                                        headless: bool = True, max_depth: int = 3,
                                        max_pages: int = 50) -> Dict[str, Any]:
        """Burp Suite alternative scan"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/tools/burpsuite-alternative"
            request_data = {
                "target": target,
                "scan_type": scan_type,
                "headless": headless,
                "max_depth": max_depth,
                "max_pages": max_pages
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Burp Suite alternative scan failed: {e}")
            return {"success": False, "error": str(e)}

    # Error handling methods
    async def error_handling_statistics(self) -> Dict[str, Any]:
        """Error handling statistics"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/error-handling/statistics"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Error handling statistics failed: {e}")
            return {"success": False, "error": str(e)}

    async def test_error_recovery(self, tool_name: str, error_type: str = "timeout",
                                 target: str = "example.com") -> Dict[str, Any]:
        """Test error recovery"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/error-handling/test-recovery"
            request_data = {
                "tool_name": tool_name,
                "error_type": error_type,
                "target": target
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Error recovery test failed: {e}")
            return {"success": False, "error": str(e)}

    # ============================================================================
    # AGENT METHODS
    # ============================================================================

    async def list_agents(self) -> Dict[str, Any]:
        """List all agents"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"List agents failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_agent_status(self, agent_id: str) -> Dict[str, Any]:
        """Get agent status"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/{agent_id}"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Get agent status failed: {e}")
            return {"success": False, "error": str(e)}

    async def create_agent_task(self, agent_id: str, task_name: str, description: str = "",
                               parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> Dict[str, Any]:
        """Create agent task"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/{agent_id}/tasks"
            request_data = {
                "name": task_name,
                "description": description,
                "parameters": parameters,
                "priority": priority,
                "timeout": timeout
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Create agent task failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """Get task status"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/tasks/{task_id}"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Get task status failed: {e}")
            return {"success": False, "error": str(e)}

    async def distribute_task_to_agent(self, capability: str, task_name: str, description: str = "",
                                     parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> Dict[str, Any]:
        """Distribute task to agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": capability,
                "name": task_name,
                "description": description,
                "parameters": parameters,
                "priority": priority,
                "timeout": timeout
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Distribute task failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_agent_capabilities(self) -> Dict[str, Any]:
        """Get agent capabilities"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/capabilities"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Get agent capabilities failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_recon_agent(self, target: str, recon_type: str = "comprehensive",
                                depth: str = "standard") -> Dict[str, Any]:
        """Execute reconnaissance agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "reconnaissance",
                "name": f"Reconnaissance of {target}",
                "description": f"Execute {recon_type} reconnaissance on {target}",
                "parameters": json.dumps({
                    "target": target,
                    "recon_type": recon_type,
                    "depth": depth
                }),
                "priority": 1,
                "timeout": 1800
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute recon agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_exploit_agent(self, target: str, exploit_type: str = "auto",
                                  safe_mode: bool = True) -> Dict[str, Any]:
        """Execute exploitation agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "exploitation",
                "name": f"Exploitation of {target}",
                "description": f"Execute {exploit_type} exploitation on {target}",
                "parameters": json.dumps({
                    "target": target,
                    "exploit_type": exploit_type,
                    "safe_mode": safe_mode
                }),
                "priority": 2,
                "timeout": 3600
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute exploit agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_report_agent(self, scan_results: str, target: str,
                                 report_format: str = "html") -> Dict[str, Any]:
        """Execute reporting agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "reporting",
                "name": f"Report generation for {target}",
                "description": f"Generate {report_format} report for {target}",
                "parameters": json.dumps({
                    "scan_results": scan_results,
                    "target": target,
                    "report_format": report_format
                }),
                "priority": 1,
                "timeout": 600
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute report agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_espm_agent(self, target: str, assessment_type: str = "comprehensive",
                               compliance_frameworks: str = "nist,iso27001") -> Dict[str, Any]:
        """Execute ESPM agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "compliance",
                "name": f"ESPM assessment of {target}",
                "description": f"Execute {assessment_type} ESPM assessment on {target}",
                "parameters": json.dumps({
                    "target": target,
                    "assessment_type": assessment_type,
                    "compliance_frameworks": compliance_frameworks
                }),
                "priority": 1,
                "timeout": 1800
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute ESPM agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_forensics_agent(self, target: str, evidence_type: str = "memory",
                                    analysis_depth: str = "standard") -> Dict[str, Any]:
        """Execute forensics agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "forensics",
                "name": f"Forensics analysis of {target}",
                "description": f"Execute {analysis_depth} forensics analysis on {target}",
                "parameters": json.dumps({
                    "target": target,
                    "evidence_type": evidence_type,
                    "analysis_depth": analysis_depth
                }),
                "priority": 2,
                "timeout": 3600
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute forensics agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_compliance_agent(self, target: str, frameworks: str = "nist,gdpr,hipaa",
                                     assessment_scope: str = "full") -> Dict[str, Any]:
        """Execute compliance agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "compliance",
                "name": f"Compliance assessment of {target}",
                "description": f"Execute {assessment_scope} compliance assessment on {target}",
                "parameters": json.dumps({
                    "target": target,
                    "frameworks": frameworks,
                    "assessment_scope": assessment_scope
                }),
                "priority": 1,
                "timeout": 1800
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute compliance agent failed: {e}")
            return {"success": False, "error": str(e)}

    async def execute_threat_intelligence_agent(self, indicators: str, analysis_type: str = "comprehensive",
                                               time_range: str = "30d") -> Dict[str, Any]:
        """Execute threat intelligence agent"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/agents/distribute"
            request_data = {
                "capability": "threat_intelligence",
                "name": f"Threat intelligence analysis",
                "description": f"Execute {analysis_type} threat intelligence analysis",
                "parameters": json.dumps({
                    "indicators": indicators,
                    "analysis_type": analysis_type,
                    "time_range": time_range
                }),
                "priority": 2,
                "timeout": 1800
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Execute threat intelligence agent failed: {e}")
            return {"success": False, "error": str(e)}

    # ============================================================================
    # ADVANCED AI METHODS
    # ============================================================================

    async def reinforcement_learn(self, scan_result: str) -> Dict[str, Any]:
        """Reinforcement learning from scan results"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/reinforcement/learn"
            request_data = {"scan_result": scan_result}
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Reinforcement learning failed: {e}")
            return {"success": False, "error": str(e)}

    async def reinforcement_optimize(self, available_tools: str, context: str = "{}") -> Dict[str, Any]:
        """Reinforcement learning optimization"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/reinforcement/optimize"
            request_data = {
                "available_tools": available_tools,
                "context": context
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Reinforcement optimization failed: {e}")
            return {"success": False, "error": str(e)}

    async def predictive_analyze(self, target: str, target_info: str = "{}") -> Dict[str, Any]:
        """Predictive vulnerability analysis"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/predictive/analyze"
            request_data = {
                "target": target,
                "target_info": target_info
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Predictive analysis failed: {e}")
            return {"success": False, "error": str(e)}

    async def neural_optimize(self, tool_name: str, target_info: str = "{}",
                             current_params: str = "{}") -> Dict[str, Any]:
        """Neural network optimization"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/neural/optimize"
            request_data = {
                "tool_name": tool_name,
                "target_info": target_info,
                "current_parameters": current_params
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Neural optimization failed: {e}")
            return {"success": False, "error": str(e)}

    async def threat_intelligence_analyze(self, target: str, indicators: str = "[]") -> Dict[str, Any]:
        """AI-powered threat intelligence analysis"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/threat-intelligence/analyze"
            request_data = {
                "target": target,
                "indicators": indicators
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Threat intelligence analysis failed: {e}")
            return {"success": False, "error": str(e)}

    async def train_ai_models(self, model_type: str = "all", training_data: str = "[]") -> Dict[str, Any]:
        """Train AI models"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/train"
            request_data = {
                "model_type": model_type,
                "training_data": training_data
            }
            async with self.session.post(url, json=request_data) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"AI model training failed: {e}")
            return {"success": False, "error": str(e)}

    async def get_ai_stats(self) -> Dict[str, Any]:
        """Get AI system statistics"""
        try:
            if not self.session:
                self.session = aiohttp.ClientSession()

            url = f"{self.server_url}/api/ai/stats"
            async with self.session.get(url) as response:
                result = await response.json()
                return result

        except Exception as e:
            self.logger.error(f"Get AI stats failed: {e}")
            return {"success": False, "error": str(e)}