"""
MCP Server main entry point for VectorHunt AI platform.
Provides Model Context Protocol server for AI agent integration.
"""

import sys
import asyncio
import time
import aiohttp
from pathlib import Path
from typing import Dict, Any

# Add project root to path for imports
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

# Try to import Rich for enhanced output
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False

try:
    from mcp.server.fastmcp import FastMCP
    MCP_AVAILABLE = True
except ImportError:
    MCP_AVAILABLE = False
    print("FastMCP not available. Install with: pip install mcp")
    sys.exit(1)

from vectorhunt_ai.utils.logging import get_logger
from vectorhunt_ai.mcp.client import VectorHuntMCPClient
from vectorhunt_ai.mcp.adapters import adapter_manager
from vectorhunt_ai.mcp.streaming_mcp import create_streaming_mcp_server

logger = get_logger("mcp_server")


def setup_mcp_server(server_url: str = "http://localhost:8080") -> FastMCP:
    """Setup MCP server with VectorHunt AI tools"""
    
    if not MCP_AVAILABLE:
        raise ImportError("MCP not available. Install with: pip install mcp")
    
    mcp = FastMCP("vectorhunt-ai")
    client = VectorHuntMCPClient(server_url)
    
    @mcp.tool()
    async def analyze_target(target: str) -> Dict[str, Any]:
        """
        Analyze target using VectorHunt AI intelligent decision engine.
        
        Args:
            target: Target URL, IP address, or domain to analyze
            
        Returns:
            Comprehensive target profile with technology detection and risk assessment
        """
        async with client:
            result = await client.analyze_target(target)
            logger.info(f"Target analysis completed for {target}")
            return result
    
    @mcp.tool()
    async def nmap_scan(target: str, scan_type: str = "-sV", ports: str = "") -> Dict[str, Any]:
        """
        Execute Nmap network scan with intelligent parameter optimization.
        
        Args:
            target: Target IP address or hostname
            scan_type: Nmap scan type (e.g., -sV for version detection)
            ports: Specific ports to scan (optional)
            
        Returns:
            Network scan results with discovered services and vulnerabilities
        """
        async with client:
            parameters = {
                "scan_type": scan_type,
                "ports": ports
            }
            result = await client.execute_scan("nmap", target, parameters)
            logger.info(f"Nmap scan completed for {target}")
            return result
    
    @mcp.tool()
    async def nuclei_scan(target: str, severity: str = "critical,high,medium", 
                         tags: str = "") -> Dict[str, Any]:
        """
        Execute Nuclei vulnerability scan with AI-optimized templates.
        
        Args:
            target: Target URL or IP address
            severity: Vulnerability severity filter (critical,high,medium,low,info)
            tags: Template tags to include (optional)
            
        Returns:
            Vulnerability scan results with detailed findings
        """
        async with client:
            parameters = {
                "severity": severity,
                "tags": tags
            }
            result = await client.execute_scan("nuclei", target, parameters)
            logger.info(f"Nuclei scan completed for {target}")
            return result
    
    @mcp.tool()
    async def gobuster_scan(url: str, mode: str = "dir", 
                           wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> Dict[str, Any]:
        """
        Execute Gobuster directory/file discovery scan.
        
        Args:
            url: Target URL
            mode: Scan mode (dir, dns, fuzz, vhost)
            wordlist: Wordlist file path
            
        Returns:
            Directory/file discovery results
        """
        async with client:
            parameters = {
                "mode": mode,
                "wordlist": wordlist
            }
            result = await client.execute_scan("gobuster", url, parameters)
            logger.info(f"Gobuster scan completed for {url}")
            return result
    
    @mcp.tool()
    async def prowler_scan(provider: str = "aws", profile: str = "default", 
                          region: str = "") -> Dict[str, Any]:
        """
        Execute Prowler cloud security assessment.
        
        Args:
            provider: Cloud provider (aws, azure, gcp)
            profile: Cloud provider profile
            region: Specific region to scan
            
        Returns:
            Cloud security assessment results
        """
        async with client:
            parameters = {
                "provider": provider,
                "profile": profile,
                "region": region
            }
            result = await client.execute_scan("prowler", f"{provider}:{profile}", parameters)
            logger.info(f"Prowler scan completed for {provider}:{profile}")
            return result
    
    @mcp.tool()
    async def trivy_scan(target: str, scan_type: str = "image", 
                        severity: str = "HIGH,CRITICAL") -> Dict[str, Any]:
        """
        Execute Trivy container/filesystem vulnerability scan.
        
        Args:
            target: Target image name or filesystem path
            scan_type: Type of scan (image, fs, repo)
            severity: Severity filter (UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL)
            
        Returns:
            Container/filesystem vulnerability scan results
        """
        async with client:
            parameters = {
                "scan_type": scan_type,
                "severity": severity
            }
            result = await client.execute_scan("trivy", target, parameters)
            logger.info(f"Trivy scan completed for {target}")
            return result
    
    @mcp.tool()
    async def create_attack_chain(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Create intelligent attack chain using AI-driven tool selection.
        
        Args:
            target: Target for attack chain
            objective: Attack objective (comprehensive, quick, stealth)
            
        Returns:
            AI-generated attack chain with success probability and time estimates
        """
        async with client:
            result = await client.create_attack_chain(target, objective)
            logger.info(f"Attack chain created for {target}")
            return result
    
    @mcp.tool()
    async def search_vulnerabilities(query: str, limit: int = 10) -> Dict[str, Any]:
        """
        Search vulnerabilities in VectorHunt AI knowledge base.
        
        Args:
            query: Search query for vulnerabilities
            limit: Maximum number of results
            
        Returns:
            Vulnerability search results with detailed information
        """
        async with client:
            result = await client.search_vulnerabilities(query, limit)
            logger.info(f"Vulnerability search completed for query: {query}")
            return result
    
    @mcp.tool()
    async def generate_report(target: str, report_type: str = "comprehensive",
                             format_type: str = "html") -> Dict[str, Any]:
        """
        Generate comprehensive security assessment report.
        
        Args:
            target: Target for report generation
            report_type: Type of report (comprehensive, executive, technical)
            format_type: Output format (html, pdf, json)
            
        Returns:
            Generated report information and download details
        """
        async with client:
            result = await client.generate_report(target, report_type, format_type)
            logger.info(f"Report generated for {target}")
            return result
    
    @mcp.tool()
    async def run_portswigger_lab(lab_id: str, automated: bool = True) -> Dict[str, Any]:
        """
        Run PortSwigger Web Security Academy lab test.
        
        Args:
            lab_id: PortSwigger lab identifier
            automated: Whether to run automated testing
            
        Returns:
            Lab test results with pass/fail status and findings
        """
        async with client:
            result = await client.run_portswigger_test(lab_id, automated)
            logger.info(f"PortSwigger lab test completed: {lab_id}")
            return result
    
    @mcp.tool()
    async def get_system_status() -> Dict[str, Any]:
        """
        Get comprehensive VectorHunt AI system status.

        Returns:
            System health, agent status, and performance metrics
        """
        async with client:
            result = await client.get_system_health()
            logger.info("System status retrieved")
            return result

    @mcp.tool()
    async def get_system_capabilities() -> Dict[str, Any]:
        """
        Get comprehensive list of all tools and agents available in VectorHunt AI.

        Returns:
            Complete inventory of security tools, agents, and capabilities organized by category
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/system/capabilities"
                api_url = f"{client.server_url}{endpoint}"
                async with client.session.get(api_url) as response:
                    result = await response.json()
                    logger.info("System capabilities retrieved")
                    return result

            except Exception as e:
                logger.error(f"System capabilities retrieval failed: {e}")
                return {
                    "success": False,
                    "error": str(e),
                    "message": "Failed to retrieve system capabilities"
                }
    
    @mcp.tool()
    async def http_security_analysis(url: str, comprehensive: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive HTTP security analysis.
        
        Args:
            url: Target URL for analysis
            comprehensive: Whether to perform comprehensive analysis
            
        Returns:
            HTTP security analysis results with vulnerability findings
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()
            
            try:
                endpoint = "/api/http/analyze"
                request_data = {"url": url, "comprehensive": comprehensive}
                
                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"HTTP security analysis completed for {url}")
                    return result
                    
            except Exception as e:
                logger.error(f"HTTP security analysis failed: {e}")
                return {
                    "success": False,
                    "error": str(e)
                }
    
    @mcp.tool()
    async def web_crawl_analysis(url: str, max_depth: int = 3, 
                                max_pages: int = 100) -> Dict[str, Any]:
        """
        Perform web crawling and endpoint discovery.
        
        Args:
            url: Target URL to crawl
            max_depth: Maximum crawling depth
            max_pages: Maximum pages to analyze
            
        Returns:
            Web crawling results with discovered endpoints and forms
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()
            
            try:
                endpoint = "/api/http/crawl"
                request_data = {
                    "url": url,
                    "max_depth": max_depth,
                    "max_pages": max_pages
                }
                
                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Web crawling completed for {url}")
                    return result
                    
            except Exception as e:
                logger.error(f"Web crawling failed: {e}")
                return {
                    "success": False,
                    "error": str(e)
                }
    
    @mcp.tool()
    async def browser_security_analysis(url: str, headless: bool = True) -> Dict[str, Any]:
        """
        Perform browser-based security analysis with dynamic testing.
        
        Args:
            url: Target URL for browser analysis
            headless: Whether to run browser in headless mode
            
        Returns:
            Browser-based security analysis with dynamic findings
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()
            
            try:
                endpoint = "/api/http/browser-analyze"
                request_data = {
                    "url": url,
                    "headless": headless
                }
                
                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Browser security analysis completed for {url}")
                    return result
                    
            except Exception as e:
                logger.error(f"Browser security analysis failed: {e}")
                return {
                    "success": False,
                    "error": str(e)
                }

    @mcp.tool()
    async def wayback_url_discovery(domain: str, limit: int = 1000) -> Dict[str, Any]:
        """
        Discover historical URLs using Wayback Machine for bug bounty hunting.
        
        Args:
            domain: Target domain for URL discovery
            limit: Maximum number of URLs to retrieve
            
        Returns:
            Historical URLs with timestamps and unique paths
        """
        async with client:
            wayback = WaybackMachine()
            result = await wayback.get_historical_urls(domain, limit)
            logger.info(f"Wayback URL discovery completed for {domain}")
            return result
    
    @mcp.tool()
    async def zap_security_scan(target_url: str, scan_type: str = "passive") -> Dict[str, Any]:
        """
        Execute OWASP ZAP security scan for comprehensive vulnerability assessment.
        
        Args:
            target_url: Target URL for ZAP scanning
            scan_type: Type of scan (passive, spider, active, full)
            
        Returns:
            ZAP scan results with vulnerability alerts and risk assessment
        """
        async with client:
            zap = ZAPScanner()
            
            # Start ZAP session
            session_result = await zap.start_zap_session()
            if not session_result.get("success"):
                return {
                    "success": False,
                    "error": f"ZAP connection failed: {session_result.get('error')}",
                    "note": "Make sure OWASP ZAP is running on localhost:8080"
                }
            
            # Execute scan based on type
            if scan_type == "passive":
                result = await zap.passive_scan(target_url)
            elif scan_type == "spider":
                result = await zap.spider_scan(target_url)
            elif scan_type == "active":
                result = await zap.active_scan(target_url)
            elif scan_type == "full":
                # Full scan: spider + active
                spider_result = await zap.spider_scan(target_url)
                active_result = await zap.active_scan(target_url)
                
                result = {
                    "success": spider_result.get("success") and active_result.get("success"),
                    "spider_result": spider_result,
                    "active_result": active_result,
                    "alerts": (spider_result.get("alerts", []) + active_result.get("alerts", []))
                }
            else:
                return {"success": False, "error": f"Unknown scan type: {scan_type}"}
            
            logger.info(f"ZAP {scan_type} scan completed for {target_url}")
            return result
    
    @mcp.tool()
    async def comprehensive_url_discovery(domain: str) -> Dict[str, Any]:
        """
        Comprehensive URL discovery using multiple tools (Wayback, GAU, etc.).

        Args:
            domain: Target domain for comprehensive URL discovery

        Returns:
            Combined results from multiple URL discovery tools
        """
        async with client:
            all_urls = []
            results = {}

            # Wayback Machine
            wayback = WaybackMachine()
            wayback_result = await wayback.get_historical_urls(domain, limit=2000)
            results["wayback"] = wayback_result

            if wayback_result.get("success"):
                wayback_urls = [data["url"] for data in wayback_result.get("urls", [])]
                all_urls.extend(wayback_urls)

            # Waybackurls tool
            wayback_urls_tool = WaybackURLs()
            waybackurls_result = await wayback_urls_tool.get_urls(domain, include_subs=True)
            results["waybackurls"] = waybackurls_result

            if waybackurls_result.get("success"):
                tool_urls = waybackurls_result.get("urls", [])
                all_urls.extend(tool_urls)

            # GAU
            gau = GAU()
            gau_result = await gau.get_all_urls(domain, include_subs=True)
            results["gau"] = gau_result

            if gau_result.get("success"):
                gau_urls = gau_result.get("urls", [])
                all_urls.extend(gau_urls)

            # Deduplicate and analyze
            unique_urls = list(set(all_urls))

            # Extract interesting findings
            interesting_analysis = {
                "admin_panels": [url for url in unique_urls if any(keyword in url.lower() for keyword in ["admin", "administrator", "manage"])],
                "api_endpoints": [url for url in unique_urls if "/api/" in url.lower()],
                "upload_endpoints": [url for url in unique_urls if "upload" in url.lower()],
                "config_files": [url for url in unique_urls if any(ext in url.lower() for ext in [".config", ".xml", ".json", ".yml"])],
                "backup_files": [url for url in unique_urls if any(keyword in url.lower() for keyword in ["backup", ".bak", ".old", ".tmp"])]
            }

            logger.info(f"Comprehensive URL discovery completed for {domain}")

            return {
                "success": True,
                "domain": domain,
                "total_urls_collected": len(all_urls),
                "unique_urls": len(unique_urls),
                "deduplication_rate": ((len(all_urls) - len(unique_urls)) / len(all_urls) * 100) if all_urls else 0,
                "tool_results": results,
                "interesting_findings": interesting_analysis,
                "urls": unique_urls
            }

    # ============================================================================
    # ADDITIONAL SECURITY TOOLS FROM HEXSTRIKE
    # ============================================================================

    @mcp.tool()
    async def dirb_scan(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                       additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Dirb directory brute forcing scan.

        Args:
            url: Target URL
            wordlist: Path to wordlist file
            additional_args: Additional Dirb arguments

        Returns:
            Directory brute forcing results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/dirb"
                request_data = {
                    "url": url,
                    "wordlist": wordlist,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Dirb scan completed for {url}")
                    return result

            except Exception as e:
                logger.error(f"Dirb scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def nikto_scan(target: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Nikto web vulnerability scanner.

        Args:
            target: Target URL or IP
            additional_args: Additional Nikto arguments

        Returns:
            Web vulnerability scan results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/nikto"
                request_data = {
                    "target": target,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Nikto scan completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"Nikto scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def ffuf_scan(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                       mode: str = "directory", match_codes: str = "200,204,301,302,307,401,403",
                       additional_args: str = "") -> Dict[str, Any]:
        """
        Execute FFuf web fuzzing scan.

        Args:
            url: Target URL
            wordlist: Wordlist file path
            mode: Fuzzing mode (directory, vhost, parameter)
            match_codes: HTTP status codes to match
            additional_args: Additional FFuf arguments

        Returns:
            Web fuzzing results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/ffuf"
                request_data = {
                    "url": url,
                    "wordlist": wordlist,
                    "mode": mode,
                    "match_codes": match_codes,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"FFuf scan completed for {url}")
                    return result

            except Exception as e:
                logger.error(f"FFuf scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def amass_scan(domain: str, mode: str = "enum", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Amass subdomain enumeration.

        Args:
            domain: Target domain
            mode: Amass mode (enum, intel, viz)
            additional_args: Additional Amass arguments

        Returns:
            Subdomain enumeration results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/amass"
                request_data = {
                    "domain": domain,
                    "mode": mode,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Amass scan completed for {domain}")
                    return result

            except Exception as e:
                logger.error(f"Amass scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def sqlmap_scan(url: str, data: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute SQLMap SQL injection testing.

        Args:
            url: Target URL
            data: POST data for testing
            additional_args: Additional SQLMap arguments

        Returns:
            SQL injection test results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/sqlmap"
                request_data = {
                    "url": url,
                    "data": data,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"SQLMap scan completed for {url}")
                    return result

            except Exception as e:
                logger.error(f"SQLMap scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def wpscan_scan(url: str, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute WPScan WordPress vulnerability scan.

        Args:
            url: WordPress site URL
            additional_args: Additional WPScan arguments

        Returns:
            WordPress vulnerability scan results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/wpscan"
                request_data = {
                    "url": url,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"WPScan completed for {url}")
                    return result

            except Exception as e:
                logger.error(f"WPScan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def enum4linux_scan(target: str, additional_args: str = "-a") -> Dict[str, Any]:
        """
        Execute Enum4Linux SMB enumeration.

        Args:
            target: Target IP address
            additional_args: Additional Enum4Linux arguments

        Returns:
            SMB enumeration results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/enum4linux"
                request_data = {
                    "target": target,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Enum4Linux completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"Enum4Linux failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def hydra_attack(target: str, service: str, username: str = "",
                          username_file: str = "", password: str = "",
                          password_file: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Hydra password cracking.

        Args:
            target: Target IP or hostname
            service: Service to attack (ssh, ftp, http, etc.)
            username: Single username to test
            username_file: File containing usernames
            password: Single password to test
            password_file: File containing passwords
            additional_args: Additional Hydra arguments

        Returns:
            Password cracking results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/hydra"
                request_data = {
                    "target": target,
                    "service": service,
                    "username": username,
                    "username_file": username_file,
                    "password": password,
                    "password_file": password_file,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Hydra attack completed for {target}:{service}")
                    return result

            except Exception as e:
                logger.error(f"Hydra attack failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def john_crack(hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt",
                        format_type: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute John the Ripper hash cracking.

        Args:
            hash_file: File containing password hashes
            wordlist: Wordlist file to use
            format_type: Hash format type
            additional_args: Additional John arguments

        Returns:
            Hash cracking results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/john"
                request_data = {
                    "hash_file": hash_file,
                    "wordlist": wordlist,
                    "format_type": format_type,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"John the Ripper completed for {hash_file}")
                    return result

            except Exception as e:
                logger.error(f"John the Ripper failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def hashcat_crack(hash_file: str, hash_type: str, attack_mode: str = "0",
                           wordlist: str = "/usr/share/wordlists/rockyou.txt",
                           mask: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Hashcat hash cracking.

        Args:
            hash_file: File containing password hashes
            hash_type: Hash type number for Hashcat
            attack_mode: Attack mode (0=dict, 1=combo, 3=mask, etc.)
            wordlist: Wordlist file for dictionary attacks
            mask: Mask for mask attacks
            additional_args: Additional Hashcat arguments

        Returns:
            Hash cracking results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/hashcat"
                request_data = {
                    "hash_file": hash_file,
                    "hash_type": hash_type,
                    "attack_mode": attack_mode,
                    "wordlist": wordlist,
                    "mask": mask,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Hashcat completed for {hash_file}")
                    return result

            except Exception as e:
                logger.error(f"Hashcat failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def netexec_scan(target: str, protocol: str = "smb", username: str = "",
                          password: str = "", hash_value: str = "", module: str = "",
                          additional_args: str = "") -> Dict[str, Any]:
        """
        Execute NetExec network enumeration.

        Args:
            target: Target IP or network
            protocol: Protocol to use (smb, ssh, winrm, etc.)
            username: Username for authentication
            password: Password for authentication
            hash_value: Hash for pass-the-hash attacks
            module: NetExec module to execute
            additional_args: Additional NetExec arguments

        Returns:
            Network enumeration results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/netexec"
                request_data = {
                    "target": target,
                    "protocol": protocol,
                    "username": username,
                    "password": password,
                    "hash": hash_value,
                    "module": module,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"NetExec completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"NetExec failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def smbmap_scan(target: str, username: str = "", password: str = "",
                         domain: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute SMBMap SMB share enumeration.

        Args:
            target: Target IP address
            username: Username for authentication
            password: Password for authentication
            domain: Domain for authentication
            additional_args: Additional SMBMap arguments

        Returns:
            SMB share enumeration results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/smbmap"
                request_data = {
                    "target": target,
                    "username": username,
                    "password": password,
                    "domain": domain,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"SMBMap completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"SMBMap failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def rustscan_scan(target: str, ports: str = "", ulimit: int = 5000,
                           batch_size: int = 4500, timeout_ms: int = 1500,
                           scripts: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute RustScan ultra-fast port scanning.

        Args:
            target: Target IP address or hostname
            ports: Specific ports to scan
            ulimit: File descriptor limit
            batch_size: Batch size for scanning
            timeout_ms: Timeout in milliseconds
            scripts: Run Nmap scripts on discovered ports
            additional_args: Additional Rustscan arguments

        Returns:
            Ultra-fast port scanning results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/rustscan"
                request_data = {
                    "target": target,
                    "ports": ports,
                    "ulimit": ulimit,
                    "batch_size": batch_size,
                    "timeout_ms": timeout_ms,
                    "scripts": scripts,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"RustScan completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"RustScan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def masscan_scan(target: str, ports: str = "1-65535", rate: int = 1000,
                          interface: str = "", router_mac: str = "", source_ip: str = "",
                          banners: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Masscan high-speed Internet-scale port scanning.

        Args:
            target: Target IP address or CIDR range
            ports: Port range to scan
            rate: Packets per second rate
            interface: Network interface to use
            router_mac: Router MAC address
            source_ip: Source IP address
            banners: Enable banner grabbing
            additional_args: Additional Masscan arguments

        Returns:
            High-speed port scanning results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/scans/masscan"
                request_data = {
                    "target": target,
                    "ports": ports,
                    "rate": rate,
                    "interface": interface,
                    "router_mac": router_mac,
                    "source_ip": source_ip,
                    "banners": banners,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Masscan completed for {target}")
                    return result

            except Exception as e:
                logger.error(f"Masscan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def volatility_analyze(memory_file: str, plugin: str, profile: str = "",
                                additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Volatility memory forensics analysis.

        Args:
            memory_file: Path to memory dump file
            plugin: Volatility plugin to use
            profile: Memory profile to use
            additional_args: Additional Volatility arguments

        Returns:
            Memory forensics analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/volatility"
                request_data = {
                    "memory_file": memory_file,
                    "plugin": plugin,
                    "profile": profile,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Volatility analysis completed for {memory_file}")
                    return result

            except Exception as e:
                logger.error(f"Volatility analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def msfvenom_generate(payload: str, format_type: str = "raw", output_file: str = "",
                               encoder: str = "", iterations: str = "", lhost: str = "127.0.0.1",
                               lport: int = 4444, additional_args: str = "") -> Dict[str, Any]:
        """
        Generate payload using MSFVenom.

        Args:
            payload: Payload to generate
            format_type: Output format (exe, elf, raw, etc.)
            output_file: Output file path
            encoder: Encoder to use
            iterations: Number of encoding iterations
            lhost: Local host for reverse connections
            lport: Local port for reverse connections
            additional_args: Additional MSFVenom arguments

        Returns:
            Payload generation results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/msfvenom"
                request_data = {
                    "payload": payload,
                    "format": format_type,
                    "output_file": output_file,
                    "encoder": encoder,
                    "iterations": iterations,
                    "lhost": lhost,
                    "lport": lport,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"MSFVenom payload generated: {payload}")
                    return result

            except Exception as e:
                logger.error(f"MSFVenom generation failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def gdb_analyze(binary: str, commands: str = "", script_file: str = "",
                         additional_args: str = "") -> Dict[str, Any]:
        """
        Execute GDB binary analysis.

        Args:
            binary: Path to the binary file
            commands: GDB commands to execute
            script_file: Path to GDB script file
            additional_args: Additional GDB arguments

        Returns:
            Binary analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/gdb"
                request_data = {
                    "binary": binary,
                    "commands": commands,
                    "script_file": script_file,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"GDB analysis completed for {binary}")
                    return result

            except Exception as e:
                logger.error(f"GDB analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def radare2_analyze(binary: str, commands: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Radare2 binary analysis.

        Args:
            binary: Path to the binary file
            commands: Radare2 commands to execute
            additional_args: Additional Radare2 arguments

        Returns:
            Binary analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/radare2"
                request_data = {
                    "binary": binary,
                    "commands": commands,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Radare2 analysis completed for {binary}")
                    return result

            except Exception as e:
                logger.error(f"Radare2 analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def binwalk_analyze(file_path: str, extract: bool = False, additional_args: str = "") -> Dict[str, Any]:
        """
        Execute Binwalk firmware analysis.

        Args:
            file_path: Path to the file to analyze
            extract: Whether to extract discovered files
            additional_args: Additional Binwalk arguments

        Returns:
            Firmware analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/binwalk"
                request_data = {
                    "file_path": file_path,
                    "extract": extract,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Binwalk analysis completed for {file_path}")
                    return result

            except Exception as e:
                logger.error(f"Binwalk analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def ropgadget_search(binary: str, gadget_type: str = "", additional_args: str = "") -> Dict[str, Any]:
        """
        Search for ROP gadgets in binary.

        Args:
            binary: Path to the binary file
            gadget_type: Type of gadgets to search for
            additional_args: Additional ROPgadget arguments

        Returns:
            ROP gadget search results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/tools/ropgadget"
                request_data = {
                    "binary": binary,
                    "gadget_type": gadget_type,
                    "additional_args": additional_args
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"ROPgadget search completed for {binary}")
                    return result

            except Exception as e:
                logger.error(f"ROPgadget search failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def create_file(filename: str, content: str, binary: bool = False) -> Dict[str, Any]:
        """
        Create a file with specified content.

        Args:
            filename: Name of the file to create
            content: Content to write to the file
            binary: Whether the content is binary data

        Returns:
            File creation results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/files/create"
                request_data = {
                    "filename": filename,
                    "content": content,
                    "binary": binary
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"File created: {filename}")
                    return result

            except Exception as e:
                logger.error(f"File creation failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def modify_file(filename: str, content: str, append: bool = False) -> Dict[str, Any]:
        """
        Modify an existing file.

        Args:
            filename: Name of the file to modify
            content: Content to write or append
            append: Whether to append to the file

        Returns:
            File modification results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/files/modify"
                request_data = {
                    "filename": filename,
                    "content": content,
                    "append": append
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"File modified: {filename}")
                    return result

            except Exception as e:
                logger.error(f"File modification failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def delete_file(filename: str) -> Dict[str, Any]:
        """
        Delete a file or directory.

        Args:
            filename: Name of the file or directory to delete

        Returns:
            File deletion results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/files/delete"
                request_data = {"filename": filename}

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"File deleted: {filename}")
                    return result

            except Exception as e:
                logger.error(f"File deletion failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def list_files(directory: str = ".") -> Dict[str, Any]:
        """
        List files in a directory.

        Args:
            directory: Directory to list

        Returns:
            Directory listing results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/files/list"
                params = {"directory": directory}

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.get(api_url, params=params) as response:
                    result = await response.json()
                    logger.info(f"Files listed in {directory}")
                    return result

            except Exception as e:
                logger.error(f"File listing failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def generate_payload(payload_type: str = "buffer", size: int = 1024,
                              pattern: str = "A", filename: str = "") -> Dict[str, Any]:
        """
        Generate payloads for testing.

        Args:
            payload_type: Type of payload (buffer, cyclic, random)
            size: Size of the payload in bytes
            pattern: Pattern to use for buffer payloads
            filename: Custom filename

        Returns:
            Payload generation results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/payloads/generate"
                request_data = {
                    "type": payload_type,
                    "size": size,
                    "pattern": pattern,
                    "filename": filename
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Payload generated: {payload_type} ({size} bytes)")
                    return result

            except Exception as e:
                logger.error(f"Payload generation failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def install_python_package(package: str, env_name: str = "default") -> Dict[str, Any]:
        """
        Install a Python package.

        Args:
            package: Name of the Python package to install
            env_name: Name of the virtual environment

        Returns:
            Package installation results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/python/install"
                request_data = {
                    "package": package,
                    "env_name": env_name
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Python package installed: {package}")
                    return result

            except Exception as e:
                logger.error(f"Package installation failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def execute_python_script(script: str, env_name: str = "default", filename: str = "") -> Dict[str, Any]:
        """
        Execute a Python script.

        Args:
            script: Python script content to execute
            env_name: Name of the virtual environment
            filename: Custom script filename

        Returns:
            Script execution results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/python/execute"
                request_data = {
                    "script": script,
                    "env_name": env_name,
                    "filename": filename
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Python script executed in {env_name}")
                    return result

            except Exception as e:
                logger.error(f"Script execution failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def execute_command(command: str, use_cache: bool = True) -> Dict[str, Any]:
        """
        Execute an arbitrary command.

        Args:
            command: The command to execute
            use_cache: Whether to use caching for this command

        Returns:
            Command execution results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/command"
                request_data = {
                    "command": command,
                    "use_cache": use_cache
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Command executed: {command}")
                    return result

            except Exception as e:
                logger.error(f"Command execution failed: {e}")
                return {"success": False, "error": str(e)}

    # ============================================================================
    # SYSTEM MONITORING & TELEMETRY TOOLS
    # ============================================================================

    @mcp.tool()
    async def server_health() -> Dict[str, Any]:
        """
        Check the health status of the VectorHunt AI server.

        Returns:
            Server health information with tool availability and telemetry
        """
        async with client:
            result = await client.get_server_health()
            logger.info("Server health check completed")
            return result

    @mcp.tool()
    async def get_cache_stats() -> Dict[str, Any]:
        """
        Get cache statistics from the VectorHunt AI server.

        Returns:
            Cache performance statistics
        """
        async with client:
            result = await client.get_cache_stats()
            logger.info("Cache statistics retrieved")
            return result

    @mcp.tool()
    async def clear_cache() -> Dict[str, Any]:
        """
        Clear the cache on the VectorHunt AI server.

        Returns:
            Cache clear operation results
        """
        async with client:
            result = await client.clear_cache()
            logger.info("Cache cleared")
            return result

    @mcp.tool()
    async def get_telemetry() -> Dict[str, Any]:
        """
        Get system telemetry from the VectorHunt AI server.

        Returns:
            System performance and usage telemetry
        """
        async with client:
            result = await client.get_telemetry()
            logger.info("System telemetry retrieved")
            return result

    # ============================================================================
    # PROCESS MANAGEMENT TOOLS
    # ============================================================================

    @mcp.tool()
    async def list_active_processes() -> Dict[str, Any]:
        """
        List all active processes on the VectorHunt AI server.

        Returns:
            List of active processes with their status and progress
        """
        async with client:
            result = await client.list_processes()
            logger.info("Active processes listed")
            return result

    @mcp.tool()
    async def get_process_status(pid: int) -> Dict[str, Any]:
        """
        Get the status of a specific process.

        Args:
            pid: Process ID to check

        Returns:
            Process status information including progress and runtime
        """
        async with client:
            result = await client.get_process_status(pid)
            logger.info(f"Process {pid} status retrieved")
            return result

    @mcp.tool()
    async def terminate_process(pid: int) -> Dict[str, Any]:
        """
        Terminate a specific running process.

        Args:
            pid: Process ID to terminate

        Returns:
            Success status of the termination operation
        """
        async with client:
            result = await client.terminate_process(pid)
            logger.info(f"Process {pid} terminated")
            return result

    @mcp.tool()
    async def pause_process(pid: int) -> Dict[str, Any]:
        """
        Pause a specific running process.

        Args:
            pid: Process ID to pause

        Returns:
            Success status of the pause operation
        """
        async with client:
            result = await client.pause_process(pid)
            logger.info(f"Process {pid} paused")
            return result

    @mcp.tool()
    async def resume_process(pid: int) -> Dict[str, Any]:
        """
        Resume a paused process.

        Args:
            pid: Process ID to resume

        Returns:
            Success status of the resume operation
        """
        async with client:
            result = await client.resume_process(pid)
            logger.info(f"Process {pid} resumed")
            return result

    @mcp.tool()
    async def get_process_dashboard() -> Dict[str, Any]:
        """
        Get enhanced process dashboard with visual status indicators.

        Returns:
            Real-time dashboard with progress bars, system metrics, and process status
        """
        async with client:
            result = await client.get_process_dashboard()
            logger.info("Process dashboard retrieved")
            return result

    # ============================================================================
    # ADVANCED VULNERABILITY INTELLIGENCE TOOLS
    # ============================================================================

    @mcp.tool()
    async def monitor_cve_feeds(hours: int = 24, severity_filter: str = "HIGH,CRITICAL",
                               keywords: str = "") -> Dict[str, Any]:
        """
        Monitor CVE databases for new vulnerabilities with AI analysis.

        Args:
            hours: Hours to look back for new CVEs (default: 24)
            severity_filter: Filter by CVSS severity - comma-separated values
            keywords: Filter CVEs by keywords in description

        Returns:
            Latest CVEs with exploitability analysis and threat intelligence
        """
        async with client:
            result = await client.monitor_cve_feeds(hours, severity_filter, keywords)
            logger.info(f"CVE feeds monitored for last {hours} hours")
            return result

    @mcp.tool()
    async def generate_exploit_from_cve(cve_id: str, target_os: str = "",
                                       target_arch: str = "x64", exploit_type: str = "poc",
                                       evasion_level: str = "none") -> Dict[str, Any]:
        """
        Generate working exploits from CVE information using AI-powered analysis.

        Args:
            cve_id: CVE identifier (e.g., CVE-2024-1234)
            target_os: Target operating system
            target_arch: Target architecture
            exploit_type: Type of exploit to generate
            evasion_level: Evasion sophistication

        Returns:
            Generated exploit code with testing instructions and evasion techniques
        """
        async with client:
            result = await client.generate_exploit_from_cve(cve_id, target_os, target_arch, exploit_type, evasion_level)
            logger.info(f"Exploit generated for {cve_id}")
            return result

    @mcp.tool()
    async def discover_attack_chains(target_software: str, attack_depth: int = 3,
                                    include_zero_days: bool = False) -> Dict[str, Any]:
        """
        Discover multi-stage attack chains for target software with vulnerability correlation.

        Args:
            target_software: Target software/system
            attack_depth: Maximum number of stages in attack chain
            include_zero_days: Include potential zero-day vulnerabilities

        Returns:
            Attack chains with vulnerability combinations, success probabilities, and exploit availability
        """
        async with client:
            result = await client.discover_attack_chains(target_software, attack_depth, include_zero_days)
            logger.info(f"Attack chains discovered for {target_software}")
            return result

    @mcp.tool()
    async def research_zero_day_opportunities(target_software: str, analysis_depth: str = "standard",
                                             source_code_url: str = "") -> Dict[str, Any]:
        """
        Automated zero-day vulnerability research using AI analysis and pattern recognition.

        Args:
            target_software: Software to research for vulnerabilities
            analysis_depth: Depth of analysis (quick, standard, comprehensive)
            source_code_url: URL to source code repository

        Returns:
            Potential vulnerability areas with exploitation feasibility and research recommendations
        """
        async with client:
            result = await client.research_zero_day_opportunities(target_software, analysis_depth, source_code_url)
            logger.info(f"Zero-day research completed for {target_software}")
            return result

    @mcp.tool()
    async def correlate_threat_intelligence(indicators: str, timeframe: str = "30d",
                                           sources: str = "all") -> Dict[str, Any]:
        """
        Correlate threat intelligence across multiple sources with advanced analysis.

        Args:
            indicators: Comma-separated IOCs (IPs, domains, hashes, CVEs, etc.)
            timeframe: Time window for correlation
            sources: Intelligence sources to query

        Returns:
            Correlated threat intelligence with attribution, timeline, and threat scoring
        """
        async with client:
            result = await client.correlate_threat_intelligence(indicators, timeframe, sources)
            logger.info(f"Threat intelligence correlated for {len(indicators.split(','))} indicators")
            return result

    @mcp.tool()
    async def advanced_payload_generation(attack_type: str, target_context: str = "",
                                        evasion_level: str = "standard", custom_constraints: str = "") -> Dict[str, Any]:
        """
        Generate advanced payloads with AI-powered evasion techniques and contextual adaptation.

        Args:
            attack_type: Type of attack (rce, privilege_escalation, persistence, exfiltration, xss, sqli)
            target_context: Target environment details
            evasion_level: Evasion sophistication (basic, standard, advanced, nation-state)
            custom_constraints: Custom payload constraints

        Returns:
            Advanced payloads with multiple evasion techniques and deployment instructions
        """
        async with client:
            result = await client.advanced_payload_generation(attack_type, target_context, evasion_level, custom_constraints)
            logger.info(f"Advanced payload generated for {attack_type}")
            return result

    @mcp.tool()
    async def vulnerability_intelligence_dashboard() -> Dict[str, Any]:
        """
        Get a comprehensive vulnerability intelligence dashboard with latest threats and trends.

        Returns:
            Dashboard with latest CVEs, trending vulnerabilities, exploit availability, and threat landscape
        """
        async with client:
            result = await client.get_vulnerability_intelligence_dashboard()
            logger.info("Vulnerability intelligence dashboard retrieved")
            return result

    @mcp.tool()
    async def threat_hunting_assistant(target_environment: str, threat_indicators: str = "",
                                      hunt_focus: str = "general") -> Dict[str, Any]:
        """
        AI-powered threat hunting assistant with vulnerability correlation and attack simulation.

        Args:
            target_environment: Environment to hunt in
            threat_indicators: Known IOCs or suspicious indicators
            hunt_focus: Focus area (general, apt, ransomware, insider_threat, supply_chain)

        Returns:
            Threat hunting playbook with detection queries, IOCs, and investigation steps
        """
        async with client:
            result = await client.threat_hunting_assistant(target_environment, threat_indicators, hunt_focus)
            logger.info(f"Threat hunting assistant activated for {target_environment}")
            return result

    # ============================================================================
    # ENHANCED VISUAL OUTPUT TOOLS
    # ============================================================================

    @mcp.tool()
    async def get_live_dashboard() -> Dict[str, Any]:
        """
        Get a beautiful live dashboard showing all active processes with enhanced visual formatting.

        Returns:
            Live dashboard with visual process monitoring and system metrics
        """
        async with client:
            result = await client.get_live_dashboard()
            logger.info("Live dashboard retrieved")
            return result

    @mcp.tool()
    async def create_vulnerability_report(vulnerabilities: str, target: str = "",
                                        scan_type: str = "comprehensive") -> Dict[str, Any]:
        """
        Create a beautiful vulnerability report with severity-based styling and visual indicators.

        Args:
            vulnerabilities: JSON string containing vulnerability data
            target: Target that was scanned
            scan_type: Type of scan performed

        Returns:
            Formatted vulnerability report with visual enhancements
        """
        async with client:
            result = await client.create_vulnerability_report(vulnerabilities, target, scan_type)
            logger.info(f"Vulnerability report created for {target}")
            return result

    @mcp.tool()
    async def format_tool_output_visual(tool_name: str, output: str, success: bool = True) -> Dict[str, Any]:
        """
        Format tool output with beautiful visual styling, syntax highlighting, and structure.

        Args:
            tool_name: Name of the security tool
            output: Raw output from the tool
            success: Whether the tool execution was successful

        Returns:
            Beautifully formatted tool output with visual enhancements
        """
        async with client:
            result = await client.format_tool_output_visual(tool_name, output, success)
            logger.info(f"Tool output formatted for {tool_name}")
            return result

    @mcp.tool()
    async def create_scan_summary(target: str, tools_used: str, vulnerabilities_found: int = 0,
                                 execution_time: float = 0.0, findings: str = "") -> Dict[str, Any]:
        """
        Create a comprehensive scan summary report with beautiful visual formatting.

        Args:
            target: Target that was scanned
            tools_used: Comma-separated list of tools used
            vulnerabilities_found: Number of vulnerabilities discovered
            execution_time: Total execution time in seconds
            findings: Additional findings or notes

        Returns:
            Beautiful scan summary report with visual enhancements
        """
        async with client:
            result = await client.create_scan_summary(target, tools_used, vulnerabilities_found, execution_time, findings)
            logger.info(f"Scan summary created for {target}")
            return result

    @mcp.tool()
    async def display_system_metrics() -> Dict[str, Any]:
        """
        Display current system metrics and performance indicators with visual formatting.

        Returns:
            System metrics with beautiful visual presentation
        """
        async with client:
            result = await client.display_system_metrics()
            logger.info("System metrics displayed")
            return result

    # ============================================================================
    # INTELLIGENT DECISION ENGINE TOOLS
    # ============================================================================

    @mcp.tool()
    async def analyze_target_intelligence(target: str) -> Dict[str, Any]:
        """
        Analyze target using AI-powered intelligence to create comprehensive profile.

        Args:
            target: Target URL, IP address, or domain to analyze

        Returns:
            Comprehensive target profile with technology detection, risk assessment, and recommendations
        """
        async with client:
            result = await client.analyze_target_intelligence(target)
            logger.info(f"Target intelligence analyzed for {target}")
            return result

    @mcp.tool()
    async def select_optimal_tools_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Use AI to select optimal security tools based on target analysis and testing objective.

        Args:
            target: Target to analyze
            objective: Testing objective - "comprehensive", "quick", or "stealth"

        Returns:
            AI-selected optimal tools with effectiveness ratings and target profile
        """
        async with client:
            result = await client.select_optimal_tools_ai(target, objective)
            logger.info(f"Optimal tools selected for {target}")
            return result

    @mcp.tool()
    async def optimize_tool_parameters_ai(target: str, tool: str, context: str = "{}") -> Dict[str, Any]:
        """
        Use AI to optimize tool parameters based on target profile and context.

        Args:
            target: Target to test
            tool: Security tool to optimize
            context: JSON string with additional context

        Returns:
            AI-optimized parameters for maximum effectiveness
        """
        async with client:
            result = await client.optimize_tool_parameters_ai(target, tool, context)
            logger.info(f"Tool parameters optimized for {tool} against {target}")
            return result

    @mcp.tool()
    async def create_attack_chain_ai(target: str, objective: str = "comprehensive") -> Dict[str, Any]:
        """
        Create an intelligent attack chain using AI-driven tool sequencing and optimization.

        Args:
            target: Target for the attack chain
            objective: Attack objective - "comprehensive", "quick", or "stealth"

        Returns:
            AI-generated attack chain with success probability and time estimates
        """
        async with client:
            result = await client.create_attack_chain_ai(target, objective)
            logger.info(f"AI attack chain created for {target}")
            return result

    @mcp.tool()
    async def intelligent_smart_scan(target: str, objective: str = "comprehensive",
                                    max_tools: int = 5) -> Dict[str, Any]:
        """
        Execute an intelligent scan using AI-driven tool selection and parameter optimization.

        Args:
            target: Target to scan
            objective: Scanning objective - "comprehensive", "quick", or "stealth"
            max_tools: Maximum number of tools to use

        Returns:
            Results from AI-optimized scanning with tool execution summary
        """
        async with client:
            result = await client.intelligent_smart_scan(target, objective, max_tools)
            logger.info(f"Intelligent smart scan completed for {target}")
            return result

    @mcp.tool()
    async def detect_technologies_ai(target: str) -> Dict[str, Any]:
        """
        Use AI to detect technologies and provide technology-specific testing recommendations.

        Args:
            target: Target to analyze for technology detection

        Returns:
            Detected technologies with AI-generated testing recommendations
        """
        async with client:
            result = await client.detect_technologies_ai(target)
            logger.info(f"Technologies detected for {target}")
            return result

    @mcp.tool()
    async def ai_reconnaissance_workflow(target: str, depth: str = "standard") -> Dict[str, Any]:
        """
        Execute AI-driven reconnaissance workflow with intelligent tool chaining.

        Args:
            target: Target for reconnaissance
            depth: Reconnaissance depth - "surface", "standard", or "deep"

        Returns:
            Comprehensive reconnaissance results with AI-driven insights
        """
        async with client:
            result = await client.ai_reconnaissance_workflow(target, depth)
            logger.info(f"AI reconnaissance workflow completed for {target}")
            return result

    @mcp.tool()
    async def ai_vulnerability_assessment(target: str, focus_areas: str = "all") -> Dict[str, Any]:
        """
        Perform AI-driven vulnerability assessment with intelligent prioritization.

        Args:
            target: Target for vulnerability assessment
            focus_areas: Comma-separated focus areas - "web", "network", "api", "all"

        Returns:
            Prioritized vulnerability assessment results with AI insights
        """
        async with client:
            result = await client.ai_vulnerability_assessment(target, focus_areas)
            logger.info(f"AI vulnerability assessment completed for {target}")
            return result

    # ============================================================================
    # BUG BOUNTY HUNTING SPECIALIZED WORKFLOWS
    # ============================================================================

    @mcp.tool()
    async def bugbounty_reconnaissance_workflow(domain: str, scope: str = "", out_of_scope: str = "",
                                              program_type: str = "web") -> Dict[str, Any]:
        """
        Create comprehensive reconnaissance workflow for bug bounty hunting.

        Args:
            domain: Target domain for bug bounty
            scope: Comma-separated list of in-scope domains/IPs
            out_of_scope: Comma-separated list of out-of-scope domains/IPs
            program_type: Type of program (web, api, mobile, iot)

        Returns:
            Comprehensive reconnaissance workflow with phases and tools
        """
        async with client:
            result = await client.bugbounty_reconnaissance_workflow(domain, scope, out_of_scope, program_type)
            logger.info(f"Bug bounty reconnaissance workflow created for {domain}")
            return result

    @mcp.tool()
    async def bugbounty_vulnerability_hunting(domain: str, priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                             bounty_range: str = "unknown") -> Dict[str, Any]:
        """
        Create vulnerability hunting workflow prioritized by impact and bounty potential.

        Args:
            domain: Target domain for bug bounty
            priority_vulns: Comma-separated list of priority vulnerability types
            bounty_range: Expected bounty range (low, medium, high, critical)

        Returns:
            Vulnerability hunting workflow prioritized by impact
        """
        async with client:
            result = await client.bugbounty_vulnerability_hunting(domain, priority_vulns, bounty_range)
            logger.info(f"Bug bounty vulnerability hunting workflow created for {domain}")
            return result

    @mcp.tool()
    async def bugbounty_business_logic_testing(domain: str, program_type: str = "web") -> Dict[str, Any]:
        """
        Create business logic testing workflow for advanced bug bounty hunting.

        Args:
            domain: Target domain for bug bounty
            program_type: Type of program (web, api, mobile)

        Returns:
            Business logic testing workflow with manual and automated tests
        """
        async with client:
            result = await client.bugbounty_business_logic_testing(domain, program_type)
            logger.info(f"Bug bounty business logic testing workflow created for {domain}")
            return result

    @mcp.tool()
    async def bugbounty_osint_gathering(domain: str) -> Dict[str, Any]:
        """
        Create OSINT (Open Source Intelligence) gathering workflow for bug bounty reconnaissance.

        Args:
            domain: Target domain for OSINT gathering

        Returns:
            OSINT gathering workflow with multiple intelligence phases
        """
        async with client:
            result = await client.bugbounty_osint_gathering(domain)
            logger.info(f"Bug bounty OSINT gathering workflow created for {domain}")
            return result

    @mcp.tool()
    async def bugbounty_file_upload_testing(target_url: str) -> Dict[str, Any]:
        """
        Create file upload vulnerability testing workflow with bypass techniques.

        Args:
            target_url: Target URL with file upload functionality

        Returns:
            File upload testing workflow with malicious files and bypass techniques
        """
        async with client:
            result = await client.bugbounty_file_upload_testing(target_url)
            logger.info(f"Bug bounty file upload testing workflow created for {target_url}")
            return result

    @mcp.tool()
    async def bugbounty_comprehensive_assessment(domain: str, scope: str = "",
                                                priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                                include_osint: bool = True,
                                                include_business_logic: bool = True) -> Dict[str, Any]:
        """
        Create comprehensive bug bounty assessment combining all specialized workflows.

        Args:
            domain: Target domain for bug bounty
            scope: Comma-separated list of in-scope domains/IPs
            priority_vulns: Comma-separated list of priority vulnerability types
            include_osint: Include OSINT gathering workflow
            include_business_logic: Include business logic testing workflow

        Returns:
            Comprehensive bug bounty assessment with all workflows and summary
        """
        async with client:
            result = await client.bugbounty_comprehensive_assessment(domain, scope, priority_vulns, include_osint, include_business_logic)
            logger.info(f"Bug bounty comprehensive assessment created for {domain}")
            return result

    @mcp.tool()
    async def bugbounty_authentication_bypass_testing(target_url: str, auth_type: str = "form") -> Dict[str, Any]:
        """
        Create authentication bypass testing workflow for bug bounty hunting.

        Args:
            target_url: Target URL with authentication
            auth_type: Type of authentication (form, jwt, oauth, saml)

        Returns:
            Authentication bypass testing strategies and techniques
        """
        async with client:
            result = await client.bugbounty_authentication_bypass_testing(target_url, auth_type)
            logger.info(f"Bug bounty authentication bypass testing workflow created for {target_url}")
            return result

    # ============================================================================
    # ENHANCED HTTP TESTING FRAMEWORK & BROWSER AGENT
    # ============================================================================

    @mcp.tool()
    async def http_framework_test(url: str, method: str = "GET", data: dict = {},
                                 headers: dict = {}, cookies: dict = {}, action: str = "request") -> Dict[str, Any]:
        """
        Enhanced HTTP testing framework (Burp Suite alternative) for comprehensive web security testing.

        Args:
            url: Target URL to test
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            data: Request data/parameters
            headers: Custom headers
            cookies: Custom cookies
            action: Action to perform (request, spider, proxy_history, set_rules, set_scope, repeater, intruder)

        Returns:
            HTTP testing results with vulnerability analysis
        """
        async with client:
            result = await client.http_framework_test(url, method, data, headers, cookies, action)
            logger.info(f"HTTP framework test completed for {url}")
            return result

    @mcp.tool()
    async def browser_agent_inspect(url: str, headless: bool = True, wait_time: int = 5,
                                   action: str = "navigate", proxy_port: int = None,
                                   active_tests: bool = False) -> Dict[str, Any]:
        """
        AI-powered browser agent for comprehensive web application inspection and security analysis.

        Args:
            url: Target URL to inspect
            headless: Run browser in headless mode
            wait_time: Time to wait after page load
            action: Action to perform (navigate, screenshot, close, status)
            proxy_port: Optional proxy port for request interception
            active_tests: Run lightweight active reflected XSS tests

        Returns:
            Browser inspection results with security analysis
        """
        async with client:
            result = await client.browser_agent_inspect(url, headless, wait_time, action, proxy_port, active_tests)
            logger.info(f"Browser agent inspection completed for {url}")
            return result

    @mcp.tool()
    async def burpsuite_alternative_scan(target: str, scan_type: str = "comprehensive",
                                        headless: bool = True, max_depth: int = 3,
                                        max_pages: int = 50) -> Dict[str, Any]:
        """
        Comprehensive Burp Suite alternative combining HTTP framework and browser agent for complete web security testing.

        Args:
            target: Target URL or domain to scan
            scan_type: Type of scan (comprehensive, spider, passive, active)
            headless: Run browser in headless mode
            max_depth: Maximum crawling depth
            max_pages: Maximum pages to analyze

        Returns:
            Comprehensive security assessment results
        """
        async with client:
            result = await client.burpsuite_alternative_scan(target, scan_type, headless, max_depth, max_pages)
            logger.info(f"Burp Suite alternative scan completed for {target}")
            return result

    # ============================================================================
    # SPECIALIZED AGENT TOOLS
    # ============================================================================

    @mcp.tool()
    async def list_agents() -> Dict[str, Any]:
        """
        List all registered specialized agents and their capabilities.

        Returns:
            List of available agents with their capabilities and status
        """
        async with client:
            result = await client.list_agents()
            logger.info("Agents listed")
            return result

    @mcp.tool()
    async def get_agent_status(agent_id: str) -> Dict[str, Any]:
        """
        Get detailed status of a specific agent.

        Args:
            agent_id: ID of the agent to check

        Returns:
            Agent status including current tasks, metrics, and capabilities
        """
        async with client:
            result = await client.get_agent_status(agent_id)
            logger.info(f"Agent {agent_id} status retrieved")
            return result

    @mcp.tool()
    async def create_agent_task(agent_id: str, task_name: str, description: str = "",
                               parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> Dict[str, Any]:
        """
        Create a task for a specific agent to execute.

        Args:
            agent_id: ID of the agent to assign the task to
            task_name: Name of the task
            description: Task description
            parameters: JSON string of task parameters
            priority: Task priority (1-10, higher is more important)
            timeout: Task timeout in seconds

        Returns:
            Task creation result with task ID
        """
        async with client:
            result = await client.create_agent_task(agent_id, task_name, description, parameters, priority, timeout)
            logger.info(f"Task {task_name} created for agent {agent_id}")
            return result

    @mcp.tool()
    async def get_task_status(task_id: str) -> Dict[str, Any]:
        """
        Get the status of a specific task.

        Args:
            task_id: ID of the task to check

        Returns:
            Task status including progress, results, and errors
        """
        async with client:
            result = await client.get_task_status(task_id)
            logger.info(f"Task {task_id} status retrieved")
            return result

    @mcp.tool()
    async def distribute_task_to_agent(capability: str, task_name: str, description: str = "",
                                     parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> Dict[str, Any]:
        """
        Distribute a task to the most suitable agent based on required capability.

        Args:
            capability: Required agent capability (reconnaissance, exploitation, reporting, etc.)
            task_name: Name of the task
            description: Task description
            parameters: JSON string of task parameters
            priority: Task priority (1-10, higher is more important)
            timeout: Task timeout in seconds

        Returns:
            Task distribution result with assigned agent and task ID
        """
        async with client:
            result = await client.distribute_task_to_agent(capability, task_name, description, parameters, priority, timeout)
            logger.info(f"Task {task_name} distributed to agent with {capability} capability")
            return result

    @mcp.tool()
    async def get_agent_capabilities() -> Dict[str, Any]:
        """
        Get all available agent capabilities and which agents provide them.

        Returns:
            Mapping of capabilities to available agents
        """
        async with client:
            result = await client.get_agent_capabilities()
            logger.info("Agent capabilities retrieved")
            return result

    @mcp.tool()
    async def execute_recon_agent(target: str, recon_type: str = "comprehensive",
                                depth: str = "standard") -> Dict[str, Any]:
        """
        Execute reconnaissance using the specialized ReconAgent.

        Args:
            target: Target for reconnaissance
            recon_type: Type of reconnaissance (comprehensive, passive, active)
            depth: Reconnaissance depth (surface, standard, deep)

        Returns:
            Reconnaissance results from the specialized agent
        """
        async with client:
            result = await client.execute_recon_agent(target, recon_type, depth)
            logger.info(f"ReconAgent executed against {target}")
            return result

    @mcp.tool()
    async def execute_exploit_agent(target: str, exploit_type: str = "auto",
                                  safe_mode: bool = True) -> Dict[str, Any]:
        """
        Execute exploitation using the specialized ExploitAgent.

        Args:
            target: Target for exploitation
            exploit_type: Type of exploitation (auto, manual, chain)
            safe_mode: Run in safe mode (simulation only)

        Returns:
            Exploitation results from the specialized agent
        """
        async with client:
            result = await client.execute_exploit_agent(target, exploit_type, safe_mode)
            logger.info(f"ExploitAgent executed against {target}")
            return result

    @mcp.tool()
    async def execute_report_agent(scan_results: str, target: str,
                                 report_format: str = "html") -> Dict[str, Any]:
        """
        Generate comprehensive reports using the specialized ReportAgent.

        Args:
            scan_results: JSON string of scan results
            target: Target that was scanned
            report_format: Report format (html, pdf, json)

        Returns:
            Generated report from the specialized agent
        """
        async with client:
            result = await client.execute_report_agent(scan_results, target, report_format)
            logger.info(f"ReportAgent generated report for {target}")
            return result

    @mcp.tool()
    async def execute_espm_agent(target: str, assessment_type: str = "comprehensive",
                               compliance_frameworks: str = "nist,iso27001") -> Dict[str, Any]:
        """
        Execute ESPM (Enterprise Security Posture Management) assessment using the specialized ESPMAgent.

        Args:
            target: Target for ESPM assessment
            assessment_type: Type of assessment (comprehensive, quick, compliance)
            compliance_frameworks: Comma-separated compliance frameworks to check

        Returns:
            ESPM assessment results from the specialized agent
        """
        async with client:
            result = await client.execute_espm_agent(target, assessment_type, compliance_frameworks)
            logger.info(f"ESPMAgent executed ESPM assessment for {target}")
            return result

    @mcp.tool()
    async def execute_forensics_agent(target: str, evidence_type: str = "memory",
                                    analysis_depth: str = "standard") -> Dict[str, Any]:
        """
        Execute digital forensics analysis using the specialized ForensicsAgent.

        Args:
            target: Target for forensics analysis
            evidence_type: Type of evidence (memory, disk, network, logs)
            analysis_depth: Analysis depth (quick, standard, comprehensive)

        Returns:
            Forensics analysis results from the specialized agent
        """
        async with client:
            result = await client.execute_forensics_agent(target, evidence_type, analysis_depth)
            logger.info(f"ForensicsAgent executed analysis on {target}")
            return result

    @mcp.tool()
    async def execute_compliance_agent(target: str, frameworks: str = "nist,gdpr,hipaa",
                                     assessment_scope: str = "full") -> Dict[str, Any]:
        """
        Execute compliance assessment using the specialized ComplianceAgent.

        Args:
            target: Target for compliance assessment
            frameworks: Comma-separated compliance frameworks (nist, gdpr, hipaa, pci-dss)
            assessment_scope: Assessment scope (full, targeted, audit)

        Returns:
            Compliance assessment results from the specialized agent
        """
        async with client:
            result = await client.execute_compliance_agent(target, frameworks, assessment_scope)
            logger.info(f"ComplianceAgent executed assessment for {target}")
            return result

    @mcp.tool()
    async def execute_threat_intelligence_agent(indicators: str, analysis_type: str = "comprehensive",
                                               time_range: str = "30d") -> Dict[str, Any]:
        """
        Execute threat intelligence analysis using the specialized ThreatIntelligenceAgent.

        Args:
            indicators: Comma-separated threat indicators (IPs, domains, hashes, etc.)
            analysis_type: Type of analysis (comprehensive, correlation, attribution)
            time_range: Time range for analysis (24h, 7d, 30d, 90d)

        Returns:
            Threat intelligence analysis results from the specialized agent
        """
        async with client:
            result = await client.execute_threat_intelligence_agent(indicators, analysis_type, time_range)
            logger.info(f"ThreatIntelligenceAgent analyzed {len(indicators.split(','))} indicators")
            return result

    # ============================================================================
    # ERROR HANDLING & RECOVERY TOOLS
    # ============================================================================

    @mcp.tool()
    async def error_handling_statistics() -> Dict[str, Any]:
        """
        Get intelligent error handling system statistics and recent error patterns.

        Returns:
            Error handling statistics and patterns
        """
        async with client:
            result = await client.error_handling_statistics()
            logger.info("Error handling statistics retrieved")
            return result

    @mcp.tool()
    async def test_error_recovery(tool_name: str, error_type: str = "timeout",
                                 target: str = "example.com") -> Dict[str, Any]:
        """
        Test the intelligent error recovery system with simulated failures.

        Args:
            tool_name: Name of tool to simulate error for
            error_type: Type of error to simulate
            target: Target for the simulated test

        Returns:
            Recovery strategy and system response
        """
        async with client:
            result = await client.test_error_recovery(tool_name, error_type, target)
            logger.info(f"Error recovery test completed for {tool_name}")
            return result

    # ============================================================================
    # ADVANCED AI TOOLS
    # ============================================================================

    @mcp.tool()
    async def reinforcement_learn(scan_result: str) -> Dict[str, Any]:
        """
        Learn from scan results using reinforcement learning to improve future tool selection.

        Args:
            scan_result: JSON string containing scan result data

        Returns:
            Learning outcome and updated model insights
        """
        async with client:
            result = await client.reinforcement_learn(scan_result)
            logger.info("Reinforcement learning completed")
            return result

    @mcp.tool()
    async def reinforcement_optimize(available_tools: str, context: str = "{}") -> Dict[str, Any]:
        """
        Get optimal tool selection using reinforcement learning.

        Args:
            available_tools: JSON array of available tools
            context: JSON string with context information

        Returns:
            Optimal tool selection with parameters
        """
        async with client:
            result = await client.reinforcement_optimize(available_tools, context)
            logger.info("Reinforcement optimization completed")
            return result

    @mcp.tool()
    async def predictive_analyze(target: str, target_info: str = "{}") -> Dict[str, Any]:
        """
        Predict potential vulnerabilities using AI analysis.

        Args:
            target: Target to analyze
            target_info: JSON string with target information

        Returns:
            Predicted vulnerabilities with confidence scores
        """
        async with client:
            result = await client.predictive_analyze(target, target_info)
            logger.info(f"Predictive analysis completed for {target}")
            return result

    @mcp.tool()
    async def neural_optimize(tool_name: str, target_info: str = "{}",
                             current_params: str = "{}") -> Dict[str, Any]:
        """
        Optimize tool parameters using neural networks.

        Args:
            tool_name: Name of the tool to optimize
            target_info: JSON string with target information
            current_params: JSON string with current parameters

        Returns:
            Optimized parameters with expected improvement
        """
        async with client:
            result = await client.neural_optimize(tool_name, target_info, current_params)
            logger.info(f"Neural optimization completed for {tool_name}")
            return result

    @mcp.tool()
    async def threat_intelligence_analyze(target: str, indicators: str = "[]") -> Dict[str, Any]:
        """
        Analyze threats using AI-powered threat intelligence.

        Args:
            target: Target to analyze
            indicators: JSON array of threat indicators

        Returns:
            Threat analysis with associated campaigns and recommendations
        """
        async with client:
            result = await client.threat_intelligence_analyze(target, indicators)
            logger.info(f"Threat intelligence analysis completed for {target}")
            return result

    @mcp.tool()
    async def train_ai_models(model_type: str = "all", training_data: str = "[]") -> Dict[str, Any]:
        """
        Train AI models with historical data.

        Args:
            model_type: Type of model to train (predictive, neural, all)
            training_data: JSON array of training data

        Returns:
            Training results and model performance
        """
        async with client:
            result = await client.train_ai_models(model_type, training_data)
            logger.info(f"AI model training completed for {model_type}")
            return result

    @mcp.tool()
    async def get_ai_stats() -> Dict[str, Any]:
        """
        Get comprehensive AI system statistics.

        Returns:
            Statistics for all AI components
        """
        async with client:
            result = await client.get_ai_stats()
            logger.info("AI statistics retrieved")
            return result

    # ============================================================================
    # MOBILE SECURITY TOOLS
    # ============================================================================

    @mcp.tool()
    async def mobsf_scan(file_path: str, scan_type: str = "apk", server_url: str = "http://localhost:8000") -> Dict[str, Any]:
        """
        Execute MobSF mobile application security scan.

        Args:
            file_path: Path to the mobile app file (APK/IPA)
            scan_type: Type of scan (apk, ipa, zip)
            server_url: MobSF server URL

        Returns:
            Mobile application security scan results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/mobsf/scan"
                request_data = {
                    "file_path": file_path,
                    "scan_type": scan_type,
                    "server_url": server_url
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"MobSF scan completed for {file_path}")
                    return result

            except Exception as e:
                logger.error(f"MobSF scan failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def apk_analyze(apk_path: str, analysis_type: str = "static") -> Dict[str, Any]:
        """
        Analyze Android APK file for security vulnerabilities.

        Args:
            apk_path: Path to the APK file
            analysis_type: Type of analysis (static, dynamic, hybrid)

        Returns:
            APK security analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/apk/analyze"
                request_data = {
                    "apk_path": apk_path,
                    "analysis_type": analysis_type
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"APK analysis completed for {apk_path}")
                    return result

            except Exception as e:
                logger.error(f"APK analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def ios_analyze(ipa_path: str, analysis_type: str = "static") -> Dict[str, Any]:
        """
        Analyze iOS IPA file for security vulnerabilities.

        Args:
            ipa_path: Path to the IPA file
            analysis_type: Type of analysis (static, dynamic, hybrid)

        Returns:
            iOS security analysis results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/ios/analyze"
                request_data = {
                    "ipa_path": ipa_path,
                    "analysis_type": analysis_type
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"iOS analysis completed for {ipa_path}")
                    return result

            except Exception as e:
                logger.error(f"iOS analysis failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def frida_attach(process_name: str, script_path: str = "", script_content: str = "",
                          device_id: str = "") -> Dict[str, Any]:
        """
        Attach Frida to a running process for runtime analysis.

        Args:
            process_name: Name of the process to attach to
            script_path: Path to Frida script file
            script_content: Inline Frida script content
            device_id: Target device ID (for remote devices)

        Returns:
            Frida attachment results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/frida/attach"
                request_data = {
                    "process_name": process_name,
                    "script_path": script_path,
                    "script_content": script_content,
                    "device_id": device_id
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Frida attached to {process_name}")
                    return result

            except Exception as e:
                logger.error(f"Frida attachment failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def frida_inject(target_app: str, script: str, method: str = "spawn",
                          device_id: str = "") -> Dict[str, Any]:
        """
        Inject Frida script into a mobile application.

        Args:
            target_app: Target application identifier
            script: Frida script to inject
            method: Injection method (spawn, attach)
            device_id: Target device ID

        Returns:
            Frida injection results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/frida/inject"
                request_data = {
                    "target_app": target_app,
                    "script": script,
                    "method": method,
                    "device_id": device_id
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Frida script injected into {target_app}")
                    return result

            except Exception as e:
                logger.error(f"Frida injection failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def frida_processes(device_id: str = "") -> Dict[str, Any]:
        """
        List running processes on a mobile device.

        Args:
            device_id: Target device ID

        Returns:
            List of running processes
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/frida/processes"
                params = {"device_id": device_id} if device_id else {}

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.get(api_url, params=params) as response:
                    result = await response.json()
                    logger.info("Frida process enumeration completed")
                    return result

            except Exception as e:
                logger.error(f"Process enumeration failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def frida_hook(target_app: str, api_calls: str, device_id: str = "") -> Dict[str, Any]:
        """
        Hook API calls in a mobile application using Frida.

        Args:
            target_app: Target application identifier
            api_calls: Comma-separated list of API calls to hook
            device_id: Target device ID

        Returns:
            API hooking results
        """
        async with client:
            if not client.session:
                client.session = aiohttp.ClientSession()

            try:
                endpoint = "/api/mobile/frida/hook"
                request_data = {
                    "target_app": target_app,
                    "api_calls": api_calls.split(',') if isinstance(api_calls, str) else api_calls,
                    "device_id": device_id
                }

                api_url = f"{client.server_url}{endpoint}"
                async with client.session.post(api_url, json=request_data) as response:
                    result = await response.json()
                    logger.info(f"Frida API hooking completed for {target_app}")
                    return result

            except Exception as e:
                logger.error(f"Frida API hooking failed: {e}")
                return {"success": False, "error": str(e)}

    @mcp.tool()
    async def analyze_repository(repository_url: str, analysis_depth: str = "comprehensive",
                               include_dependencies: bool = True, grep_patterns: str = "",
                               clone_depth: int = 1, output_format: str = "rich") -> Dict[str, Any]:
        """
        Perform comprehensive AI-powered source code security analysis on a Git repository.
        Clones the repository, analyzes all source code files, and provides detailed security insights.

        Args:
            repository_url: Git repository URL to analyze (HTTPS or SSH)
            analysis_depth: Depth of analysis (comprehensive, standard, quick)
            include_dependencies: Whether to include dependency vulnerability analysis
            grep_patterns: Comma-separated grep patterns to search for (e.g., "password,secret,api_key")
            clone_depth: Git clone depth (1 for latest commit only, 0 for full history)
            output_format: Output format (rich, json, minimal)

        Returns:
            Comprehensive repository security analysis with AI insights and recommendations
        """
        import tempfile
        import shutil
        import subprocess
        import os
        from pathlib import Path

        # Import the analyzer
        try:
            from ..ai_source_code_analyzer import AISourceCodeAnalyzer
        except ImportError:
            return {
                "success": False,
                "error": "AISourceCodeAnalyzer not available. Please ensure all dependencies are installed."
            }

        async with client:
            try:
                # Create temporary directory for repository
                with tempfile.TemporaryDirectory() as temp_dir:
                    repo_path = Path(temp_dir) / "repo"

                    # Display beautiful progress with Rich
                    if RICH_AVAILABLE and output_format == "rich":
                        from rich.console import Console
                        from rich.panel import Panel
                        from rich.text import Text
                        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
                        from rich.table import Table
                        from rich.columns import Columns
                        from rich.layout import Layout

                        console = Console()
                        console.print()
                        console.print(Panel.fit(
                            "[bold blue]🔍 VectorHunt AI - Repository Security Analysis[/bold blue]",
                            title="🚀 Starting Analysis",
                            border_style="blue"
                        ))

                        # Repository cloning progress
                        with Progress(
                            SpinnerColumn(),
                            TextColumn("[progress.description]{task.description}"),
                            BarColumn(),
                            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                            TimeElapsedColumn(),
                            console=console
                        ) as progress:
                            clone_task = progress.add_task("📥 Cloning repository...", total=100)

                            # Clone repository
                            try:
                                clone_cmd = ["git", "clone"]
                                if clone_depth > 0:
                                    clone_cmd.extend(["--depth", str(clone_depth)])
                                clone_cmd.extend([repository_url, str(repo_path)])

                                process = await asyncio.create_subprocess_exec(
                                    *clone_cmd,
                                    stdout=asyncio.subprocess.PIPE,
                                    stderr=asyncio.subprocess.PIPE,
                                    cwd=temp_dir
                                )

                                stdout, stderr = await process.communicate()

                                if process.returncode != 0:
                                    error_msg = stderr.decode().strip()
                                    console.print(f"[red]❌ Failed to clone repository: {error_msg}[/red]")
                                    return {"success": False, "error": f"Git clone failed: {error_msg}"}

                                progress.update(clone_task, completed=100)
                                console.print("[green]✅ Repository cloned successfully[/green]")

                            except Exception as e:
                                console.print(f"[red]❌ Repository cloning failed: {e}[/red]")
                                return {"success": False, "error": f"Repository cloning failed: {e}"}

                            # Repository information
                            try:
                                # Get repository info
                                result = await asyncio.create_subprocess_exec(
                                    "git", "log", "--oneline", "-1",
                                    cwd=str(repo_path),
                                    stdout=asyncio.subprocess.PIPE,
                                    stderr=asyncio.subprocess.PIPE
                                )
                                stdout, stderr = await result.communicate()
                                latest_commit = stdout.decode().strip().split()[0] if stdout else "unknown"

                                result = await asyncio.create_subprocess_exec(
                                    "git", "branch", "--show-current",
                                    cwd=str(repo_path),
                                    stdout=asyncio.subprocess.PIPE,
                                    stderr=asyncio.subprocess.PIPE
                                )
                                stdout, stderr = await result.communicate()
                                current_branch = stdout.decode().strip() or "main"

                                # Count files
                                total_files = sum(1 for _ in repo_path.rglob('*') if _.is_file())
                                code_files = sum(1 for _ in repo_path.rglob('*')
                                               if _.is_file() and _.suffix in ['.py', '.js', '.ts', '.java', '.cs', '.php', '.rb', '.go', '.rs'])

                                console.print()
                                console.print(Panel.fit(
                                    f"[bold]Repository:[/bold] {repository_url}\n"
                                    f"[bold]Branch:[/bold] {current_branch}\n"
                                    f"[bold]Latest Commit:[/bold] {latest_commit}\n"
                                    f"[bold]Total Files:[/bold] {total_files}\n"
                                    f"[bold]Code Files:[/bold] {code_files}",
                                    title="📊 Repository Information",
                                    border_style="green"
                                ))

                            except Exception as e:
                                console.print(f"[yellow]⚠️ Could not retrieve repository info: {e}[/yellow]")

                            # Advanced grep analysis
                            grep_results = {}
                            if grep_patterns:
                                grep_task = progress.add_task("🔍 Performing advanced grep analysis...", total=100)

                                patterns = [p.strip() for p in grep_patterns.split(',') if p.strip()]
                                grep_results = {}

                                for pattern in patterns:
                                    try:
                                        # Use ripgrep if available, fallback to grep
                                        rg_cmd = ["rg", "--line-number", "--no-heading", pattern, str(repo_path)]
                                        process = await asyncio.create_subprocess_exec(
                                            *rg_cmd,
                                            stdout=asyncio.subprocess.PIPE,
                                            stderr=asyncio.subprocess.PIPE
                                        )
                                        stdout, stderr = await process.communicate()

                                        if process.returncode == 0:
                                            lines = stdout.decode().split('\n')[:50]  # Limit results
                                            grep_results[pattern] = {
                                                "count": len([l for l in lines if l.strip()]),
                                                "matches": lines[:10]  # Show first 10 matches
                                            }
                                        else:
                                            # Fallback to grep
                                            grep_cmd = ["grep", "-r", "-n", pattern, str(repo_path)]
                                            process = await asyncio.create_subprocess_exec(
                                                *grep_cmd,
                                                stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE
                                            )
                                            stdout, stderr = await process.communicate()

                                            if process.returncode == 0:
                                                lines = stdout.decode().split('\n')[:50]
                                                grep_results[pattern] = {
                                                    "count": len([l for l in lines if l.strip()]),
                                                    "matches": lines[:10]
                                                }
                                            else:
                                                grep_results[pattern] = {"count": 0, "matches": []}

                                    except Exception as e:
                                        grep_results[pattern] = {"count": 0, "matches": [], "error": str(e)}

                                progress.update(grep_task, completed=100)

                                # Display grep results
                                if grep_results:
                                    console.print()
                                    grep_table = Table(title="🔍 Advanced Grep Analysis Results")
                                    grep_table.add_column("Pattern", style="cyan")
                                    grep_table.add_column("Matches Found", style="magenta")
                                    grep_table.add_column("Sample Matches", style="yellow")

                                    for pattern, results in grep_results.items():
                                        count = results.get("count", 0)
                                        matches = results.get("matches", [])[:3]
                                        sample_text = "\n".join(matches) if matches else "No matches"

                                        grep_table.add_row(pattern, str(count), sample_text[:100] + "..." if len(sample_text) > 100 else sample_text)

                                    console.print(grep_table)

                            # AI-Powered Code Analysis
                            analysis_task = progress.add_task("🤖 Running AI-powered security analysis...", total=100)

                            analyzer = AISourceCodeAnalyzer()

                            # Determine languages to analyze based on repository content
                            languages = []
                            if any(repo_path.rglob('*.py')): languages.append('python')
                            if any(repo_path.rglob('*.js')) or any(repo_path.rglob('*.jsx')): languages.append('javascript')
                            if any(repo_path.rglob('*.ts')) or any(repo_path.rglob('*.tsx')): languages.append('typescript')
                            if any(repo_path.rglob('*.java')): languages.append('java')
                            if any(repo_path.rglob('*.cs')): languages.append('csharp')
                            if any(repo_path.rglob('*.php')): languages.append('php')
                            if any(repo_path.rglob('*.rb')): languages.append('ruby')
                            if any(repo_path.rglob('*.go')): languages.append('go')
                            if any(repo_path.rglob('*.rs')): languages.append('rust')

                            # Perform comprehensive analysis
                            analysis_result = await analyzer.analyze_codebase(
                                str(repo_path),
                                languages=languages if languages else None,
                                include_dependencies=include_dependencies
                            )

                            progress.update(analysis_task, completed=100)

                            # Display analysis results beautifully
                            console.print()
                            console.print(Panel.fit(
                                "[bold green]🎯 Analysis Complete![/bold green]",
                                title="✅ Security Assessment Results",
                                border_style="green"
                            ))

                            # Summary statistics
                            summary_table = Table(title="📈 Analysis Summary")
                            summary_table.add_column("Metric", style="cyan")
                            summary_table.add_column("Value", style="magenta")

                            summary_table.add_row("Files Analyzed", str(analysis_result.get('total_files', 0)))
                            summary_table.add_row("Languages Detected", ", ".join(analysis_result.get('languages', {}).keys()))
                            summary_table.add_row("Total Vulnerabilities", str(analysis_result.get('total_vulnerabilities', 0)))
                            summary_table.add_row("Security Score", f"{analysis_result.get('average_security_score', 0):.1f}/100")
                            summary_table.add_row("Quality Score", f"{analysis_result.get('average_quality_score', 0):.1f}/100")

                            console.print(summary_table)

                            # Vulnerability breakdown
                            if 'vulnerability_breakdown' in analysis_result:
                                console.print()
                                vuln_table = Table(title="🚨 Vulnerability Breakdown")
                                vuln_table.add_column("Severity", style="red")
                                vuln_table.add_column("Count", style="yellow")

                                severity_colors = {
                                    'critical': 'red',
                                    'high': 'red',
                                    'medium': 'yellow',
                                    'low': 'green',
                                    'info': 'blue'
                                }

                                for severity, count in analysis_result['vulnerability_breakdown'].items():
                                    vuln_table.add_row(
                                        f"[{severity_colors.get(severity, 'white')}]{severity.upper()}[/{severity_colors.get(severity, 'white')}]",
                                        str(count)
                                    )

                                console.print(vuln_table)

                            # AI Insights
                            if 'ai_insights' in analysis_result:
                                insights = analysis_result['ai_insights']
                                console.print()
                                console.print(Panel.fit(
                                    f"[bold]Risk Level:[/bold] {insights.get('risk_level', 'Unknown')}\n\n"
                                    f"[bold]Strategic Assessment:[/bold]\n{insights.get('strategic_insights', '')[:500]}...",
                                    title="🧠 AI Strategic Insights",
                                    border_style="blue"
                                ))

                                # Priority actions
                                if 'priority_actions' in insights and insights['priority_actions']:
                                    console.print()
                                    console.print("[bold cyan]🎯 Priority Actions:[/bold cyan]")
                                    for i, action in enumerate(insights['priority_actions'][:5], 1):
                                        console.print(f"  {i}. {action}")

                            # Overall assessment
                            if 'overall_assessment' in analysis_result:
                                assessment = analysis_result['overall_assessment']
                                console.print()
                                console.print(Panel.fit(
                                    f"[bold]Risk Level:[/bold] {assessment.get('risk_level', 'Unknown')}\n"
                                    f"[bold]Maturity Level:[/bold] {assessment.get('maturity_level', 'Unknown')}\n\n"
                                    f"[bold]Critical Recommendations:[/bold]\n" +
                                    "\n".join(f"• {rec}" for rec in assessment.get('recommendations', [])[:3]),
                                    title="📋 Overall Assessment",
                                    border_style="yellow"
                                ))

                            # Dependency analysis
                            if include_dependencies and 'dependencies' in analysis_result:
                                deps = analysis_result['dependencies']
                                if deps:
                                    console.print()
                                    dep_table = Table(title="📦 Dependency Vulnerabilities")
                                    dep_table.add_column("Package", style="cyan")
                                    dep_table.add_column("Version", style="white")
                                    dep_table.add_column("Vulnerability", style="red")
                                    dep_table.add_column("Severity", style="yellow")

                                    for dep in deps[:10]:  # Show top 10
                                        dep_table.add_row(
                                            dep.get('package', 'Unknown'),
                                            dep.get('version', 'Unknown'),
                                            dep.get('vulnerability_id', 'Unknown'),
                                            dep.get('severity', 'Unknown').upper()
                                        )

                                    console.print(dep_table)

                            # Code clone detection
                            console.print()
                            clone_analysis = await analyzer.detect_code_clones(str(repo_path))
                            if clone_analysis.get('success', False):
                                console.print(Panel.fit(
                                    f"[bold]Code Clones Detected:[/bold] {clone_analysis.get('clones_detected', 0)}\n"
                                    f"[bold]Files Scanned:[/bold] {clone_analysis.get('total_files_scanned', 0)}\n"
                                    f"[bold]Risk Level:[/bold] {clone_analysis.get('risk_assessment', {}).get('risk_level', 'Low')}",
                                    title="🔄 Code Clone Analysis",
                                    border_style="magenta"
                                ))

                    else:
                        # Simple output mode (no Rich)
                        print(f"🔍 Analyzing repository: {repository_url}")

                        # Clone repository
                        clone_cmd = ["git", "clone"]
                        if clone_depth > 0:
                            clone_cmd.extend(["--depth", str(clone_depth)])
                        clone_cmd.extend([repository_url, str(repo_path)])

                        process = await asyncio.create_subprocess_exec(
                            *clone_cmd,
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                            cwd=temp_dir
                        )

                        stdout, stderr = await process.communicate()

                        if process.returncode != 0:
                            return {"success": False, "error": f"Git clone failed: {stderr.decode().strip()}"}

                        print("✅ Repository cloned successfully")

                        # Perform analysis
                        analyzer = AISourceCodeAnalyzer()
                        analysis_result = await analyzer.analyze_codebase(
                            str(repo_path),
                            include_dependencies=include_dependencies
                        )

                        print("✅ Analysis completed")

                    # Prepare return result
                    result = {
                        "success": True,
                        "repository_url": repository_url,
                        "analysis_timestamp": analysis_result.get('analysis_timestamp', datetime.now().isoformat()),
                        "summary": {
                            "total_files": analysis_result.get('total_files', 0),
                            "languages": list(analysis_result.get('languages', {}).keys()),
                            "total_vulnerabilities": analysis_result.get('total_vulnerabilities', 0),
                            "security_score": analysis_result.get('average_security_score', 0),
                            "quality_score": analysis_result.get('average_quality_score', 0)
                        },
                        "vulnerability_breakdown": analysis_result.get('vulnerability_breakdown', {}),
                        "ai_insights": analysis_result.get('ai_insights', {}),
                        "overall_assessment": analysis_result.get('overall_assessment', {}),
                        "dependencies": analysis_result.get('dependencies', []) if include_dependencies else [],
                        "grep_results": grep_results if grep_patterns else {}
                    }

                    logger.info(f"Repository analysis completed for {repository_url}")
                    return result

            except Exception as e:
                error_msg = f"Repository analysis failed: {e}"
                logger.error(error_msg)

                if RICH_AVAILABLE and output_format == "rich":
                    console.print(f"[red]❌ {error_msg}[/red]")

                return {"success": False, "error": error_msg}


async def main():
    """Main MCP server entry point"""
    try:
        logger.info("Starting VectorHunt AI MCP Server")
        logger.info("🔄 Real-time streaming enabled for AI platforms")
        logger.info("🤖 Compatible with Claude, ChatGPT, Copilot, Gemini, and local models")
        logger.info("Ready to serve AI agents with enterprise security testing capabilities")

        if RICH_AVAILABLE:
            # Rich enhanced output
            console.print("[green]✅ MCP Server ready for AI platform integration[/green]")
            console.print("[blue]📡 Use this configuration in your AI assistant:[/blue]")
            console.print(f"   [white]Command: python {Path(__file__).parent.parent.parent}/start_mcp.py[/white]")
            console.print(f"   [white]Working Directory: {Path(__file__).parent.parent.parent}[/white]")
            console.print("   [white]Environment: VECTORHUNT_SERVER_URL=http://localhost:8080[/white]")
        else:
            # Simple MCP server without complex async operations
            print("✅ MCP Server ready for AI platform integration")
            print("📡 Use this configuration in your AI assistant:")
            print(f"   Command: python {Path(__file__).parent.parent.parent}/start_mcp.py")
            print(f"   Working Directory: {Path(__file__).parent.parent.parent}")
            print("   Environment: VECTORHUNT_SERVER_URL=http://localhost:8080")

        # Keep server alive
        while True:
            await asyncio.sleep(1)

    except Exception as e:
        logger.error(f"MCP server failed: {e}")
        if RICH_AVAILABLE:
            console.print(f"[bold red]❌ MCP server failed: {e}[/bold red]")
        else:
            print(f"❌ MCP server failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())