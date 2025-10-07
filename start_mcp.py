#!/usr/bin/env python3
"""
VectorHunt AI - MCP Server Entry Point
For AI platform integration (Claude, ChatGPT, 5ire AI, etc.)
"""

import sys
import json
import requests
import subprocess
from pathlib import Path

# Add project to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

# Check if we should use virtual environment
venv_python = project_root / "venv" / "bin" / "python"
if venv_python.exists():
    # Re-execute with venv Python
    args = [str(venv_python)] + sys.argv
    subprocess.run(args)
    sys.exit(0)

try:
    from mcp.server.fastmcp import FastMCP
    from mcp.server.stdio import stdio_server
    MCP_AVAILABLE = True
except ImportError:
    print("❌ MCP not available. Install with: pip install mcp")
    sys.exit(1)

# Try to import Rich for enhanced output
try:
    from rich.console import Console
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False


def create_mcp_server():
    """Create MCP server with VectorHunt AI tools"""
    
    mcp = FastMCP("vectorhunt-ai")
    
    @mcp.tool()
    def test_connection() -> dict:
        """Test MCP connection to VectorHunt AI"""
        try:
            response = requests.get("http://localhost:8080/api/health", timeout=5)
            if response.status_code == 200:
                return {
                    "success": True,
                    "message": "VectorHunt AI MCP server connected successfully",
                    "server_status": response.json(),
                    "timestamp": "2025-01-01T00:00:00Z"
                }
            else:
                return {
                    "success": False,
                    "error": f"Server returned {response.status_code}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": f"Connection failed: {str(e)}"
            }
    
    @mcp.tool()
    def analyze_target(target: str) -> dict:
        """
        Analyze target using VectorHunt AI intelligent decision engine.
        Provides comprehensive target profiling with technology detection and risk assessment.
        
        Args:
            target: Target URL, IP address, or domain to analyze
        """
        try:
            url = "http://localhost:8080/api/targets/analyze"
            data = {"target": target}
            
            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def nmap_scan(target: str, scan_type: str = "-sV", ports: str = "", stream: bool = False) -> dict:
        """
        Execute Nmap network scan with intelligent parameter optimization.

        Args:
            target: Target IP address, hostname, or URL
            scan_type: Nmap scan type (e.g., -sV for version detection, -sS for SYN scan)
            ports: Specific ports to scan (e.g., "80,443,8080" or "1-1000")
            stream: Enable real-time streaming output (like terminal output)
        """
        try:
            url = "http://localhost:8080/api/scans/nmap"
            data = {
                "target": target,
                "scan_type": scan_type,
                "ports": ports,
                "stream": stream
            }

            if stream:
                # For streaming, we need to handle Server-Sent Events
                response = requests.post(url, json=data, stream=True, timeout=300)

                if response.status_code == 200:
                    # Process streaming response
                    results = []
                    for line in response.iter_lines():
                        if line:
                            line_str = line.decode('utf-8')
                            if line_str.startswith('data: '):
                                data_content = line_str[6:]  # Remove 'data: ' prefix
                                if data_content.startswith('SCAN_COMPLETED:'):
                                    status = data_content.split(':')[1]
                                    return {
                                        "success": status == "SUCCESS",
                                        "message": f"Nmap scan completed with status: {status}",
                                        "streaming_output": results,
                                        "target": target
                                    }
                                elif data_content.startswith('ERROR:'):
                                    return {
                                        "success": False,
                                        "error": data_content[6:],
                                        "streaming_output": results
                                    }
                                else:
                                    results.append(data_content)
                                    if RICH_AVAILABLE:
                                        console.print(f"[dim]{data_content}[/dim]")
                                    else:
                                        print(data_content)
                    return {
                        "success": True,
                        "streaming_output": results,
                        "target": target
                    }
                else:
                    return {
                        "success": False,
                        "error": f"HTTP {response.status_code}: {response.text}"
                    }
            else:
                # Original non-streaming behavior
                response = requests.post(url, json=data, timeout=60)
                if response.status_code == 200:
                    return response.json()
                else:
                    return {
                        "success": False,
                        "error": f"HTTP {response.status_code}: {response.text}"
                    }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def nuclei_scan(target: str, severity: str = "critical,high,medium", tags: str = "") -> dict:
        """
        Execute Nuclei vulnerability scan with AI-optimized templates.
        
        Args:
            target: Target URL or IP address
            severity: Vulnerability severity filter (critical,high,medium,low,info)
            tags: Template tags to include (e.g., "cve,rce,sqli")
        """
        try:
            url = "http://localhost:8080/api/scans/nuclei"
            data = {
                "target": target,
                "severity": severity,
                "tags": tags
            }
            
            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def gobuster_scan(url: str, mode: str = "dir", wordlist: str = "") -> dict:
        """
        Execute Gobuster directory/file discovery scan.
        
        Args:
            url: Target URL to scan
            mode: Scan mode (dir, dns, fuzz, vhost)
            wordlist: Custom wordlist path (optional, uses default if empty)
        """
        try:
            api_url = "http://localhost:8080/api/scans/gobuster"
            data = {
                "url": url,
                "mode": mode,
                "wordlist": wordlist if wordlist else "/usr/share/wordlists/dirb/common.txt"
            }
            
            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def http_security_analysis(url: str, comprehensive: bool = True) -> dict:
        """
        Perform comprehensive HTTP security analysis including headers, SSL, and technology detection.
        
        Args:
            url: Target URL for analysis
            comprehensive: Whether to perform comprehensive analysis
        """
        try:
            api_url = "http://localhost:8080/api/http/analyze"
            data = {"url": url, "comprehensive": comprehensive}
            
            response = requests.post(api_url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def web_crawl_analysis(url: str, max_depth: int = 3, max_pages: int = 100) -> dict:
        """
        Perform web crawling and endpoint discovery.
        
        Args:
            url: Target URL to crawl
            max_depth: Maximum crawling depth
            max_pages: Maximum pages to analyze
        """
        try:
            api_url = "http://localhost:8080/api/http/crawl"
            data = {
                "url": url,
                "max_depth": max_depth,
                "max_pages": max_pages
            }
            
            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def browser_security_analysis(url: str, headless: bool = True) -> dict:
        """
        Perform browser-based security analysis with dynamic testing.
        
        Args:
            url: Target URL for browser analysis
            headless: Whether to run browser in headless mode
        """
        try:
            api_url = "http://localhost:8080/api/http/browser-analyze"
            data = {
                "url": url,
                "headless": headless
            }
            
            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def create_attack_chain(target: str, objective: str = "comprehensive") -> dict:
        """
        Create intelligent attack chain using AI-driven tool selection.
        
        Args:
            target: Target for attack chain
            objective: Attack objective (comprehensive, quick, stealth)
        """
        try:
            url = "http://localhost:8080/api/targets/attack-chain"
            data = {
                "target": target,
                "objective": objective
            }
            
            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def search_vulnerabilities(query: str, limit: int = 10) -> dict:
        """
        Search vulnerabilities in VectorHunt AI knowledge base.
        
        Args:
            query: Search query for vulnerabilities
            limit: Maximum number of results
        """
        try:
            url = "http://localhost:8080/api/knowledge-base/vulnerabilities/search"
            data = {
                "query": query,
                "limit": limit
            }
            
            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def generate_report(target: str, report_type: str = "comprehensive", format_type: str = "html") -> dict:
        """
        Generate comprehensive security assessment report.
        
        Args:
            target: Target for report generation
            report_type: Type of report (comprehensive, executive, technical)
            format_type: Output format (html, pdf, json)
        """
        try:
            url = "http://localhost:8080/api/reports/generate"
            data = {
                "target": target,
                "report_type": report_type,
                "format": format_type
            }
            
            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def run_portswigger_lab(lab_id: str, automated: bool = True) -> dict:
        """
        Run PortSwigger Web Security Academy lab test.
        
        Args:
            lab_id: PortSwigger lab identifier (e.g., "sqli_union_1", "xss_reflected_1")
            automated: Whether to run automated testing
        """
        try:
            url = f"http://localhost:8080/api/benchmarks/portswigger/test/{lab_id}"
            data = {"automated": automated}
            
            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def get_system_status() -> dict:
        """
        Get comprehensive VectorHunt AI system status including agents and performance.
        """
        try:
            url = "http://localhost:8080/api/health"
            
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def prowler_cloud_scan(provider: str = "aws", profile: str = "default", region: str = "") -> dict:
        """
        Execute Prowler cloud security assessment.
        
        Args:
            provider: Cloud provider (aws, azure, gcp)
            profile: Cloud provider profile
            region: Specific region to scan
        """
        try:
            url = "http://localhost:8080/api/cloud/prowler/scan"
            data = {
                "provider": provider,
                "profile": profile,
                "region": region
            }
            
            response = requests.post(url, json=data, timeout=300)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def trivy_container_scan(target: str, scan_type: str = "image", severity: str = "HIGH,CRITICAL") -> dict:
        """
        Execute Trivy container/filesystem vulnerability scan.
        
        Args:
            target: Target image name or filesystem path
            scan_type: Type of scan (image, fs, repo)
            severity: Severity filter (UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL)
        """
        try:
            url = "http://localhost:8080/api/cloud/trivy/scan"
            data = {
                "target": target,
                "scan_type": scan_type,
                "severity": severity
            }
            
            response = requests.post(url, json=data, timeout=300)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    @mcp.tool()
    def comprehensive_security_scan(target: str) -> dict:
        """
        Perform comprehensive security scan combining multiple tools.

        Args:
            target: Target URL, IP, or domain for comprehensive scanning
        """
        try:
            results = {}

            # 1. Target analysis
            analyze_result = analyze_target(target)
            results["target_analysis"] = analyze_result

            # 2. HTTP security analysis if it's a web target
            if target.startswith(('http://', 'https://')):
                http_result = http_security_analysis(target)
                results["http_analysis"] = http_result

                # 3. Directory discovery
                gobuster_result = gobuster_scan(target)
                results["directory_discovery"] = gobuster_result

            # 4. Vulnerability scan
            nuclei_result = nuclei_scan(target, "critical,high,medium")
            results["vulnerability_scan"] = nuclei_result

            # 5. Network scan
            nmap_result = nmap_scan(target, "-sV -sC")
            results["network_scan"] = nmap_result

            return {
                "success": True,
                "target": target,
                "comprehensive_results": results,
                "scan_summary": {
                    "total_scans": len(results),
                    "completed_scans": sum(1 for r in results.values() if r.get("success")),
                    "timestamp": "2025-01-01T00:00:00Z"
                }
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def dirb_scan(url: str, wordlist: str = "") -> dict:
        """
        Execute Dirb directory scan.

        Args:
            url: Target URL to scan
            wordlist: Custom wordlist path (optional, uses default if empty)
        """
        try:
            api_url = "http://localhost:8080/api/scans/dirb"
            data = {
                "url": url,
                "wordlist": wordlist if wordlist else "/usr/share/wordlists/dirb/common.txt"
            }

            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def nikto_scan(target: str, additional_args: str = "") -> dict:
        """
        Execute Nikto web vulnerability scan.

        Args:
            target: Target URL or IP address
            additional_args: Additional Nikto arguments
        """
        try:
            url = "http://localhost:8080/api/scans/nikto"
            data = {
                "target": target,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def ffuf_scan(url: str, wordlist: str = "", mode: str = "directory",
                  match_codes: str = "200,204,301,302,307,401,403", additional_args: str = "") -> dict:
        """
        Execute FFuf fuzzing scan.

        Args:
            url: Target URL
            wordlist: Wordlist file path
            mode: Scan mode
            match_codes: HTTP status codes to match
            additional_args: Additional FFuf arguments
        """
        try:
            api_url = "http://localhost:8080/api/scans/ffuf"
            data = {
                "url": url,
                "wordlist": wordlist if wordlist else "/usr/share/wordlists/dirb/common.txt",
                "mode": mode,
                "match_codes": match_codes,
                "additional_args": additional_args
            }

            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def amass_scan(domain: str, mode: str = "enum", additional_args: str = "") -> dict:
        """
        Execute Amass subdomain enumeration.

        Args:
            domain: Target domain
            mode: Enumeration mode
            additional_args: Additional Amass arguments
        """
        try:
            url = "http://localhost:8080/api/scans/amass"
            data = {
                "domain": domain,
                "mode": mode,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def sqlmap_scan(url: str, data_param: str = "", additional_args: str = "") -> dict:
        """
        Execute SQLMap SQL injection scan.

        Args:
            url: Target URL
            data_param: POST data parameter
            additional_args: Additional SQLMap arguments
        """
        try:
            api_url = "http://localhost:8080/api/scans/sqlmap"
            data = {
                "url": url,
                "data": data_param,
                "additional_args": additional_args
            }

            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def wpscan_scan(url: str, additional_args: str = "") -> dict:
        """
        Execute WPScan WordPress vulnerability scan.

        Args:
            url: Target WordPress URL
            additional_args: Additional WPScan arguments
        """
        try:
            api_url = "http://localhost:8080/api/scans/wpscan"
            data = {
                "url": url,
                "additional_args": additional_args
            }

            response = requests.post(api_url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def enum4linux_scan(target: str, additional_args: str = "-a") -> dict:
        """
        Execute Enum4Linux SMB enumeration.

        Args:
            target: Target IP address
            additional_args: Additional Enum4Linux arguments
        """
        try:
            url = "http://localhost:8080/api/scans/enum4linux"
            data = {
                "target": target,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def hydra_scan(target: str, service: str, username: str = "", username_file: str = "",
                   password: str = "", password_file: str = "", additional_args: str = "") -> dict:
        """
        Execute Hydra password cracking.

        Args:
            target: Target IP address or hostname
            service: Service to attack (ssh, ftp, etc.)
            username: Single username
            username_file: Username wordlist file
            password: Single password
            password_file: Password wordlist file
            additional_args: Additional Hydra arguments
        """
        try:
            url = "http://localhost:8080/api/scans/hydra"
            data = {
                "target": target,
                "service": service,
                "username": username,
                "username_file": username_file,
                "password": password,
                "password_file": password_file,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def john_scan(hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt",
                  format_type: str = "", additional_args: str = "") -> dict:
        """
        Execute John the Ripper hash cracking.

        Args:
            hash_file: Path to hash file
            wordlist: Wordlist file path
            format_type: Hash format
            additional_args: Additional John arguments
        """
        try:
            url = "http://localhost:8080/api/scans/john"
            data = {
                "hash_file": hash_file,
                "wordlist": wordlist,
                "format_type": format_type,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=1800)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def hashcat_scan(hash_file: str, hash_type: str, attack_mode: str = "0",
                     wordlist: str = "/usr/share/wordlists/rockyou.txt", mask: str = "",
                     additional_args: str = "") -> dict:
        """
        Execute Hashcat hash cracking.

        Args:
            hash_file: Path to hash file
            hash_type: Hash type number
            attack_mode: Attack mode
            wordlist: Wordlist file path
            mask: Password mask
            additional_args: Additional Hashcat arguments
        """
        try:
            url = "http://localhost:8080/api/scans/hashcat"
            data = {
                "hash_file": hash_file,
                "hash_type": hash_type,
                "attack_mode": attack_mode,
                "wordlist": wordlist,
                "mask": mask,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=3600)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def netexec_scan(target: str, protocol: str = "smb", username: str = "",
                     password: str = "", hash_value: str = "", module: str = "",
                     additional_args: str = "") -> dict:
        """
        Execute NetExec network enumeration.

        Args:
            target: Target IP address or hostname
            protocol: Protocol (smb, ldap, etc.)
            username: Username
            password: Password
            hash_value: NTLM hash
            module: NetExec module
            additional_args: Additional arguments
        """
        try:
            url = "http://localhost:8080/api/scans/netexec"
            data = {
                "target": target,
                "protocol": protocol,
                "username": username,
                "password": password,
                "hash": hash_value,
                "module": module,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def smbmap_scan(target: str, username: str = "", password: str = "",
                    domain: str = "", additional_args: str = "") -> dict:
        """
        Execute SMBMap SMB share enumeration.

        Args:
            target: Target IP address
            username: Username
            password: Password
            domain: Domain
            additional_args: Additional SMBMap arguments
        """
        try:
            url = "http://localhost:8080/api/scans/smbmap"
            data = {
                "target": target,
                "username": username,
                "password": password,
                "domain": domain,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def rustscan_scan(target: str, ports: str = "", ulimit: int = 5000,
                      batch_size: int = 4500, timeout_ms: int = 1500,
                      scripts: bool = False, additional_args: str = "") -> dict:
        """
        Execute RustScan fast port scanning.

        Args:
            target: Target IP address or hostname
            ports: Specific ports to scan
            ulimit: File descriptor limit
            batch_size: Batch size
            timeout_ms: Timeout in milliseconds
            scripts: Whether to run scripts
            additional_args: Additional RustScan arguments
        """
        try:
            url = "http://localhost:8080/api/scans/rustscan"
            data = {
                "target": target,
                "ports": ports,
                "ulimit": ulimit,
                "batch_size": batch_size,
                "timeout_ms": timeout_ms,
                "scripts": scripts,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def masscan_scan(target: str, ports: str = "1-65535", rate: int = 1000,
                     interface: str = "", router_mac: str = "", source_ip: str = "",
                     banners: bool = False, additional_args: str = "") -> dict:
        """
        Execute Masscan high-speed scanning.

        Args:
            target: Target IP address or range
            ports: Ports to scan
            rate: Packet rate
            interface: Network interface
            router_mac: Router MAC address
            source_ip: Source IP address
            banners: Whether to grab banners
            additional_args: Additional Masscan arguments
        """
        try:
            url = "http://localhost:8080/api/scans/masscan"
            data = {
                "target": target,
                "ports": ports,
                "rate": rate,
                "interface": interface,
                "router_mac": router_mac,
                "source_ip": source_ip,
                "banners": banners,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def volatility_analyze(memory_file: str, plugin: str, profile: str = "",
                           additional_args: str = "") -> dict:
        """
        Execute Volatility memory analysis.

        Args:
            memory_file: Path to memory dump file
            plugin: Volatility plugin to run
            profile: Memory profile
            additional_args: Additional Volatility arguments
        """
        try:
            url = "http://localhost:8080/api/tools/volatility"
            data = {
                "memory_file": memory_file,
                "plugin": plugin,
                "profile": profile,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def msfvenom_generate(payload: str, format_type: str = "raw", output_file: str = "",
                          encoder: str = "", iterations: str = "", lhost: str = "127.0.0.1",
                          lport: int = 4444, additional_args: str = "") -> dict:
        """
        Generate payload using MSFVenom.

        Args:
            payload: Payload type
            format_type: Output format
            output_file: Output file path
            encoder: Encoder to use
            iterations: Encoding iterations
            lhost: Local host
            lport: Local port
            additional_args: Additional MSFVenom arguments
        """
        try:
            url = "http://localhost:8080/api/tools/msfvenom"
            data = {
                "payload": payload,
                "format": format_type,
                "output_file": output_file,
                "encoder": encoder,
                "iterations": iterations,
                "lhost": lhost,
                "lport": lport,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def gdb_analyze(binary: str, commands: str = "", script_file: str = "",
                    additional_args: str = "") -> dict:
        """
        Execute GDB binary analysis.

        Args:
            binary: Path to binary file
            commands: GDB commands to execute
            script_file: GDB script file
            additional_args: Additional GDB arguments
        """
        try:
            url = "http://localhost:8080/api/tools/gdb"
            data = {
                "binary": binary,
                "commands": commands,
                "script_file": script_file,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def radare2_analyze(binary: str, commands: str = "", additional_args: str = "") -> dict:
        """
        Execute Radare2 binary analysis.

        Args:
            binary: Path to binary file
            commands: Radare2 commands to execute
            additional_args: Additional Radare2 arguments
        """
        try:
            url = "http://localhost:8080/api/tools/radare2"
            data = {
                "binary": binary,
                "commands": commands,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def binwalk_analyze(file_path: str, extract: bool = False, additional_args: str = "") -> dict:
        """
        Execute Binwalk file analysis.

        Args:
            file_path: Path to file to analyze
            extract: Whether to extract files
            additional_args: Additional Binwalk arguments
        """
        try:
            url = "http://localhost:8080/api/tools/binwalk"
            data = {
                "file_path": file_path,
                "extract": extract,
                "additional_args": additional_args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def ropgadget_search(binary: str) -> dict:
        """
        Search for ROP gadgets in binary.

        Args:
            binary: Path to binary file
        """
        try:
            url = "http://localhost:8080/api/tools/ropgadget"
            data = {"binary": binary}

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def create_file(file_path: str, content: str) -> dict:
        """
        Create a new file with specified content.

        Args:
            file_path: Path where to create the file
            content: Content to write to the file
        """
        try:
            url = "http://localhost:8080/api/files/create"
            data = {
                "file_path": file_path,
                "content": content
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def modify_file(file_path: str, content: str, operation: str = "overwrite") -> dict:
        """
        Modify an existing file.

        Args:
            file_path: Path to the file to modify
            content: New content
            operation: Operation type (overwrite, append, replace)
        """
        try:
            url = "http://localhost:8080/api/files/modify"
            data = {
                "file_path": file_path,
                "content": content,
                "operation": operation
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def delete_file(file_path: str) -> dict:
        """
        Delete a file.

        Args:
            file_path: Path to the file to delete
        """
        try:
            url = "http://localhost:8080/api/files/delete"
            data = {"file_path": file_path}

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def list_files(directory: str = ".") -> dict:
        """
        List files in a directory.

        Args:
            directory: Directory path to list
        """
        try:
            url = "http://localhost:8080/api/files/list"
            data = {"directory": directory}

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def generate_payload(attack_type: str, target_context: str = "",
                        evasion_level: str = "standard", custom_constraints: str = "") -> dict:
        """
        Generate advanced payload.

        Args:
            attack_type: Type of attack
            target_context: Target context information
            evasion_level: Evasion level
            custom_constraints: Custom constraints
        """
        try:
            url = "http://localhost:8080/api/ai/advanced-payload-generation"
            data = {
                "attack_type": attack_type,
                "target_context": target_context,
                "evasion_level": evasion_level,
                "custom_constraints": custom_constraints
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def install_python_package(package_name: str, version: str = "") -> dict:
        """
        Install Python package.

        Args:
            package_name: Package name to install
            version: Specific version (optional)
        """
        try:
            url = "http://localhost:8080/api/tools/python/install"
            data = {
                "package_name": package_name,
                "version": version
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_python_script(script_path: str, args: str = "") -> dict:
        """
        Execute Python script.

        Args:
            script_path: Path to Python script
            args: Command line arguments
        """
        try:
            url = "http://localhost:8080/api/tools/python/execute"
            data = {
                "script_path": script_path,
                "args": args
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_command(command: str, working_directory: str = "", timeout: int = 60) -> dict:
        """
        Execute system command.

        Args:
            command: Command to execute
            working_directory: Working directory
            timeout: Command timeout in seconds
        """
        try:
            url = "http://localhost:8080/api/tools/command"
            data = {
                "command": command,
                "working_directory": working_directory,
                "timeout": timeout
            }

            response = requests.post(url, json=data, timeout=timeout + 10)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def mobsf_scan(file_path: str) -> dict:
        """
        Execute MobSF mobile security analysis.

        Args:
            file_path: Path to mobile app file (APK/IPA)
        """
        try:
            url = "http://localhost:8080/api/mobile/mobsf/scan"
            data = {"file_path": file_path}

            response = requests.post(url, json=data, timeout=300)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def apk_analyze(file_path: str) -> dict:
        """
        Analyze Android APK file.

        Args:
            file_path: Path to APK file
        """
        try:
            url = "http://localhost:8080/api/mobile/apk/analyze"
            data = {"file_path": file_path}

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def ios_analyze(file_path: str) -> dict:
        """
        Analyze iOS application.

        Args:
            file_path: Path to iOS app file
        """
        try:
            url = "http://localhost:8080/api/mobile/ios/analyze"
            data = {"file_path": file_path}

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def frida_attach(process_name: str, script: str = "") -> dict:
        """
        Attach Frida to process.

        Args:
            process_name: Process name to attach to
            script: Frida script to execute
        """
        try:
            url = "http://localhost:8080/api/mobile/frida/attach"
            data = {
                "process_name": process_name,
                "script": script
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def list_agents() -> dict:
        """
        List all available agents.
        """
        try:
            url = "http://localhost:8080/api/agents"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_agent_status(agent_id: str) -> dict:
        """
        Get status of specific agent.

        Args:
            agent_id: Agent identifier
        """
        try:
            url = f"http://localhost:8080/api/agents/{agent_id}"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def create_agent_task(agent_id: str, task_name: str, description: str = "",
                         parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> dict:
        """
        Create task for agent.

        Args:
            agent_id: Agent identifier
            task_name: Task name
            description: Task description
            parameters: Task parameters (JSON string)
            priority: Task priority
            timeout: Task timeout in seconds
        """
        try:
            url = f"http://localhost:8080/api/agents/{agent_id}/tasks"
            data = {
                "name": task_name,
                "description": description,
                "parameters": parameters,
                "priority": priority,
                "timeout": timeout
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_task_status(task_id: str) -> dict:
        """
        Get status of specific task.

        Args:
            task_id: Task identifier
        """
        try:
            url = f"http://localhost:8080/api/agents/tasks/{task_id}"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_recon_agent(target: str, recon_type: str = "comprehensive",
                           depth: str = "standard") -> dict:
        """
        Execute reconnaissance agent.

        Args:
            target: Target for reconnaissance
            recon_type: Type of reconnaissance
            depth: Depth of analysis
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "reconnaissance",
                "name": f"Reconnaissance of {target}",
                "description": f"Execute {recon_type} reconnaissance on {target}",
                "parameters": f'{{"target": "{target}", "recon_type": "{recon_type}", "depth": "{depth}"}}',
                "priority": 1,
                "timeout": 1800
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_exploit_agent(target: str, exploit_type: str = "auto",
                             safe_mode: bool = True) -> dict:
        """
        Execute exploitation agent.

        Args:
            target: Target for exploitation
            exploit_type: Type of exploit
            safe_mode: Whether to use safe mode
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "exploitation",
                "name": f"Exploitation of {target}",
                "description": f"Execute {exploit_type} exploitation on {target}",
                "parameters": f'{{"target": "{target}", "exploit_type": "{exploit_type}", "safe_mode": {safe_mode}}}',
                "priority": 2,
                "timeout": 3600
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_report_agent(scan_results: str, target: str,
                            report_format: str = "html") -> dict:
        """
        Execute reporting agent.

        Args:
            scan_results: Scan results data
            target: Target name
            report_format: Report format
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "reporting",
                "name": f"Report generation for {target}",
                "description": f"Generate {report_format} report for {target}",
                "parameters": f'{{"scan_results": "{scan_results}", "target": "{target}", "report_format": "{report_format}"}}',
                "priority": 1,
                "timeout": 600
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def reinforcement_learn(scan_result: str) -> dict:
        """
        Reinforcement learning from scan results.

        Args:
            scan_result: Scan result data
        """
        try:
            url = "http://localhost:8080/api/ai/reinforcement/learn"
            data = {"scan_result": scan_result}

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def predictive_analyze(target: str, target_info: str = "{}") -> dict:
        """
        Predictive vulnerability analysis.

        Args:
            target: Target for analysis
            target_info: Target information (JSON string)
        """
        try:
            url = "http://localhost:8080/api/ai/predictive/analyze"
            data = {
                "target": target,
                "target_info": target_info
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def threat_intelligence_analyze(target: str, indicators: str = "[]") -> dict:
        """
        AI-powered threat intelligence analysis.

        Args:
            target: Target for analysis
            indicators: Threat indicators (JSON string)
        """
        try:
            url = "http://localhost:8080/api/ai/threat-intelligence/analyze"
            data = {
                "target": target,
                "indicators": indicators
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_reconnaissance_workflow(domain: str, scope: str = "",
                                        out_of_scope: str = "", program_type: str = "web") -> dict:
        """
        Bug bounty reconnaissance workflow.

        Args:
            domain: Target domain
            scope: In-scope assets
            out_of_scope: Out-of-scope assets
            program_type: Program type
        """
        try:
            url = "http://localhost:8080/api/bugbounty/reconnaissance-workflow"
            data = {
                "domain": domain,
                "scope": scope,
                "out_of_scope": out_of_scope,
                "program_type": program_type
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def http_framework_test(url: str, method: str = "GET", data: str = "{}",
                           headers: str = "{}", cookies: str = "{}", action: str = "request") -> dict:
        """
        HTTP framework test.

        Args:
            url: Target URL
            method: HTTP method
            data: Request data (JSON string)
            headers: Request headers (JSON string)
            cookies: Request cookies (JSON string)
            action: Action type
        """
        try:
            url_endpoint = "http://localhost:8080/api/tools/http-framework"
            request_data = {
                "url": url,
                "method": method,
                "data": data,
                "headers": headers,
                "cookies": cookies,
                "action": action
            }

            response = requests.post(url_endpoint, json=request_data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def browser_agent_inspect(url: str, headless: bool = True, wait_time: int = 5,
                             action: str = "navigate", proxy_port: int = None,
                             active_tests: bool = False) -> dict:
        """
        Browser agent inspection.

        Args:
            url: Target URL
            headless: Whether to run headless
            wait_time: Wait time in seconds
            action: Action to perform
            proxy_port: Proxy port
            active_tests: Whether to run active tests
        """
        try:
            url_endpoint = "http://localhost:8080/api/tools/browser-agent"
            request_data = {
                "url": url,
                "headless": headless,
                "wait_time": wait_time,
                "action": action,
                "proxy_port": proxy_port,
                "active_tests": active_tests
            }

            response = requests.post(url_endpoint, json=request_data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_agent_capabilities() -> dict:
        """
        Get agent capabilities.
        """
        try:
            url = "http://localhost:8080/api/agents/capabilities"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_espm_agent(target: str, assessment_type: str = "comprehensive",
                          compliance_frameworks: str = "nist,iso27001") -> dict:
        """
        Execute ESPM agent.

        Args:
            target: Target for assessment
            assessment_type: Type of assessment
            compliance_frameworks: Compliance frameworks
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "compliance",
                "name": f"ESPM assessment of {target}",
                "description": f"Execute {assessment_type} ESPM assessment on {target}",
                "parameters": f'{{"target": "{target}", "assessment_type": "{assessment_type}", "compliance_frameworks": "{compliance_frameworks}"}}',
                "priority": 1,
                "timeout": 1800
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_forensics_agent(target: str, evidence_type: str = "memory",
                               analysis_depth: str = "standard") -> dict:
        """
        Execute forensics agent.

        Args:
            target: Target for forensics
            evidence_type: Type of evidence
            analysis_depth: Depth of analysis
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "forensics",
                "name": f"Forensics analysis of {target}",
                "description": f"Execute {analysis_depth} forensics analysis on {target}",
                "parameters": f'{{"target": "{target}", "evidence_type": "{evidence_type}", "analysis_depth": "{analysis_depth}"}}',
                "priority": 2,
                "timeout": 3600
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_compliance_agent(target: str, frameworks: str = "nist,gdpr,hipaa",
                                assessment_scope: str = "full") -> dict:
        """
        Execute compliance agent.

        Args:
            target: Target for compliance assessment
            frameworks: Compliance frameworks
            assessment_scope: Assessment scope
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "compliance",
                "name": f"Compliance assessment of {target}",
                "description": f"Execute {assessment_scope} compliance assessment on {target}",
                "parameters": f'{{"target": "{target}", "frameworks": "{frameworks}", "assessment_scope": "{assessment_scope}"}}',
                "priority": 1,
                "timeout": 1800
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def execute_threat_intelligence_agent(indicators: str, analysis_type: str = "comprehensive",
                                         time_range: str = "30d") -> dict:
        """
        Execute threat intelligence agent.

        Args:
            indicators: Threat indicators
            analysis_type: Type of analysis
            time_range: Time range for analysis
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": "threat_intelligence",
                "name": "Threat intelligence analysis",
                "description": f"Execute {analysis_type} threat intelligence analysis",
                "parameters": f'{{"indicators": "{indicators}", "analysis_type": "{analysis_type}", "time_range": "{time_range}"}}',
                "priority": 2,
                "timeout": 1800
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_scan_status(scan_id: str) -> dict:
        """
        Get the status of a specific scan.

        Args:
            scan_id: Scan ID to check status for
        """
        try:
            url = f"http://localhost:8080/api/scans/{scan_id}/status"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_system_capabilities() -> dict:
        """
        Get comprehensive system capabilities.
        """
        try:
            url = "http://localhost:8080/api/system/capabilities"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def reinforcement_optimize(available_tools: str, context: str = "{}") -> dict:
        """
        Reinforcement learning optimization.

        Args:
            available_tools: Available tools string
            context: Context information
        """
        try:
            url = "http://localhost:8080/api/ai/reinforcement/optimize"
            data = {
                "available_tools": available_tools,
                "context": context
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def neural_optimize(tool_name: str, target_info: str = "{}",
                       current_params: str = "{}") -> dict:
        """
        Neural network optimization.

        Args:
            tool_name: Tool to optimize
            target_info: Target information
            current_params: Current parameters
        """
        try:
            url = "http://localhost:8080/api/ai/neural/optimize"
            data = {
                "tool_name": tool_name,
                "target_info": target_info,
                "current_parameters": current_params
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def train_ai_models(model_type: str = "all", training_data: str = "[]") -> dict:
        """
        Train AI models.

        Args:
            model_type: Type of model to train
            training_data: Training data
        """
        try:
            url = "http://localhost:8080/api/ai/train"
            data = {
                "model_type": model_type,
                "training_data": training_data
            }

            response = requests.post(url, json=data, timeout=300)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def get_ai_stats() -> dict:
        """
        Get AI system statistics.
        """
        try:
            url = "http://localhost:8080/api/ai/stats"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def frida_inject(process_name: str, script_path: str) -> dict:
        """
        Inject Frida script into process.

        Args:
            process_name: Process name to inject into
            script_path: Path to Frida script
        """
        try:
            url = "http://localhost:8080/api/mobile/frida/inject"
            data = {
                "process_name": process_name,
                "script_path": script_path
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def frida_processes() -> dict:
        """
        List Frida processes.
        """
        try:
            url = "http://localhost:8080/api/mobile/frida/processes"

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def frida_hook(process_name: str, function_name: str, script: str = "") -> dict:
        """
        Hook function with Frida.

        Args:
            process_name: Process name
            function_name: Function to hook
            script: Frida script
        """
        try:
            url = "http://localhost:8080/api/mobile/frida/hook"
            data = {
                "process_name": process_name,
                "function_name": function_name,
                "script": script
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def distribute_task(capability: str, task_name: str, description: str = "",
                       parameters: str = "{}", priority: int = 1, timeout: int = 3600) -> dict:
        """
        Distribute task to appropriate agent.

        Args:
            capability: Required capability
            task_name: Task name
            description: Task description
            parameters: Task parameters (JSON string)
            priority: Task priority
            timeout: Task timeout in seconds
        """
        try:
            url = "http://localhost:8080/api/agents/distribute"
            data = {
                "capability": capability,
                "name": task_name,
                "description": description,
                "parameters": parameters,
                "priority": priority,
                "timeout": timeout
            }

            response = requests.post(url, json=data, timeout=30)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_reconnaissance_workflow(domain: str, scope: str = "",
                                        out_of_scope: str = "", program_type: str = "web") -> dict:
        """
        Execute bug bounty reconnaissance workflow.

        Args:
            domain: Target domain
            scope: In-scope assets
            out_of_scope: Out-of-scope assets
            program_type: Program type
        """
        try:
            url = "http://localhost:8080/api/bugbounty/reconnaissance-workflow"
            data = {
                "domain": domain,
                "scope": scope,
                "out_of_scope": out_of_scope,
                "program_type": program_type
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_vulnerability_hunting(domain: str, priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                       bounty_range: str = "unknown") -> dict:
        """
        Execute bug bounty vulnerability hunting workflow.

        Args:
            domain: Target domain
            priority_vulns: Priority vulnerabilities
            bounty_range: Bounty range
        """
        try:
            url = "http://localhost:8080/api/bugbounty/vulnerability-hunting-workflow"
            data = {
                "domain": domain,
                "priority_vulns": priority_vulns,
                "bounty_range": bounty_range
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_business_logic_testing(domain: str, program_type: str = "web") -> dict:
        """
        Execute bug bounty business logic testing workflow.

        Args:
            domain: Target domain
            program_type: Program type
        """
        try:
            url = "http://localhost:8080/api/bugbounty/business-logic-workflow"
            data = {
                "domain": domain,
                "program_type": program_type
            }

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_osint_gathering(domain: str) -> dict:
        """
        Execute bug bounty OSINT gathering workflow.

        Args:
            domain: Target domain
        """
        try:
            url = "http://localhost:8080/api/bugbounty/osint-workflow"
            data = {"domain": domain}

            response = requests.post(url, json=data, timeout=120)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def bugbounty_comprehensive_assessment(domain: str, scope: str = "",
                                          priority_vulns: str = "rce,sqli,xss,idor,ssrf",
                                          include_osint: bool = True,
                                          include_business_logic: bool = True) -> dict:
        """
        Execute comprehensive bug bounty assessment.

        Args:
            domain: Target domain
            scope: Scope definition
            priority_vulns: Priority vulnerabilities
            include_osint: Include OSINT gathering
            include_business_logic: Include business logic testing
        """
        try:
            url = "http://localhost:8080/api/bugbounty/comprehensive-assessment"
            data = {
                "domain": domain,
                "scope": scope,
                "priority_vulns": priority_vulns,
                "include_osint": include_osint,
                "include_business_logic": include_business_logic
            }

            response = requests.post(url, json=data, timeout=300)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def create_ctf_challenge_workflow(challenge_id: str, title: str, category: str,
                                     difficulty: str, description: str) -> dict:
        """
        Create CTF challenge workflow.

        Args:
            challenge_id: Challenge ID
            title: Challenge title
            category: Challenge category
            difficulty: Difficulty level
            description: Challenge description
        """
        try:
            url = "http://localhost:8080/api/ctf/challenge-workflow"
            data = {
                "challenge_id": challenge_id,
                "title": title,
                "category": category,
                "difficulty": difficulty,
                "description": description
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def create_ctf_team_strategy(challenges_data: str, team_size: int = 4) -> dict:
        """
        Create CTF team strategy.

        Args:
            challenges_data: JSON string of challenges
            team_size: Team size
        """
        try:
            url = "http://localhost:8080/api/ctf/team-strategy"
            data = {
                "challenges": challenges_data,
                "team_size": team_size
            }

            response = requests.post(url, json=data, timeout=60)
            if response.status_code == 200:
                return response.json()
            else:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: {response.text}"
                }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    @mcp.tool()
    def analyze_repository(repository_url: str, analysis_depth: str = "comprehensive",
                          include_dependencies: bool = True, grep_patterns: str = "",
                          clone_depth: int = 1, output_format: str = "rich") -> dict:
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
        try:
            # Import required modules
            import asyncio
            import tempfile
            import shutil
            import subprocess
            import os
            from pathlib import Path
            from datetime import datetime

            # Import the analyzer
            try:
                from vectorhunt_ai.ai_source_code_analyzer import AISourceCodeAnalyzer
            except ImportError:
                return {
                    "success": False,
                    "error": "AISourceCodeAnalyzer not available. Please ensure all dependencies are installed."
                }

            # Create temporary directory for repository
            with tempfile.TemporaryDirectory() as temp_dir:
                repo_path = Path(temp_dir) / "repo"

                # Display beautiful progress with Rich (if available)
                try:
                    from rich.console import Console
                    from rich.panel import Panel
                    from rich.text import Text
                    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
                    from rich.table import Table

                    console = Console()
                    rich_available = True
                except ImportError:
                    rich_available = False

                if rich_available and output_format == "rich":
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

                            process = subprocess.run(
                                clone_cmd,
                                capture_output=True,
                                text=True,
                                cwd=temp_dir,
                                timeout=300
                            )

                            if process.returncode != 0:
                                error_msg = process.stderr.strip()
                                console.print(f"[red]❌ Failed to clone repository: {error_msg}[/red]")
                                return {"success": False, "error": f"Git clone failed: {error_msg}"}

                            progress.update(clone_task, completed=100)
                            console.print("[green]✅ Repository cloned successfully[/green]")

                        except subprocess.TimeoutExpired:
                            console.print("[red]❌ Repository cloning timed out[/red]")
                            return {"success": False, "error": "Repository cloning timed out"}
                        except Exception as e:
                            console.print(f"[red]❌ Repository cloning failed: {e}[/red]")
                            return {"success": False, "error": f"Repository cloning failed: {e}"}

                        # Repository information
                        try:
                            # Get repository info
                            result = subprocess.run(
                                ["git", "log", "--oneline", "-1"],
                                capture_output=True,
                                text=True,
                                cwd=str(repo_path)
                            )
                            latest_commit = result.stdout.strip().split()[0] if result.stdout else "unknown"

                            result = subprocess.run(
                                ["git", "branch", "--show-current"],
                                capture_output=True,
                                text=True,
                                cwd=str(repo_path)
                            )
                            current_branch = result.stdout.strip() or "main"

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
                                    # Try ripgrep first, fallback to grep
                                    rg_cmd = ["rg", "--line-number", "--no-heading", pattern, str(repo_path)]
                                    process = subprocess.run(
                                        rg_cmd,
                                        capture_output=True,
                                        text=True,
                                        timeout=30
                                    )

                                    if process.returncode == 0:
                                        lines = process.stdout.split('\n')[:50]  # Limit results
                                        grep_results[pattern] = {
                                            "count": len([l for l in lines if l.strip()]),
                                            "matches": lines[:10]  # Show first 10 matches
                                        }
                                    else:
                                        # Fallback to grep
                                        grep_cmd = ["grep", "-r", "-n", pattern, str(repo_path)]
                                        process = subprocess.run(
                                            grep_cmd,
                                            capture_output=True,
                                            text=True,
                                            timeout=30
                                        )

                                        if process.returncode == 0:
                                            lines = process.stdout.split('\n')[:50]
                                            grep_results[pattern] = {
                                                "count": len([l for l in lines if l.strip()]),
                                                "matches": lines[:10]
                                            }
                                        else:
                                            grep_results[pattern] = {"count": 0, "matches": []}

                                except subprocess.TimeoutExpired:
                                    grep_results[pattern] = {"count": 0, "matches": [], "error": "Timeout"}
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
                        analysis_result = analyzer.analyze_codebase(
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

                else:
                    # Simple output mode (no Rich)
                    print(f"🔍 Analyzing repository: {repository_url}")

                    # Clone repository
                    clone_cmd = ["git", "clone"]
                    if clone_depth > 0:
                        clone_cmd.extend(["--depth", str(clone_depth)])
                    clone_cmd.extend([repository_url, str(repo_path)])

                    process = subprocess.run(
                        clone_cmd,
                        capture_output=True,
                        text=True,
                        cwd=temp_dir,
                        timeout=300
                    )

                    if process.returncode != 0:
                        return {"success": False, "error": f"Git clone failed: {process.stderr.strip()}"}

                    print("✅ Repository cloned successfully")

                    # Perform analysis
                    analyzer = AISourceCodeAnalyzer()
                    analysis_result = analyzer.analyze_codebase(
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

                return result

        except Exception as e:
            error_msg = f"Repository analysis failed: {e}"
            return {"success": False, "error": error_msg}
    
    return mcp


def main():
    """Main MCP server entry point"""
    try:
        if RICH_AVAILABLE:
            console.print("[green]✅ MCP Server ready for AI platform integration[/green]")
            console.print("[blue]📡 Connecting to VectorHunt AI backend...[/blue]")

            # Test backend connection
            try:
                response = requests.get("http://localhost:8080/api/health", timeout=5)
                if response.status_code == 200:
                    console.print("[green]✅ VectorHunt AI backend connected successfully[/green]")
                else:
                    console.print(f"[yellow]⚠️  Backend connection issue: HTTP {response.status_code}[/yellow]")
            except Exception as e:
                console.print(f"[red]❌ Backend connection failed: {e}[/red]")
                console.print("[white]Make sure VectorHunt AI server is running on localhost:8080[/white]")

            # Create and run MCP server
            mcp = create_mcp_server()

            console.print("[bold blue]🚀 Starting MCP server for 5ire AI integration...[/bold blue]")
            mcp.run()
        else:
            print("✅ MCP Server ready for AI platform integration")
            print("📡 Connecting to VectorHunt AI backend...")

            # Test backend connection
            try:
                response = requests.get("http://localhost:8080/api/health", timeout=5)
                if response.status_code == 200:
                    print("✅ VectorHunt AI backend connected successfully")
                else:
                    print(f"⚠️  Backend connection issue: HTTP {response.status_code}")
            except Exception as e:
                print(f"❌ Backend connection failed: {e}")
                print("Make sure VectorHunt AI server is running on localhost:8080")

            # Create and run MCP server
            mcp = create_mcp_server()

            print("🚀 Starting MCP server for 5ire AI integration...")
            mcp.run()

    except Exception as e:
        if RICH_AVAILABLE:
            console.print(f"[bold red]❌ MCP server error: {e}[/bold red]")
        else:
            print(f"❌ MCP server error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()