"""
Core security tools for VectorHunt AI platform.
Provides interfaces for network scanning, vulnerability detection, and exploitation tools.
"""

import asyncio
import json
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Dict, List, Any, Optional
from pathlib import Path
from urllib.parse import urlparse

from ..utils.logging import get_logger
from ..utils.validators import InputValidator
from ..config import config
from ..graceful_degradation import graceful_degradation


class NmapScanner:
    """Nmap network scanner interface"""

    def __init__(self):
        self.logger = get_logger("nmap_scanner")
        self.default_args = ["-T4", "-Pn"]

    async def scan_target(self, target: str, ports: str = None,
                         arguments: str = None, timeout: int = 300) -> Dict[str, Any]:
        """Execute Nmap scan against target"""
        try:
            # Validate target
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target)):
                raise ValueError(f"Invalid target: {target}")

            # Build command
            cmd = ["nmap"]

            if arguments:
                cmd.extend(arguments.split())
            else:
                cmd.extend(self.default_args)

            if ports:
                cmd.extend(["-p", ports])

            # Add XML output for parsing
            cmd.extend(["-oX", "-"])
            cmd.append(target)

            self.logger.info(f"Executing Nmap scan: {' '.join(cmd)}")

            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            results = await self._parse_nmap_xml(stdout)
            results.update({
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode,
                "success": process.returncode == 0
            })

            return results

        except Exception as e:
            self.logger.error(f"Nmap scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "open_ports": [],
                "services": {},
                "os_info": {},
                "vulnerabilities": []
            }

    async def _parse_nmap_xml(self, xml_output: bytes) -> Dict[str, Any]:
        """Parse Nmap XML output"""
        try:
            root = ET.fromstring(xml_output)

            results = {
                "open_ports": [],
                "services": {},
                "os_info": {},
                "vulnerabilities": [],
                "stats": {}
            }

            # Parse hosts
            for host in root.findall('host'):
                # Parse ports
                for port in host.findall('.//port'):
                    port_id = int(port.get('portid'))
                    protocol = port.get('protocol')

                    state = port.find('state')
                    if state is not None and state.get('state') == 'open':
                        results["open_ports"].append(port_id)

                        # Parse service info
                        service = port.find('service')
                        if service is not None:
                            results["services"][port_id] = {
                                "service": service.get('name', 'unknown'),
                                "version": service.get('version', ''),
                                "product": service.get('product', ''),
                                "state": state.get('state'),
                                "protocol": protocol
                            }

                # Parse OS detection
                os_elem = host.find('os')
                if os_elem is not None:
                    osmatch = os_elem.find('osmatch')
                    if osmatch is not None:
                        results["os_info"] = {
                            "name": osmatch.get('name', ''),
                            "accuracy": osmatch.get('accuracy', ''),
                            "line": osmatch.get('line', '')
                        }

                # Parse script results for vulnerabilities
                for script in host.findall('.//script'):
                    script_id = script.get('id', '')
                    script_output = script.get('output', '')

                    # Look for vulnerability indicators
                    if any(vuln_indicator in script_id.lower() for vuln_indicator in
                          ['vuln', 'cve', 'exploit', 'backdoor']):
                        results["vulnerabilities"].append({
                            "script": script_id,
                            "output": script_output,
                            "severity": self._assess_script_severity(script_id, script_output)
                        })

            # Parse scan stats
            runstats = root.find('runstats')
            if runstats is not None:
                finished = runstats.find('finished')
                if finished is not None:
                    results["stats"] = {
                        "elapsed": finished.get('elapsed', ''),
                        "summary": finished.get('summary', ''),
                        "exit": finished.get('exit', '')
                    }

            return results

        except Exception as e:
            self.logger.error(f"Failed to parse Nmap XML: {e}")
            return {
                "open_ports": [],
                "services": {},
                "os_info": {},
                "vulnerabilities": [],
                "stats": {}
            }

    def _assess_script_severity(self, script_id: str, output: str) -> str:
        """Assess severity of Nmap script findings"""
        script_lower = script_id.lower()
        output_lower = output.lower()

        # Critical indicators
        if any(indicator in script_lower for indicator in ['backdoor', 'exploit', 'rce']):
            return "critical"

        # High severity indicators
        if any(indicator in script_lower for indicator in ['vuln', 'cve']):
            if any(high_indicator in output_lower for high_indicator in
                  ['vulnerable', 'exploitable', 'critical']):
                return "high"
            return "medium"

        return "low"

    async def enumerate_service(self, target: str, port: int) -> Dict[str, Any]:
        """Enumerate specific service on target"""
        try:
            cmd = [
                "nmap", "-sV", "-sC",
                "-p", str(port),
                target
            ]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            return {
                "success": process.returncode == 0,
                "service_info": stdout.decode(),
                "error": stderr.decode() if process.returncode != 0 else None
            }

        except Exception as e:
            self.logger.error(f"Service enumeration failed for {target}:{port}: {e}")
            return {"success": False, "error": str(e)}


class NucleiScanner:
    """Nuclei vulnerability scanner interface"""

    def __init__(self):
        self.logger = get_logger("nuclei_scanner")

    async def scan_target(self, target: str, severity: str = "critical,high", tags: str = "",
                         template: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute Nuclei vulnerability scan"""
        try:
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target) or
                   InputValidator.validate_url(target)):
                raise ValueError(f"Invalid target: {target}")

            cmd = ["nuclei", "-target", target, "-json"]

            if severity:
                cmd.extend(["-severity", severity])

            if tags:
                cmd.extend(["-tags", tags])

            if template:
                cmd.extend(["-t", template])

            self.logger.info(f"Executing Nuclei scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse JSON output
            vulnerabilities = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        vuln_data = json.loads(line)
                        vulnerabilities.append({
                            "template_id": vuln_data.get("template-id", ""),
                            "info": vuln_data.get("info", {}),
                            "type": vuln_data.get("type", ""),
                            "host": vuln_data.get("host", ""),
                            "matched_at": vuln_data.get("matched-at", ""),
                            "severity": vuln_data.get("severity", "info"),
                            "tags": vuln_data.get("tags", [])
                        })
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_found": len(vulnerabilities),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "target": target
            }

        except Exception as e:
            self.logger.error(f"Nuclei scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_found": 0
            }


class GobusterScanner:
    """Gobuster directory scanner interface"""

    def __init__(self):
        self.logger = get_logger("gobuster_scanner")

    async def scan_directories(self, url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                              timeout: int = 300) -> Dict[str, Any]:
        """Execute Gobuster directory scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "gobuster", "dir",
                "-u", url,
                "-w", wordlist,
                "-o", "/dev/stdout"
            ]

            self.logger.info(f"Executing Gobuster scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse output
            found_paths = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip() and not line.startswith('====================================='):
                    parts = line.split()
                    if len(parts) >= 2:
                        status_code = parts[0].strip('()')
                        path = parts[1]
                        found_paths.append({
                            "path": path,
                            "status_code": status_code,
                            "size": parts[2] if len(parts) > 2 else "",
                            "type": "directory" if path.endswith('/') else "file"
                        })

            return {
                "success": process.returncode == 0,
                "found_paths": found_paths,
                "total_found": len(found_paths),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "url": url
            }

        except Exception as e:
            self.logger.error(f"Gobuster scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "found_paths": [],
                "total_found": 0
            }


class DNSEnumerator:
    """DNS enumeration tool interface"""

    def __init__(self):
        self.logger = get_logger("dns_enumerator")

    async def enumerate_subdomains(self, domain: str) -> List[str]:
        """Enumerate subdomains using DNS queries"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            subdomains = []

            # Common subdomain prefixes
            common_prefixes = [
                "www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
                "blog", "shop", "app", "mobile", "secure", "vpn", "remote"
            ]

            for prefix in common_prefixes:
                subdomain = f"{prefix}.{domain}"
                if await self._check_subdomain_exists(subdomain):
                    subdomains.append(subdomain)

            self.logger.info(f"Found {len(subdomains)} subdomains for {domain}")
            return subdomains

        except Exception as e:
            self.logger.error(f"DNS enumeration failed for {domain}: {e}")
            return []

    async def _check_subdomain_exists(self, subdomain: str) -> bool:
        """Check if subdomain exists"""
        try:
            import socket
            socket.gethostbyname(subdomain)
            return True
        except socket.gaierror:
            return False

    async def query_records(self, domain: str, record_type: str) -> Dict[str, Any]:
        """Query specific DNS record types"""
        try:
            cmd = ["dig", "+short", record_type, domain]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            records = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    records.append(line.strip())

            return {
                "success": process.returncode == 0,
                "records": records,
                "record_type": record_type,
                "domain": domain
            }

        except Exception as e:
            self.logger.error(f"DNS query failed for {domain} {record_type}: {e}")
            return {"success": False, "error": str(e), "records": []}

    async def attempt_zone_transfer(self, domain: str) -> Dict[str, Any]:
        """Attempt DNS zone transfer"""
        try:
            # Get name servers first
            ns_result = await self.query_records(domain, "NS")
            if not ns_result["success"] or not ns_result["records"]:
                return {"success": False, "error": "No name servers found"}

            zone_transfer_results = []

            for ns in ns_result["records"]:
                cmd = ["dig", "axfr", domain, f"@{ns}"]

                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

                stdout, stderr = await process.communicate()

                if process.returncode == 0 and "Transfer failed" not in stdout.decode():
                    zone_transfer_results.append({
                        "nameserver": ns,
                        "success": True,
                        "records": stdout.decode().strip().split('\n')
                    })
                else:
                    zone_transfer_results.append({
                        "nameserver": ns,
                        "success": False,
                        "error": stderr.decode()
                    })

            return {
                "success": True,
                "zone_transfers": zone_transfer_results,
                "vulnerable_nameservers": [zt["nameserver"] for zt in zone_transfer_results if zt["success"]]
            }

        except Exception as e:
            self.logger.error(f"Zone transfer attempt failed for {domain}: {e}")
            return {"success": False, "error": str(e)}


class SubdomainFinder:
    """Subdomain discovery tool interface"""

    def __init__(self):
        self.logger = get_logger("subdomain_finder")

    async def find_from_certificates(self, domain: str) -> List[str]:
        """Find subdomains from certificate transparency logs"""
        try:
            # This would integrate with certificate transparency APIs
            # For now, return mock data
            subdomains = [
                f"www.{domain}",
                f"api.{domain}",
                f"admin.{domain}"
            ]

            self.logger.info(f"Found {len(subdomains)} subdomains from certificates for {domain}")
            return subdomains

        except Exception as e:
            self.logger.error(f"Certificate subdomain discovery failed for {domain}: {e}")
            return []

    async def bruteforce_subdomains(self, domain: str, wordlist: str = None) -> List[str]:
        """Bruteforce subdomain discovery"""
        try:
            if not wordlist:
                # Use built-in wordlist
                common_subdomains = [
                    "www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
                    "blog", "shop", "app", "mobile", "secure", "vpn", "remote",
                    "portal", "dashboard", "panel", "control", "manage"
                ]
            else:
                # Read from wordlist file
                with open(wordlist, 'r') as f:
                    common_subdomains = [line.strip() for line in f if line.strip()]

            found_subdomains = []

            for subdomain_prefix in common_subdomains:
                subdomain = f"{subdomain_prefix}.{domain}"
                if await self._check_subdomain_exists(subdomain):
                    found_subdomains.append(subdomain)

            self.logger.info(f"Bruteforce found {len(found_subdomains)} subdomains for {domain}")
            return found_subdomains

        except Exception as e:
            self.logger.error(f"Subdomain bruteforce failed for {domain}: {e}")
            return []

    async def _check_subdomain_exists(self, subdomain: str) -> bool:
        """Check if subdomain exists"""
        try:
            import socket
            socket.gethostbyname(subdomain)
            return True
        except socket.gaierror:
            return False


class SubfinderScanner:
    """Subfinder scanner interface"""

    def __init__(self):
        self.logger = get_logger("subfinder_scanner")

    async def scan(self, domain: str, timeout: int = 300) -> Dict[str, Any]:
        """Enumerate subdomains using subfinder"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            cmd = [
                "subfinder",
                "-d", domain,
                "-json"
            ]

            self.logger.info(f"Executing Subfinder scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            subdomains = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        data = json.loads(line)
                        subdomains.append(data['host'])
                    except (json.JSONDecodeError, KeyError):
                        continue

            return {
                "success": process.returncode == 0,
                "subdomains": subdomains,
                "total_found": len(subdomains),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Subfinder scan failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "subdomains": [],
                "total_found": 0
            }


class MetasploitInterface:
    """Metasploit framework interface"""

    def __init__(self):
        self.logger = get_logger("metasploit_interface")

    async def execute_exploit(self, exploit_config: Dict[str, Any]) -> Dict[str, Any]:
        """Execute Metasploit exploit"""
        try:
            module = exploit_config.get("module")
            target = exploit_config.get("target")
            payload = exploit_config.get("payload", "generic/shell_reverse_tcp")
            options = exploit_config.get("options", {})

            if not module or not target:
                raise ValueError("Module and target are required")

            # Create resource script
            resource_script = f"""
use {module}
set RHOSTS {target}
set PAYLOAD {payload}
"""

            for key, value in options.items():
                resource_script += f"set {key} {value}\n"

            resource_script += "exploit\n"

            # Execute Metasploit
            cmd = ["msfconsole", "-q", "-r", "-"]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate(
                input=resource_script.encode()
            )

            # Parse output for session creation
            output = stdout.decode()
            session_created = "session" in output.lower() and "opened" in output.lower()

            return {
                "success": process.returncode == 0,
                "session_created": session_created,
                "output": output,
                "error": stderr.decode(),
                "module": module,
                "target": target
            }

        except Exception as e:
            self.logger.error(f"Metasploit exploit failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "session_created": False
            }

    async def generate_payload(self, payload_config: Dict[str, Any]) -> Dict[str, Any]:
        """Generate payload using msfvenom"""
        try:
            payload = payload_config.get("payload")
            lhost = payload_config.get("lhost", "127.0.0.1")
            lport = payload_config.get("lport", 4444)
            format_type = payload_config.get("format", "raw")

            if not payload:
                raise ValueError("Payload type is required")

            cmd = [
                "msfvenom",
                "-p", payload,
                f"LHOST={lhost}",
                f"LPORT={lport}",
                "-f", format_type
            ]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            return {
                "success": process.returncode == 0,
                "payload_data": stdout.decode(),
                "error": stderr.decode() if process.returncode != 0 else None,
                "config": payload_config
            }

        except Exception as e:
            self.logger.error(f"Payload generation failed: {e}")
            return {"success": False, "error": str(e)}


class NucleiScanner:
    """Nuclei vulnerability scanner interface"""

    def __init__(self):
        self.logger = get_logger("nuclei_scanner")

    async def scan_target(self, target: str, severity: str = "critical,high", tags: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute Nuclei scan against target"""
        try:
            # Validate target
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target) or
                   target.startswith(('http://', 'https://'))):
                raise ValueError(f"Invalid target: {target}")

            # Build command
            cmd = ["nuclei", "-u", target, "-jsonl"]

            if severity:
                cmd.extend(["-severity", severity])

            if tags:
                cmd.extend(["-tags", tags])

            # Add output format
            cmd.extend(["-o", "-"])

            self.logger.info(f"Executing Nuclei scan: {' '.join(cmd)}")

            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            vulnerabilities = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        vuln_data = json.loads(line)
                        vulnerabilities.append({
                            "template_id": vuln_data.get("template-id", ""),
                            "info": vuln_data.get("info", {}),
                            "severity": vuln_data.get("severity", ""),
                            "url": vuln_data.get("url", ""),
                            "matched_at": vuln_data.get("matched-at", ""),
                            "extracted_results": vuln_data.get("extracted-results", []),
                            "timestamp": vuln_data.get("timestamp", "")
                        })
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_found": len(vulnerabilities),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Nuclei scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_found": 0
            }


class GobusterScanner:
    """Gobuster directory scanner interface"""

    def __init__(self):
        self.logger = get_logger("gobuster_scanner")

    async def scan_directories(self, url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", timeout: int = 300) -> Dict[str, Any]:
        """Execute Gobuster directory scan"""
        try:
            # Validate URL
            if not url.startswith(('http://', 'https://')):
                raise ValueError(f"Invalid URL: {url}")

            # Get full path for gobuster (Go tool)
            gobuster_path = await graceful_degradation.get_tool_path("gobuster")
            if not gobuster_path:
                # Try to install if not found
                if await graceful_degradation.ensure_tool_available("gobuster"):
                    gobuster_path = await graceful_degradation.get_tool_path("gobuster")
                else:
                    raise Exception("Gobuster tool not available and installation failed")

            # Build command - exclude redirect status codes to avoid false positives
            cmd = [gobuster_path, "dir", "-u", url, "-w", wordlist, "-o", "-", "-b", "301,302,307,308"]

            self.logger.info(f"Executing Gobuster scan: {' '.join(cmd)}")

            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            found_paths = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip() and not line.startswith('==============================================================='):
                    # Parse gobuster output format: /path (Status: 200)
                    parts = line.split(' (Status: ')
                    if len(parts) == 2:
                        path = parts[0].strip()
                        status_part = parts[1].rstrip(')')
                        try:
                            status_code = int(status_part)
                            found_paths.append({
                                "path": path,
                                "status_code": status_code,
                                "url": f"{url.rstrip('/')}{path}"
                            })
                        except ValueError:
                            continue

            return {
                "success": process.returncode == 0,
                "found_paths": found_paths,
                "total_found": len(found_paths),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Gobuster scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "found_paths": [],
                "total_found": 0
            }


class CustomExploitEngine:
    """Custom exploit execution engine"""

    def __init__(self):
        self.logger = get_logger("custom_exploit_engine")

    async def execute_exploit(self, code: str, target: str, safe_mode: bool = True) -> Dict[str, Any]:
        """Execute custom exploit code"""
        try:
            if safe_mode:
                # In safe mode, only simulate execution
                return {
                    "success": False,
                    "output": "Safe mode enabled - exploit simulation only",
                    "return_code": 0,
                    "simulated": True
                }

            # Execute script
            cmd = ["python3", "-"]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"TARGET": target}
            )

            stdout, stderr = await process.communicate(
                input=code.encode()
            )

            return {
                "success": process.returncode == 0,
                "output": stdout.decode(),
                "error": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Custom exploit execution failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": "",
                "return_code": -1
            }

    async def execute_generic(self, exploit_env: Dict[str, Any]) -> Dict[str, Any]:
        """Execute generic exploit with environment"""
        try:
            target = exploit_env.get("target")
            exploit_code = exploit_env.get("exploit_code")
            timeout = exploit_env.get("timeout", 300)

            if not target or not exploit_code:
                raise ValueError("Target and exploit code are required")

            # Execute exploit
            result = await self.execute_exploit(exploit_code, target, safe_mode=True)

            # Add artifacts
            result["artifacts"] = [
                "exploit_output.txt",
                "target_response.log"
            ]

            return result

        except Exception as e:
            self.logger.error(f"Generic exploit execution failed: {e}")
            return {"success": False, "error": str(e)}


class HydraScanner:
    """Hydra password cracking scanner interface"""

    def __init__(self):
        self.logger = get_logger("hydra_scanner")

    async def crack_passwords(self, target: str, service: str, username: str = "",
                             username_file: str = "", password: str = "",
                             password_file: str = "", additional_args: str = "",
                             timeout: int = 600) -> Dict[str, Any]:
        """Execute Hydra password cracking"""
        try:
            # Validate inputs
            if not target or not service:
                raise ValueError("Target and service are required")

            # Build command
            cmd = ["hydra", "-t", "4", "-f"]

            if username:
                cmd.extend(["-l", username])
            elif username_file:
                cmd.extend(["-L", username_file])

            if password:
                cmd.extend(["-p", password])
            elif password_file:
                cmd.extend(["-P", password_file])

            cmd.extend([service, target])

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Hydra attack: {' '.join(cmd)}")

            # Execute attack
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            success = process.returncode == 0 and "[login]" in output

            # Extract successful credentials
            credentials = []
            for line in output.split('\n'):
                if "[login]" in line and "password:" in line:
                    parts = line.split()
                    if len(parts) >= 4:
                        cred = {
                            "login": parts[1],
                            "password": parts[3],
                            "service": service,
                            "target": target
                        }
                        credentials.append(cred)

            return {
                "success": success,
                "credentials_found": credentials,
                "total_found": len(credentials),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Hydra attack failed for {target}:{service}: {e}")
            return {
                "success": False,
                "error": str(e),
                "credentials_found": [],
                "total_found": 0
            }


class JohnTheRipperScanner:
    """John the Ripper password cracking interface"""

    def __init__(self):
        self.logger = get_logger("john_scanner")

    async def crack_hashes(self, hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt",
                          format_type: str = "", additional_args: str = "",
                          timeout: int = 1800) -> Dict[str, Any]:
        """Execute John the Ripper hash cracking"""
        try:
            # Validate hash file exists
            if not Path(hash_file).exists():
                raise ValueError(f"Hash file does not exist: {hash_file}")

            # Build command
            cmd = ["john"]

            if format_type:
                cmd.extend(["--format", format_type])

            if wordlist:
                cmd.extend(["--wordlist", wordlist])

            if additional_args:
                cmd.extend(additional_args.split())

            cmd.append(hash_file)

            self.logger.info(f"Executing John the Ripper: {' '.join(cmd)}")

            # Execute cracking
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results - John shows cracked passwords in output
            output = stdout.decode()
            cracked = []

            # Parse cracked passwords (format: user:password)
            for line in output.split('\n'):
                if ':' in line and len(line.split(':')) >= 2:
                    user, password = line.split(':', 1)
                    cracked.append({
                        "user": user.strip(),
                        "password": password.strip()
                    })

            return {
                "success": process.returncode == 0,
                "cracked_passwords": cracked,
                "total_cracked": len(cracked),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"John the Ripper failed for {hash_file}: {e}")
            return {
                "success": False,
                "error": str(e),
                "cracked_passwords": [],
                "total_cracked": 0
            }


class HashcatScanner:
    """Hashcat password cracking interface"""

    def __init__(self):
        self.logger = get_logger("hashcat_scanner")

    async def crack_hashes(self, hash_file: str, hash_type: str, attack_mode: str = "0",
                          wordlist: str = "/usr/share/wordlists/rockyou.txt",
                          mask: str = "", additional_args: str = "",
                          timeout: int = 3600) -> Dict[str, Any]:
        """Execute Hashcat hash cracking"""
        try:
            # Validate hash file exists
            if not Path(hash_file).exists():
                raise ValueError(f"Hash file does not exist: {hash_file}")

            # Build command
            cmd = ["hashcat", "-m", hash_type, "-a", attack_mode]

            if attack_mode == "0" and wordlist:  # Dictionary attack
                cmd.extend(["-w", wordlist])
            elif attack_mode == "3" and mask:  # Mask attack
                cmd.extend(["-1", "?l?d?s", mask])  # Use charset and mask

            if additional_args:
                cmd.extend(additional_args.split())

            cmd.extend(["--status", "--status-timer", "10", hash_file])

            self.logger.info(f"Executing Hashcat: {' '.join(cmd)}")

            # Execute cracking
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            cracked = []

            # Hashcat shows cracked hashes in output
            # Look for lines with the hash and cracked password
            for line in output.split('\n'):
                if ':' in line and len(line.split(':')) >= 2:
                    hash_value, password = line.split(':', 1)
                    cracked.append({
                        "hash": hash_value.strip(),
                        "password": password.strip(),
                        "hash_type": hash_type
                    })

            return {
                "success": process.returncode == 0,
                "cracked_hashes": cracked,
                "total_cracked": len(cracked),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Hashcat failed for {hash_file}: {e}")
            return {
                "success": False,
                "error": str(e),
                "cracked_hashes": [],
                "total_cracked": 0
            }


class NetExecScanner:
    """NetExec (CrackMapExec) network exploitation interface"""

    def __init__(self):
        self.logger = get_logger("netexec_scanner")

    async def enumerate_smb(self, target: str, username: str = "", password: str = "",
                           domain: str = "", module: str = "", additional_args: str = "",
                           timeout: int = 300) -> Dict[str, Any]:
        """Execute NetExec SMB enumeration"""
        try:
            # Build command
            cmd = ["netexec", "smb", target]

            if username:
                cmd.extend(["-u", username])
            if password:
                cmd.extend(["-p", password])
            if domain:
                cmd.extend(["-d", domain])

            if module:
                cmd.extend(["-M", module])

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing NetExec SMB: {' '.join(cmd)}")

            # Execute enumeration
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            results = []

            # Parse NetExec output format
            for line in output.split('\n'):
                if line.strip() and not line.startswith('[') and ':' in line:
                    parts = line.split(':', 1)
                    if len(parts) == 2:
                        key, value = parts
                        results.append({
                            "target": target,
                            "key": key.strip(),
                            "value": value.strip()
                        })

            return {
                "success": process.returncode == 0,
                "enumeration_results": results,
                "total_results": len(results),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"NetExec SMB enumeration failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "enumeration_results": [],
                "total_results": 0
            }


class SMBMapScanner:
    """SMBMap SMB share enumeration interface"""

    def __init__(self):
        self.logger = get_logger("smbmap_scanner")

    async def enumerate_shares(self, target: str, username: str = "", password: str = "",
                              domain: str = "", additional_args: str = "",
                              timeout: int = 300) -> Dict[str, Any]:
        """Execute SMBMap share enumeration"""
        try:
            # Build command
            cmd = ["smbmap"]

            if username:
                cmd.extend(["-u", username])
            if password:
                cmd.extend(["-p", password])
            if domain:
                cmd.extend(["-d", domain])

            if additional_args:
                cmd.extend(additional_args.split())

            cmd.extend(["-H", target])

            self.logger.info(f"Executing SMBMap: {' '.join(cmd)}")

            # Execute enumeration
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            shares = []

            # Parse SMBMap output
            lines = output.split('\n')
            parsing_shares = False

            for line in lines:
                if line.startswith('Disk'):
                    parsing_shares = True
                    continue

                if parsing_shares and line.strip():
                    parts = line.split()
                    if len(parts) >= 5:
                        share_info = {
                            "name": parts[0],
                            "permissions": parts[1],
                            "comment": ' '.join(parts[2:-2]) if len(parts) > 4 else "",
                            "size": parts[-2],
                            "date": parts[-1]
                        }
                        shares.append(share_info)

            return {
                "success": process.returncode == 0,
                "shares": shares,
                "total_shares": len(shares),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"SMBMap enumeration failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "shares": [],
                "total_shares": 0
            }


class RustScanScanner:
    """RustScan ultra-fast port scanner interface"""

    def __init__(self):
        self.logger = get_logger("rustscan_scanner")

    async def fast_scan(self, target: str, ports: str = "", ulimit: int = 5000,
                       batch_size: int = 4500, timeout_ms: int = 1500,
                       scripts: bool = False, additional_args: str = "",
                       timeout: int = 300) -> Dict[str, Any]:
        """Execute RustScan fast port scanning"""
        try:
            # Build command
            cmd = ["rustscan", "-a", target]

            if ports:
                cmd.extend(["-p", ports])

            cmd.extend(["-u", str(ulimit)])
            cmd.extend(["-b", str(batch_size)])
            cmd.extend(["-t", str(timeout_ms)])

            if scripts:
                cmd.append("-s")

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing RustScan: {' '.join(cmd)}")

            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            open_ports = []

            # Parse RustScan output for open ports
            for line in output.split('\n'):
                if '->' in line and '[' in line and ']' in line:
                    # Extract port numbers from format like: [>] 22/tcp -> open
                    parts = line.split()
                    for part in parts:
                        if '/tcp' in part or '/udp' in part:
                            port = part.split('/')[0]
                            try:
                                open_ports.append(int(port))
                            except ValueError:
                                continue

            return {
                "success": process.returncode == 0,
                "open_ports": open_ports,
                "total_open_ports": len(open_ports),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"RustScan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "open_ports": [],
                "total_open_ports": 0
            }


class MasscanScanner:
    """Masscan high-speed Internet-scale port scanner interface"""

    def __init__(self):
        self.logger = get_logger("masscan_scanner")

    async def high_speed_scan(self, target: str, ports: str = "1-65535", rate: int = 1000,
                             interface: str = "", router_mac: str = "", source_ip: str = "",
                             banners: bool = False, additional_args: str = "",
                             timeout: int = 600) -> Dict[str, Any]:
        """Execute Masscan high-speed scanning"""
        try:
            # Build command
            cmd = ["masscan", target, "-p", ports, "--rate", str(rate)]

            if interface:
                cmd.extend(["-e", interface])

            if router_mac:
                cmd.extend(["--router-mac", router_mac])

            if source_ip:
                cmd.extend(["-S", source_ip])

            if banners:
                cmd.append("--banners")

            if additional_args:
                cmd.extend(additional_args.split())

            # Output to stdout
            cmd.extend(["-oL", "-"])

            self.logger.info(f"Executing Masscan: {' '.join(cmd)}")

            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            open_ports = []

            # Parse Masscan output
            for line in output.split('\n'):
                if line.strip() and not line.startswith('#'):
                    parts = line.split()
                    if len(parts) >= 3 and parts[0] == 'open':
                        try:
                            port = int(parts[2])
                            open_ports.append({
                                "port": port,
                                "protocol": parts[1],
                                "state": parts[0],
                                "target": target
                            })
                        except (ValueError, IndexError):
                            continue

            return {
                "success": process.returncode == 0,
                "open_ports": open_ports,
                "total_open_ports": len(open_ports),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Masscan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "open_ports": [],
                "total_open_ports": 0
            }


class VolatilityAnalyzer:
    """Volatility memory forensics analyzer interface"""

    def __init__(self):
        self.logger = get_logger("volatility_analyzer")

    async def analyze_memory(self, memory_file: str, plugin: str, profile: str = "",
                            additional_args: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute Volatility memory analysis"""
        try:
            # Validate memory file exists
            if not Path(memory_file).exists():
                raise ValueError(f"Memory file does not exist: {memory_file}")

            # Build command
            cmd = ["volatility", "-f", memory_file]

            if profile:
                cmd.extend(["--profile", profile])

            cmd.extend(["-p", plugin])

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Volatility: {' '.join(cmd)}")

            # Execute analysis
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()

            return {
                "success": process.returncode == 0,
                "analysis_results": output,
                "plugin": plugin,
                "memory_file": memory_file,
                "profile": profile,
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Volatility analysis failed for {memory_file}: {e}")
            return {
                "success": False,
                "error": str(e),
                "analysis_results": ""
            }


class MSFVenomGenerator:
    """MSFVenom payload generator interface"""

    def __init__(self):
        self.logger = get_logger("msfvenom_generator")

    async def generate_payload(self, payload: str, format_type: str = "raw",
                              output_file: str = "", encoder: str = "",
                              iterations: str = "", lhost: str = "127.0.0.1",
                              lport: int = 4444, additional_args: str = "",
                              timeout: int = 300) -> Dict[str, Any]:
        """Generate payload using MSFVenom"""
        try:
            # Build command
            cmd = ["msfvenom", "-p", payload]

            if lhost:
                cmd.extend(["LHOST=" + lhost])
            if lport:
                cmd.extend(["LPORT=" + str(lport)])

            if format_type:
                cmd.extend(["-f", format_type])

            if output_file:
                cmd.extend(["-o", output_file])

            if encoder:
                cmd.extend(["-e", encoder])

            if iterations:
                cmd.extend(["-i", iterations])

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing MSFVenom: {' '.join(cmd)}")

            # Execute payload generation
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Read output file if specified
            payload_data = stdout.decode()
            if output_file and Path(output_file).exists():
                with open(output_file, 'rb') as f:
                    payload_data = f.read().decode('latin-1')  # Binary safe

            return {
                "success": process.returncode == 0,
                "payload_data": payload_data,
                "payload_type": payload,
                "format": format_type,
                "output_file": output_file,
                "encoder": encoder,
                "iterations": iterations,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"MSFVenom payload generation failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "payload_data": ""
            }


class GDBAnalyzer:
    """GDB binary analyzer interface"""

    def __init__(self):
        self.logger = get_logger("gdb_analyzer")

    async def analyze_binary(self, binary: str, commands: str = "",
                            script_file: str = "", additional_args: str = "",
                            timeout: int = 300) -> Dict[str, Any]:
        """Execute GDB binary analysis"""
        try:
            # Validate binary exists
            if not Path(binary).exists():
                raise ValueError(f"Binary file does not exist: {binary}")

            # Build command
            cmd = ["gdb", "--batch"]

            if script_file and Path(script_file).exists():
                cmd.extend(["-x", script_file])
            elif commands:
                # Create temporary script
                import tempfile
                with tempfile.NamedTemporaryFile(mode='w', suffix='.gdb', delete=False) as f:
                    f.write(commands)
                    script_file = f.name
                cmd.extend(["-x", script_file])

            cmd.append(binary)

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing GDB: {' '.join(cmd)}")

            # Execute analysis
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Clean up temporary script
            if script_file and script_file.startswith('/tmp'):
                try:
                    Path(script_file).unlink()
                except:
                    pass

            return {
                "success": process.returncode == 0,
                "analysis_output": stdout.decode(),
                "binary": binary,
                "commands": commands,
                "script_file": script_file,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"GDB analysis failed for {binary}: {e}")
            return {
                "success": False,
                "error": str(e),
                "analysis_output": ""
            }


class Radare2Analyzer:
    """Radare2 binary analyzer interface"""

    def __init__(self):
        self.logger = get_logger("radare2_analyzer")

    async def analyze_binary(self, binary: str, commands: str = "",
                            additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Execute Radare2 binary analysis"""
        try:
            # Validate binary exists
            if not Path(binary).exists():
                raise ValueError(f"Binary file does not exist: {binary}")

            # Build command
            cmd = ["r2", "-q", "-c", commands or "aaa;pdf@main;iz;q", binary]

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Radare2: {' '.join(cmd)}")

            # Execute analysis
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            return {
                "success": process.returncode == 0,
                "analysis_output": stdout.decode(),
                "binary": binary,
                "commands": commands,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Radare2 analysis failed for {binary}: {e}")
            return {
                "success": False,
                "error": str(e),
                "analysis_output": ""
            }


class BinwalkAnalyzer:
    """Binwalk firmware analyzer interface"""

    def __init__(self):
        self.logger = get_logger("binwalk_analyzer")

    async def analyze_file(self, file_path: str, extract: bool = False,
                          additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Execute Binwalk file analysis"""
        try:
            # Validate file exists
            if not Path(file_path).exists():
                raise ValueError(f"File does not exist: {file_path}")

            # Build command
            cmd = ["binwalk"]

            if extract:
                cmd.append("-e")

            if additional_args:
                cmd.extend(additional_args.split())

            cmd.append(file_path)

            self.logger.info(f"Executing Binwalk: {' '.join(cmd)}")

            # Execute analysis
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            signatures = []

            # Parse Binwalk output
            for line in output.split('\n'):
                if line.strip() and not line.startswith('DECIMAL') and not line.startswith('---'):
                    parts = line.split()
                    if len(parts) >= 3:
                        try:
                            offset = int(parts[0])
                            signature_info = {
                                "offset": offset,
                                "description": ' '.join(parts[2:]),
                                "hex": parts[1] if len(parts) > 1 else ""
                            }
                            signatures.append(signature_info)
                        except ValueError:
                            continue

            return {
                "success": process.returncode == 0,
                "signatures": signatures,
                "total_signatures": len(signatures),
                "file_path": file_path,
                "extracted": extract,
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Binwalk analysis failed for {file_path}: {e}")
            return {
                "success": False,
                "error": str(e),
                "signatures": [],
                "total_signatures": 0
            }


class ROPGadgetFinder:
    """ROPgadget finder interface"""

    def __init__(self):
        self.logger = get_logger("ropgadget_finder")

    async def find_gadgets(self, binary: str, gadget_type: str = "",
                          additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Find ROP gadgets in binary"""
        try:
            # Validate binary exists
            if not Path(binary).exists():
                raise ValueError(f"Binary file does not exist: {binary}")

            # Build command
            cmd = ["ROPgadget", "--binary", binary]

            if gadget_type:
                if gadget_type.lower() == "all":
                    cmd.append("--all")
                elif gadget_type.lower() == "rop":
                    cmd.append("--ropchain")
                # Add other gadget types as needed

            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing ROPgadget: {' '.join(cmd)}")

            # Execute gadget search
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            gadgets = []

            # Parse ROPgadget output
            for line in output.split('\n'):
                if line.strip() and ': ' in line:
                    parts = line.split(': ', 1)
                    if len(parts) == 2:
                        address = parts[0].strip()
                        gadget = parts[1].strip()
                        gadgets.append({
                            "address": address,
                            "gadget": gadget
                        })

            return {
                "success": process.returncode == 0,
                "gadgets": gadgets,
                "total_gadgets": len(gadgets),
                "binary": binary,
                "gadget_type": gadget_type,
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"ROPgadget search failed for {binary}: {e}")
            return {
                "success": False,
                "error": str(e),
                "gadgets": [],
                "total_gadgets": 0
            }


class FileOperations:
    """File operations interface"""

    def __init__(self):
        self.logger = get_logger("file_operations")

    async def create_file(self, filename: str, content: str, binary: bool = False) -> Dict[str, Any]:
        """Create a file with specified content"""
        try:
            # Ensure directory exists
            Path(filename).parent.mkdir(parents=True, exist_ok=True)

            mode = 'wb' if binary else 'w'
            encoding = None if binary else 'utf-8'

            with open(filename, mode, encoding=encoding) as f:
                f.write(content)

            self.logger.info(f"File created successfully: {filename}")
            return {
                "success": True,
                "filename": filename,
                "size": len(content),
                "binary": binary
            }

        except Exception as e:
            self.logger.error(f"Failed to create file {filename}: {e}")
            return {
                "success": False,
                "error": str(e),
                "filename": filename
            }

    async def modify_file(self, filename: str, content: str, append: bool = False) -> Dict[str, Any]:
        """Modify an existing file"""
        try:
            if not Path(filename).exists():
                raise ValueError(f"File does not exist: {filename}")

            mode = 'ab' if append else 'wb'
            encoding = None if isinstance(content, bytes) else 'utf-8'

            with open(filename, mode, encoding=encoding) as f:
                if append and not isinstance(content, bytes):
                    f.write('\n' + content)
                else:
                    f.write(content)

            self.logger.info(f"File modified successfully: {filename}")
            return {
                "success": True,
                "filename": filename,
                "append": append
            }

        except Exception as e:
            self.logger.error(f"Failed to modify file {filename}: {e}")
            return {
                "success": False,
                "error": str(e),
                "filename": filename
            }

    async def delete_file(self, filename: str) -> Dict[str, Any]:
        """Delete a file or directory"""
        try:
            path = Path(filename)
            if not path.exists():
                raise ValueError(f"Path does not exist: {filename}")

            if path.is_file():
                path.unlink()
            elif path.is_dir():
                import shutil
                shutil.rmtree(path)

            self.logger.info(f"Path deleted successfully: {filename}")
            return {
                "success": True,
                "filename": filename,
                "was_directory": path.is_dir()
            }

        except Exception as e:
            self.logger.error(f"Failed to delete {filename}: {e}")
            return {
                "success": False,
                "error": str(e),
                "filename": filename
            }

    async def list_files(self, directory: str = ".") -> Dict[str, Any]:
        """List files in a directory"""
        try:
            path = Path(directory)
            if not path.exists():
                raise ValueError(f"Directory does not exist: {directory}")

            files = []
            for item in path.iterdir():
                files.append({
                    "name": item.name,
                    "path": str(item),
                    "is_directory": item.is_dir(),
                    "size": item.stat().st_size if item.is_file() else 0,
                    "modified": item.stat().st_mtime
                })

            self.logger.info(f"Listed {len(files)} items in {directory}")
            return {
                "success": True,
                "directory": directory,
                "files": files,
                "total_count": len(files)
            }

        except Exception as e:
            self.logger.error(f"Failed to list files in {directory}: {e}")
            return {
                "success": False,
                "error": str(e),
                "directory": directory,
                "files": []
            }


class PayloadGenerator:
    """Payload generator interface"""

    def __init__(self):
        self.logger = get_logger("payload_generator")

    async def generate_payload(self, payload_type: str = "buffer", size: int = 1024,
                              pattern: str = "A", filename: str = "") -> Dict[str, Any]:
        """Generate large payloads for testing"""
        try:
            if payload_type == "buffer":
                payload = pattern * (size // len(pattern))
                payload += pattern[:size % len(pattern)]
            elif payload_type == "cyclic":
                # Generate cyclic pattern
                payload = ""
                for i in range(size):
                    payload += chr(65 + (i % 26))
            elif payload_type == "random":
                import random
                import string
                payload = ''.join(random.choices(string.ascii_letters + string.digits, k=size))
            else:
                raise ValueError(f"Unsupported payload type: {payload_type}")

            # Save to file if filename provided
            if filename:
                Path(filename).parent.mkdir(parents=True, exist_ok=True)
                with open(filename, 'w') as f:
                    f.write(payload)

            self.logger.info(f"Generated {payload_type} payload of {len(payload)} bytes")
            return {
                "success": True,
                "payload": payload,
                "size": len(payload),
                "type": payload_type,
                "filename": filename,
                "pattern": pattern
            }

        except Exception as e:
            self.logger.error(f"Payload generation failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "payload": "",
                "size": 0
            }


class PythonEnvironmentManager:
    """Python environment management interface"""

    def __init__(self):
        self.logger = get_logger("python_env_manager")

    async def install_package(self, package: str, env_name: str = "default") -> Dict[str, Any]:
        """Install a Python package"""
        try:
            # Use pip for package installation
            cmd = ["pip", "install", package]

            if env_name != "default":
                # For virtual environments, activate first
                cmd = ["bash", "-c", f"source {env_name}/bin/activate && pip install {package}"]

            self.logger.info(f"Installing Python package: {package}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            return {
                "success": process.returncode == 0,
                "package": package,
                "env_name": env_name,
                "stdout": stdout.decode(),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Package installation failed for {package}: {e}")
            return {
                "success": False,
                "error": str(e),
                "package": package
            }

    async def execute_script(self, script: str, env_name: str = "default",
                            filename: str = "") -> Dict[str, Any]:
        """Execute a Python script"""
        try:
            # Save script to temporary file if not provided
            if not filename:
                import tempfile
                with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
                    f.write(script)
                    filename = f.name

            # Execute script
            cmd = ["python3", filename]

            if env_name != "default":
                # For virtual environments
                cmd = ["bash", "-c", f"source {env_name}/bin/activate && python3 {filename}"]

            self.logger.info(f"Executing Python script: {filename}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            # Clean up temporary file
            if filename.startswith('/tmp'):
                try:
                    Path(filename).unlink()
                except:
                    pass

            return {
                "success": process.returncode == 0,
                "script": script[:100] + "..." if len(script) > 100 else script,
                "filename": filename,
                "env_name": env_name,
                "stdout": stdout.decode(),
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Script execution failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "script": script[:100] + "..." if len(script) > 100 else script
            }


class CommandExecutor:
    """Generic command executor interface"""

    def __init__(self):
        self.logger = get_logger("command_executor")

    async def execute_command(self, command: str, use_cache: bool = True,
                             timeout: int = 300) -> Dict[str, Any]:
        """Execute an arbitrary command"""
        try:
            self.logger.info(f"Executing command: {command}")

            # Split command safely
            cmd = command.split()

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            return {
                "success": process.returncode == 0,
                "command": command,
                "stdout": stdout.decode(),
                "stderr": stderr.decode(),
                "return_code": process.returncode,
                "cached": use_cache
            }

        except Exception as e:
            self.logger.error(f"Command execution failed: {command}: {e}")
            return {
                "success": False,
                "error": str(e),
                "command": command,
                "stdout": "",
                "stderr": str(e)
            }


# Additional tools from HexStrike

class DirbScanner:
    """Dirb directory scanner interface"""

    def __init__(self):
        self.logger = get_logger("dirb_scanner")

    async def scan(self, url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                  additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Execute Dirb directory scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = ["dirb", url, wordlist]
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Dirb scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse output
            found_paths = []
            output = stdout.decode()
            for line in output.split('\n'):
                if '+ ' in line and 'CODE:' in line:
                    parts = line.split('CODE:')
                    if len(parts) >= 2:
                        path = parts[0].strip('+ ')
                        code_part = parts[1].split()[0]
                        found_paths.append({
                            "path": path,
                            "status_code": code_part,
                            "type": "directory" if path.endswith('/') else "file"
                        })

            return {
                "success": process.returncode == 0,
                "found_paths": found_paths,
                "total_found": len(found_paths),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "url": url
            }

        except Exception as e:
            self.logger.error(f"Dirb scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "found_paths": [],
                "total_found": 0
            }


class NiktoScanner:
    """Nikto web vulnerability scanner interface"""

    def __init__(self):
        self.logger = get_logger("nikto_scanner")

    async def scan(self, target: str, additional_args: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute Nikto vulnerability scan"""
        try:
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target) or
                   InputValidator.validate_url(target)):
                raise ValueError(f"Invalid target: {target}")

            cmd = ["nikto", "-h", target, "-Format", "json"]
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Nikto scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse JSON output
            vulnerabilities = []
            try:
                results = json.loads(stdout.decode())
                for item in results.get("vulnerabilities", []):
                    vulnerabilities.append({
                        "id": item.get("id", ""),
                        "method": item.get("method", ""),
                        "url": item.get("url", ""),
                        "msg": item.get("msg", ""),
                        "severity": "medium"  # Nikto doesn't provide severity
                    })
            except json.JSONDecodeError:
                # Fallback to text parsing
                output = stdout.decode()
                for line in output.split('\n'):
                    if '+ ' in line:
                        vulnerabilities.append({
                            "finding": line.strip('+ '),
                            "severity": "info"
                        })

            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_found": len(vulnerabilities),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "target": target
            }

        except Exception as e:
            self.logger.error(f"Nikto scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_found": 0
            }


class SQLMapScanner:
    """SQLMap SQL injection scanner interface"""

    def __init__(self):
        self.logger = get_logger("sqlmap_scanner")

    async def scan(self, url: str, data: str = "", additional_args: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute SQLMap SQL injection scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = ["sqlmap", "-u", url, "--batch", "--json"]
            if data:
                cmd.extend(["--data", data])
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing SQLMap scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse output
            results = {"vulnerable": False, "injection_points": []}
            output = stdout.decode()

            if "Parameter:" in output and ("vulnerable" in output.lower() or "injectable" in output.lower()):
                results["vulnerable"] = True
                # Extract injection points
                lines = output.split('\n')
                for line in lines:
                    if "Parameter:" in line:
                        param = line.split("Parameter:")[1].split()[0]
                        results["injection_points"].append(param)

            return {
                "success": process.returncode == 0,
                "results": results,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "url": url
            }

        except Exception as e:
            self.logger.error(f"SQLMap scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "results": {"vulnerable": False, "injection_points": []}
            }


class HydraBruteForce:
    """Hydra brute force tool interface"""

    def __init__(self):
        self.logger = get_logger("hydra_bruteforce")

    async def attack(self, target: str, service: str, username: str = "", username_file: str = "",
                    password: str = "", password_file: str = "", additional_args: str = "",
                    timeout: int = 600) -> Dict[str, Any]:
        """Execute Hydra brute force attack"""
        try:
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target)):
                raise ValueError(f"Invalid target: {target}")

            cmd = ["hydra", "-t", "4", "-f", target, service]

            if username:
                cmd.extend(["-l", username])
            if username_file:
                cmd.extend(["-L", username_file])
            if password:
                cmd.extend(["-p", password])
            if password_file:
                cmd.extend(["-P", password_file])
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Hydra attack: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            credentials_found = []

            for line in output.split('\n'):
                if '[ssh]' in line or f'[{service}]' in line:
                    parts = line.split()
                    if len(parts) >= 4 and 'login:' in line and 'password:' in line:
                        login_part = line.split('login:')[1].split()[0]
                        password_part = line.split('password:')[1].split()[0]
                        credentials_found.append({
                            "username": login_part,
                            "password": password_part,
                            "service": service
                        })

            return {
                "success": process.returncode == 0,
                "credentials_found": credentials_found,
                "total_found": len(credentials_found),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "target": target,
                "service": service
            }

        except Exception as e:
            self.logger.error(f"Hydra attack failed for {target}:{service}: {e}")
            return {
                "success": False,
                "error": str(e),
                "credentials_found": [],
                "total_found": 0
            }


class JohnCracker:
    """John the Ripper password cracker interface"""

    def __init__(self):
        self.logger = get_logger("john_cracker")

    async def crack(self, hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt",
                   format_type: str = "", additional_args: str = "", timeout: int = 1800) -> Dict[str, Any]:
        """Execute John the Ripper password cracking"""
        try:
            cmd = ["john", hash_file, "--wordlist=" + wordlist]
            if format_type:
                cmd.extend(["--format=" + format_type])
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing John the Ripper: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results - John outputs to .pot file
            pot_file = hash_file + ".pot"
            cracked_passwords = []

            if Path(pot_file).exists():
                with open(pot_file, 'r') as f:
                    for line in f:
                        if ':' in line:
                            hash_val, password = line.strip().split(':', 1)
                            cracked_passwords.append({
                                "hash": hash_val,
                                "password": password
                            })

            return {
                "success": process.returncode == 0,
                "cracked_passwords": cracked_passwords,
                "total_cracked": len(cracked_passwords),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "hash_file": hash_file
            }

        except Exception as e:
            self.logger.error(f"John the Ripper failed for {hash_file}: {e}")
            return {
                "success": False,
                "error": str(e),
                "cracked_passwords": [],
                "total_cracked": 0
            }


class WPScanAnalyzer:
    """WPScan WordPress vulnerability scanner interface"""

    def __init__(self):
        self.logger = get_logger("wpscan_analyzer")

    async def scan(self, url: str, additional_args: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute WPScan WordPress vulnerability scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = ["wpscan", "--url", url, "--format", "json"]
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing WPScan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse JSON output
            results = {"vulnerabilities": [], "version": "", "plugins": []}
            try:
                data = json.loads(stdout.decode())
                results.update(data)
            except json.JSONDecodeError:
                output = stdout.decode()
                results["raw_output"] = output

            return {
                "success": process.returncode == 0,
                "results": results,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "url": url
            }

        except Exception as e:
            self.logger.error(f"WPScan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "results": {"vulnerabilities": [], "version": "", "plugins": []}
            }


class Enum4LinuxScanner:
    """Enum4Linux SMB enumeration tool interface"""

    def __init__(self):
        self.logger = get_logger("enum4linux_scanner")

    async def scan(self, target: str, additional_args: str = "-a", timeout: int = 300) -> Dict[str, Any]:
        """Execute Enum4Linux SMB enumeration"""
        try:
            if not (InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target)):
                raise ValueError(f"Invalid target: {target}")

            cmd = ["enum4linux", additional_args, target]

            self.logger.info(f"Executing Enum4Linux: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse output
            output = stdout.decode()
            results = {
                "users": [],
                "groups": [],
                "shares": [],
                "password_policy": {},
                "os_info": ""
            }

            # Extract users
            in_users_section = False
            for line in output.split('\n'):
                line = line.strip()
                if "user:" in line.lower():
                    in_users_section = True
                    continue
                elif in_users_section and line and not line.startswith('['):
                    if '[' in line:
                        break
                    results["users"].append(line)

                if "group:" in line.lower():
                    in_groups_section = True
                    continue
                elif 'in_groups_section' in locals() and in_groups_section and line and not line.startswith('['):
                    if '[' in line:
                        break
                    results["groups"].append(line)

                if "share:" in line.lower():
                    in_shares_section = True
                    continue
                elif 'in_shares_section' in locals() and in_shares_section and line and not line.startswith('['):
                    if '[' in line:
                        break
                    results["shares"].append(line)

            return {
                "success": process.returncode == 0,
                "results": results,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "target": target
            }

        except Exception as e:
            self.logger.error(f"Enum4Linux failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "results": {"users": [], "groups": [], "shares": [], "password_policy": {}, "os_info": ""}
            }


class FFUFScanner:
    """FFuF web fuzzing tool interface"""

    def __init__(self):
        self.logger = get_logger("ffuf_scanner")

    async def scan(self, url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                  mode: str = "directory", match_codes: str = "200,204,301,302,307,401,403",
                  additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Execute FFuF web fuzzing"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = ["ffuf", "-u", url, "-w", wordlist, "-mc", match_codes, "-o", "/dev/stdout", "-of", "json"]
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing FFuF: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse JSON output
            found_endpoints = []
            try:
                data = json.loads(stdout.decode())
                for result in data.get("results", []):
                    found_endpoints.append({
                        "url": result.get("url", ""),
                        "status": result.get("status", 0),
                        "length": result.get("length", 0),
                        "words": result.get("words", 0),
                        "lines": result.get("lines", 0)
                    })
            except json.JSONDecodeError:
                output = stdout.decode()
                for line in output.split('\n'):
                    if '|' in line and 'Status:' in line:
                        parts = line.split('|')
                        if len(parts) >= 3:
                            found_endpoints.append({
                                "url": parts[0].strip(),
                                "status": parts[1].strip(),
                                "length": parts[2].strip()
                            })

            return {
                "success": process.returncode == 0,
                "found_endpoints": found_endpoints,
                "total_found": len(found_endpoints),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "url": url
            }

        except Exception as e:
            self.logger.error(f"FFuF scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "found_endpoints": [],
                "total_found": 0
            }


class NetExecScanner:
    """NetExec (CrackMapExec) network scanner interface"""

    def __init__(self):
        self.logger = get_logger("netexec_scanner")

    async def scan(self, target: str, protocol: str = "smb", username: str = "",
                  password: str = "", hash_value: str = "", module: str = "",
                  additional_args: str = "", timeout: int = 300) -> Dict[str, Any]:
        """Execute NetExec scan"""
        try:
            cmd = ["netexec", protocol, target]

            if username:
                cmd.extend(["-u", username])
            if password:
                cmd.extend(["-p", password])
            if hash_value:
                cmd.extend(["-H", hash_value])
            if module:
                cmd.extend(["-M", module])
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing NetExec: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse output
            output = stdout.decode()
            results = {"hosts": [], "vulnerabilities": []}

            for line in output.split('\n'):
                if target in line and ('Pwn3d!' in line or 'VULNERABLE' in line):
                    results["vulnerabilities"].append({
                        "host": target,
                        "protocol": protocol,
                        "finding": line.strip()
                    })

            return {
                "success": process.returncode == 0,
                "results": results,
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "target": target,
                "protocol": protocol
            }

        except Exception as e:
            self.logger.error(f"NetExec scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "results": {"hosts": [], "vulnerabilities": []}
            }


class AmassScanner:
    """Amass subdomain enumeration tool interface"""

    def __init__(self):
        self.logger = get_logger("amass_scanner")

    async def scan(self, domain: str, mode: str = "enum", additional_args: str = "", timeout: int = 600) -> Dict[str, Any]:
        """Execute Amass subdomain enumeration"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            cmd = ["amass", mode, "-d", domain, "-json", "/dev/stdout"]
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Amass: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse JSON output
            subdomains = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        data = json.loads(line)
                        if "name" in data:
                            subdomains.append(data["name"])
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "subdomains": subdomains,
                "total_found": len(subdomains),
                "command": " ".join(cmd),
                "stderr": stderr.decode(),
                "domain": domain
            }

        except Exception as e:
            self.logger.error(f"Amass scan failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "subdomains": [],
                "total_found": 0
            }


class HashcatCracker:
    """Hashcat password cracker interface"""

    def __init__(self):
        self.logger = get_logger("hashcat_cracker")

    async def crack(self, hash_file: str, hash_type: str, attack_mode: str = "0",
                   wordlist: str = "/usr/share/wordlists/rockyou.txt", mask: str = "",
                   additional_args: str = "", timeout: int = 1800) -> Dict[str, Any]:
        """Execute Hashcat password cracking"""
        try:
            cmd = ["hashcat", "-m", hash_type, "-a", attack_mode, hash_file, wordlist]
            if mask:
                cmd.extend(["--custom-charset1", mask])
            if additional_args:
                cmd.extend(additional_args.split())

            self.logger.info(f"Executing Hashcat: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            # Parse results
            output = stdout.decode()
            cracked = []

            # Hashcat shows cracked hashes in output
            # Look for lines with the hash and cracked password
            for line in output.split('\n'):
                if ':' in line and len(line.split(':')) >= 2:
                    hash_value, password = line.split(':', 1)
                    cracked.append({
                        "hash": hash_value.strip(),
                        "password": password.strip(),
                        "hash_type": hash_type
                    })

            return {
                "success": process.returncode == 0,
                "cracked_hashes": cracked,
                "total_cracked": len(cracked),
                "command": " ".join(cmd),
                "stdout": output,
                "stderr": stderr.decode(),
                "return_code": process.returncode
            }

        except Exception as e:
            self.logger.error(f"Hashcat failed for {hash_file}: {e}")
            return {
                "success": False,
                "error": str(e),
                "cracked_hashes": [],
                "total_cracked": 0
            }


class SecurityTrailsScanner:
    """SecurityTrails API subdomain enumeration interface"""

    def __init__(self, api_key: str = None):
        self.logger = get_logger("securitytrails_scanner")
        self.api_key = api_key or config.external_api.securitytrails_api_key
        self.base_url = "https://api.securitytrails.com/v1"

    async def scan(self, domain: str, timeout: int = 30) -> Dict[str, Any]:
        """Enumerate subdomains using SecurityTrails API"""
        try:
            if not self.api_key:
                raise ValueError("SecurityTrails API key is required")

            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            import aiohttp

            headers = {
                "APIKEY": self.api_key,
                "Content-Type": "application/json"
            }

            url = f"{self.base_url}/domain/{domain}/subdomains"

            self.logger.info(f"Querying SecurityTrails API for {domain}")

            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=timeout) as response:
                    if response.status == 200:
                        data = await response.json()
                        subdomains = data.get("subdomains", [])

                        # Construct full subdomain names
                        full_subdomains = [f"{sub}.{domain}" for sub in subdomains]

                        return {
                            "success": True,
                            "subdomains": full_subdomains,
                            "total_found": len(full_subdomains),
                            "domain": domain,
                            "api_response": data
                        }
                    elif response.status == 429:
                        return {
                            "success": False,
                            "error": "Rate limit exceeded",
                            "subdomains": [],
                            "total_found": 0
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"API error: {response.status} - {error_text}",
                            "subdomains": [],
                            "total_found": 0
                        }

        except Exception as e:
            self.logger.error(f"SecurityTrails scan failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "subdomains": [],
                "total_found": 0
            }


class LeakIXScanner:
    """LeakIX API leak identification interface"""

    def __init__(self, api_key: str = None):
        self.logger = get_logger("leakix_scanner")
        self.api_key = api_key or config.external_api.leakix_api_key
        self.base_url = "https://leakix.net"

    async def scan(self, query: str = "", domain: str = "", ip: str = "", timeout: int = 30) -> Dict[str, Any]:
        """Search for leaks using LeakIX API"""
        try:
            import aiohttp

            headers = {}
            if self.api_key:
                headers["api-key"] = self.api_key

            # Build search query
            search_query = query
            if domain:
                search_query = f"domain:{domain}"
            elif ip:
                search_query = f"ip:{ip}"

            if not search_query:
                search_query = "*"  # Search all

            url = f"{self.base_url}/search"
            params = {
                "q": search_query,
                "scope": "leak"
            }

            self.logger.info(f"Querying LeakIX API with query: {search_query}")

            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, params=params, timeout=timeout) as response:
                    if response.status == 200:
                        data = await response.json()
                        leaks = []

                        for item in data:
                            leak = {
                                "ip": item.get("ip", ""),
                                "host": item.get("host", ""),
                                "port": item.get("port", ""),
                                "protocol": item.get("protocol", ""),
                                "summary": item.get("summary", ""),
                                "time": item.get("time", ""),
                                "tags": item.get("tags", []),
                                "leak_type": item.get("leak_type", "")
                            }
                            leaks.append(leak)

                        return {
                            "success": True,
                            "leaks": leaks,
                            "total_found": len(leaks),
                            "query": search_query,
                            "api_response": data
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"API error: {response.status} - {error_text}",
                            "leaks": [],
                            "total_found": 0
                        }

        except Exception as e:
            self.logger.error(f"LeakIX scan failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "leaks": [],
                "total_found": 0
            }


class ShodanScanner:
    """Shodan API scanner interface"""

    def __init__(self, api_key: str = None):
        self.logger = get_logger("shodan_scanner")
        self.api_key = api_key or config.external_api.shodan_api_key
        self.base_url = "https://api.shodan.io"

    async def search(self, query: str, timeout: int = 30) -> Dict[str, Any]:
        """Search Shodan for hosts matching query"""
        try:
            if not self.api_key:
                raise ValueError("Shodan API key is required")

            import aiohttp

            url = f"{self.base_url}/shodan/host/search"
            params = {
                "key": self.api_key,
                "query": query
            }

            self.logger.info(f"Querying Shodan API with query: {query}")

            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, timeout=timeout) as response:
                    if response.status == 200:
                        data = await response.json()
                        matches = data.get("matches", [])

                        results = []
                        for match in matches:
                            result = {
                                "ip": match.get("ip_str", ""),
                                "port": match.get("port", ""),
                                "hostnames": match.get("hostnames", []),
                                "domains": match.get("domains", []),
                                "country": match.get("location", {}).get("country_name", ""),
                                "city": match.get("location", {}).get("city", ""),
                                "org": match.get("org", ""),
                                "isp": match.get("isp", ""),
                                "data": match.get("data", ""),
                                "timestamp": match.get("timestamp", "")
                            }
                            results.append(result)

                        return {
                            "success": True,
                            "results": results,
                            "total_found": len(results),
                            "query": query,
                            "total_matches": data.get("total", 0),
                            "api_response": data
                        }
                    elif response.status == 401:
                        return {
                            "success": False,
                            "error": "Invalid API key",
                            "results": [],
                            "total_found": 0
                        }
                    elif response.status == 429:
                        return {
                            "success": False,
                            "error": "API rate limit exceeded",
                            "results": [],
                            "total_found": 0
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"API error: {response.status} - {error_text}",
                            "results": [],
                            "total_found": 0
                        }

        except Exception as e:
            self.logger.error(f"Shodan search failed for query '{query}': {e}")
            return {
                "success": False,
                "error": str(e),
                "results": [],
                "total_found": 0
            }

    async def host_info(self, ip: str, timeout: int = 30) -> Dict[str, Any]:
        """Get detailed information about a specific IP"""
        try:
            if not self.api_key:
                raise ValueError("Shodan API key is required")

            if not InputValidator.validate_ip_address(ip):
                raise ValueError(f"Invalid IP address: {ip}")

            import aiohttp

            url = f"{self.base_url}/shodan/host/{ip}"
            params = {"key": self.api_key}

            self.logger.info(f"Querying Shodan API for IP: {ip}")

            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, timeout=timeout) as response:
                    if response.status == 200:
                        data = await response.json()

                        result = {
                            "ip": data.get("ip_str", ""),
                            "hostnames": data.get("hostnames", []),
                            "domains": data.get("domains", []),
                            "country": data.get("country_name", ""),
                            "city": data.get("city", ""),
                            "org": data.get("org", ""),
                            "isp": data.get("isp", ""),
                            "ports": data.get("ports", []),
                            "vulns": data.get("vulns", []),
                            "data": data.get("data", []),
                            "last_update": data.get("last_update", "")
                        }

                        return {
                            "success": True,
                            "host_info": result,
                            "ip": ip,
                            "api_response": data
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"API error: {response.status} - {error_text}",
                            "host_info": {}
                        }

        except Exception as e:
            self.logger.error(f"Shodan host info failed for {ip}: {e}")
            return {
                "success": False,
                "error": str(e),
                "host_info": {}
            }
