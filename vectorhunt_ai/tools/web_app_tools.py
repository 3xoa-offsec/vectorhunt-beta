"""
Web application security tools for VectorHunt AI platform.
"""

import asyncio
import json
import subprocess
import time
from typing import Dict, List, Any
from urllib.parse import urlparse

from ..utils.logging import get_logger
from ..utils.validators import InputValidator

# Note: The 'python-owasp-zap-v2.4' package is required for this tool.
# You can install it using: pip install python-owasp-zap-v2.4
try:
    from zapv2 import ZAPv2
    ZAP_AVAILABLE = True
except ImportError:
    ZAP_AVAILABLE = False
    ZAPv2 = None


class GobusterScanner:
    """Gobuster directory/file scanner interface"""

    def __init__(self):
        self.logger = get_logger("gobuster_scanner")
        self.default_wordlist = "/usr/share/wordlists/dirb/common.txt"

    async def scan_directories(self, url: str, wordlist: str = None,
                              extensions: str = None, threads: int = 20,
                              timeout: int = 300) -> Dict[str, Any]:
        """Execute directory scanning"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "gobuster", "dir",
                "-u", url,
                "-w", wordlist or self.default_wordlist,
                "-t", str(threads),
                "--no-error"
            ]

            if extensions:
                cmd.extend(["-x", extensions])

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

            found_paths = []
            for line in stdout.decode().split('\n'):
                if line.startswith('/'):
                    parts = line.split()
                    if len(parts) >= 2:
                        path = parts[0]
                        status_code = parts[1].strip('()')
                        size = parts[2] if len(parts) > 2 else "unknown"

                        found_paths.append({
                            "path": path,
                            "status_code": status_code,
                            "size": size,
                            "full_url": url.rstrip('/') + path
                        })

            return {
                "success": process.returncode == 0,
                "found_paths": found_paths,
                "total_found": len(found_paths),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Gobuster scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "found_paths": [],
                "total_found": 0
            }


class DirsearchScanner:
    """Dirsearch scanner interface"""

    def __init__(self):
        self.logger = get_logger("dirsearch_scanner")

    async def scan(self, url: str, extensions: str = "php,html,js",
                   wordlist: str = None, recursive: bool = False,
                   threads: int = 25, timeout: int = 300) -> Dict[str, Any]:
        """Execute dirsearch scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "dirsearch",
                "-u", url,
                "-e", extensions,
                "-t", str(threads),
                "--json"
            ]

            if recursive:
                cmd.append("-r")

            if wordlist:
                cmd.extend(["-w", wordlist])

            self.logger.info(f"Executing Dirsearch scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Dirsearch scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class DirbScanner:
    """Dirb scanner interface"""

    def __init__(self):
        self.logger = get_logger("dirb_scanner")

    async def scan(self, url: str, wordlist: str = None,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute dirb scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "dirb",
                url
            ]

            if wordlist:
                cmd.append(wordlist)
            else:
                # dirb uses a default wordlist if not specified
                pass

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

            return {
                "success": process.returncode == 0,
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Dirb scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class FeroxbusterScanner:
    """Feroxbuster scanner interface"""

    def __init__(self):
        self.logger = get_logger("feroxbuster_scanner")

    async def scan(self, url: str, wordlist: str = None,
                   extensions: str = None, threads: int = 50,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute feroxbuster scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "feroxbuster",
                "-u", url,
                "-t", str(threads),
                "--json"
            ]

            if wordlist:
                cmd.extend(["-w", wordlist])

            if extensions:
                cmd.extend(["-x", extensions])

            self.logger.info(f"Executing Feroxbuster scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Feroxbuster scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class FFUFScanner:
    """FFuf scanner interface"""

    def __init__(self):
        self.logger = get_logger("ffuf_scanner")

    async def scan(self, url: str, wordlist: str,
                   extensions: str = None, threads: int = 40,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute ffuf scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "ffuf",
                "-u", url,
                "-w", wordlist,
                "-t", str(threads),
                "-of", "json"
            ]

            if extensions:
                cmd.extend(["-e", extensions])

            self.logger.info(f"Executing FFuf scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"FFuf scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class WaybackURLs:
    """Wayback URLs tool integration"""

    def __init__(self):
        self.logger = get_logger("waybackurls")

    async def get_urls(self, domain: str, include_subs: bool = True) -> Dict[str, Any]:
        """Get URLs from Wayback Machine using waybackurls tool"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            cmd = ["waybackurls"]
            if include_subs:
                cmd.append("-subs")
            cmd.append(domain)

            self.logger.info(f"Executing waybackurls: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=300
            )

            if process.returncode == 0:
                urls = []
                for line in stdout.decode().strip().split('\n'):
                    if line.strip():
                        urls.append(line.strip())

                unique_paths = set()
                parameters = set()

                for url in urls:
                    try:
                        parsed = urlparse(url)
                        if parsed.path:
                            unique_paths.add(parsed.path)
                        if parsed.query:
                            for param in parsed.query.split('&'):
                                if '=' in param:
                                    param_name = param.split('=')[0]
                                    parameters.add(param_name)
                    except:
                        continue

                return {
                    "success": True,
                    "domain": domain,
                    "urls": urls,
                    "total_urls": len(urls),
                    "unique_paths": sorted(list(unique_paths)),
                    "parameters": sorted(list(parameters)),
                    "include_subdomains": include_subs
                }
            else:
                return {
                    "success": False,
                    "error": stderr.decode(),
                    "return_code": process.returncode
                }

        except Exception as e:
            self.logger.error(f"Waybackurls failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "domain": domain
            }


class GAU:
    """GetAllUrls (GAU) tool integration"""

    def __init__(self):
        self.logger = get_logger("gau")

    async def get_all_urls(self, domain: str, include_subs: bool = True,
                          providers: List[str] = None) -> Dict[str, Any]:
        """Get URLs from multiple sources using GAU"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            cmd = ["gau"]

            if include_subs:
                cmd.append("--subs")

            if providers:
                cmd.extend(["--providers", ",".join(providers)])

            cmd.append(domain)

            self.logger.info(f"Executing GAU: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=300
            )

            if process.returncode == 0:
                urls = []
                for line in stdout.decode().strip().split('\n'):
                    if line.strip():
                        urls.append(line.strip())

                analysis = self._analyze_urls(urls)

                return {
                    "success": True,
                    "domain": domain,
                    "urls": urls,
                    "total_urls": len(urls),
                    "analysis": analysis,
                    "providers_used": providers or ["wayback", "commoncrawl", "otx", "urlscan"]
                }
            else:
                return {
                    "success": False,
                    "error": stderr.decode(),
                    "return_code": process.returncode
                }

        except Exception as e:
            self.logger.error(f"GAU failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "domain": domain
            }

    def _analyze_urls(self, urls: List[str]) -> Dict[str, Any]:
        """Analyze collected URLs for interesting patterns"""
        analysis = {
            "file_extensions": {},
            "parameters": set(),
            "interesting_paths": [],
            "api_endpoints": [],
            "admin_panels": []
        }

        interesting_keywords = [
            "admin", "login", "dashboard", "panel", "config", "backup",
            "test", "dev", "staging", "api", "upload", "download"
        ]

        for url in urls:
            try:
                parsed = urlparse(url)

                if '.' in parsed.path:
                    ext = parsed.path.split('.')[-1].lower()
                    if len(ext) <= 5:
                        analysis["file_extensions"][ext] = analysis["file_extensions"].get(ext, 0) + 1

                if parsed.query:
                    for param in parsed.query.split('&'):
                        if '=' in param:
                            param_name = param.split('=')[0]
                            analysis["parameters"].add(param_name)

                path_lower = parsed.path.lower()
                for keyword in interesting_keywords:
                    if keyword in path_lower and url not in analysis["interesting_paths"]:
                        analysis["interesting_paths"].append(url)
                        break

                if "/api/" in path_lower or parsed.path.endswith("/api"):
                    analysis["api_endpoints"].append(url)

                if any(admin_word in path_lower for admin_word in ["admin", "administrator", "manage"]):
                    analysis["admin_panels"].append(url)

            except:
                continue

        analysis["parameters"] = sorted(list(analysis["parameters"]))

        return analysis


class HTTPxScanner:
    """HTTPx scanner interface"""

    def __init__(self):
        self.logger = get_logger("httpx_scanner")

    async def scan(self, targets: List[str], ports: str = None,
                   path: str = None, timeout: int = 300) -> Dict[str, Any]:
        """Execute httpx scan"""
        try:
            cmd = [
                "httpx",
                "-json"
            ]

            if ports:
                cmd.extend(["-p", ports])

            if path:
                cmd.extend(["-path", path])

            self.logger.info(f"Executing HTTPx scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(input='\n'.join(targets).encode()),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"HTTPx scan failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class KatanaScanner:
    """Katana scanner interface"""

    def __init__(self):
        self.logger = get_logger("katana_scanner")

    async def scan(self, url: str, depth: int = 3,
                   js_crawl: bool = False, timeout: int = 300) -> Dict[str, Any]:
        """Execute katana scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "katana",
                "-u", url,
                "-d", str(depth),
                "-jsonl"
            ]

            if js_crawl:
                cmd.append("-jc")

            self.logger.info(f"Executing Katana scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Katana scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class HakrawlerScanner:
    """Hakrawler scanner interface"""

    def __init__(self):
        self.logger = get_logger("hakrawler_scanner")

    async def scan(self, url: str, depth: int = 2,
                   include_subs: bool = False, timeout: int = 300) -> Dict[str, Any]:
        """Execute hakrawler scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "hakrawler",
                "-d", str(depth),
                "-json"
            ]

            if include_subs:
                cmd.append("-subs")

            self.logger.info(f"Executing Hakrawler scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                "echo", url,
                stdout=asyncio.subprocess.PIPE
            )
            process2 = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=process.stdout,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process2.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process2.returncode == 0,
                "report": report,
                "command": f"echo {url} | {' '.join(cmd)}",
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Hakrawler scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class NucleiScanner:
    """Nuclei vulnerability scanner interface"""

    def __init__(self):
        self.logger = get_logger("nuclei_scanner")
        self.template_path = "/opt/nuclei-templates"

    async def scan_target(self, target: str, severity: str = None,
                         tags: str = None, templates: str = None,
                         timeout: int = 600) -> Dict[str, Any]:
        """Execute Nuclei scan against target"""
        try:
            if not (InputValidator.validate_url(target) or
                   InputValidator.validate_ip_address(target) or
                   InputValidator.validate_domain(target)):
                raise ValueError(f"Invalid target: {target}")

            cmd = ["nuclei", "-u", target, "-json"]

            if severity:
                cmd.extend(["-severity", severity])

            if tags:
                cmd.extend(["-tags", tags])

            if templates:
                cmd.extend(["-t", templates])

            cmd.extend(["-rl", "150", "-c", "25"])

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

            vulnerabilities = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        vuln_data = json.loads(line)
                        vulnerabilities.append(self._parse_nuclei_finding(vuln_data))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "vulnerabilities": vulnerabilities,
                "total_found": len(vulnerabilities),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Nuclei scan failed for {target}: {e}")
            return {
                "success": False,
                "error": str(e),
                "vulnerabilities": [],
                "total_found": 0
            }

    def _parse_nuclei_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Parse individual Nuclei finding"""
        return {
            "template_id": finding.get("template-id", ""),
            "name": finding.get("info", {}).get("name", ""),
            "severity": finding.get("info", {}).get("severity", "info"),
            "description": finding.get("info", {}).get("description", ""),
            "reference": finding.get("info", {}).get("reference", []),
            "classification": finding.get("info", {}).get("classification", {}),
            "matched_at": finding.get("matched-at", ""),
            "extracted_results": finding.get("extracted-results", []),
            "curl_command": finding.get("curl-command", ""),
            "type": finding.get("type", ""),
            "host": finding.get("host", ""),
            "timestamp": finding.get("timestamp", "")
        }


class NiktoScanner:
    """Nikto scanner interface"""

    def __init__(self):
        self.logger = get_logger("nikto_scanner")

    async def scan(self, host: str, port: int = 80,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute nikto scan"""
        try:
            if not (InputValidator.validate_domain(host) or InputValidator.validate_ip_address(host)):
                raise ValueError(f"Invalid host: {host}")

            cmd = [
                "nikto",
                "-h", host,
                "-p", str(port),
                "-Format", "json"
            ]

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

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Nikto scan failed for {host}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class SQLMapScanner:
    """SQLMap scanner interface"""

    def __init__(self):
        self.logger = get_logger("sqlmap_scanner")

    async def scan(self, url: str, timeout: int = 600) -> Dict[str, Any]:
        """Execute sqlmap scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "sqlmap",
                "-u", url,
                "--batch"
            ]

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

            return {
                "success": process.returncode == 0,
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"SQLMap scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class WPScanScanner:
    """WPScan scanner interface"""

    def __init__(self):
        self.logger = get_logger("wpscan_scanner")

    async def scan(self, url: str, api_token: str = None,
                   enumeration: str = "vp,vt,tt,cb,dbe,u,m",
                   timeout: int = 600) -> Dict[str, Any]:
        """Execute wpscan scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "wpscan",
                "--url", url,
                "--enumerate", enumeration,
                "--format", "json"
            ]

            if api_token:
                cmd.extend(["--api-token", api_token])

            self.logger.info(f"Executing WPScan scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"WPScan scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class JaelesScanner:
    """Jaeles scanner interface"""

    def __init__(self):
        self.logger = get_logger("jaeles_scanner")

    async def scan(self, url: str, signatures: List[str],
                   timeout: int = 600) -> Dict[str, Any]:
        """Execute jaeles scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "jaeles",
                "scan",
                "-u", url,
                "--json"
            ]

            for sig in signatures:
                cmd.extend(["-s", sig])

            self.logger.info(f"Executing Jaeles scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Jaeles scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class DalfoxScanner:
    """Dalfox scanner interface"""

    def __init__(self):
        self.logger = get_logger("dalfox_scanner")

    async def scan(self, url: str, timeout: int = 600) -> Dict[str, Any]:
        """Execute dalfox scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "dalfox",
                "url",
                url,
                "--json"
            ]

            self.logger.info(f"Executing Dalfox scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = []
            for line in stdout.decode().strip().split('\n'):
                if line.strip():
                    try:
                        report.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Dalfox scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class ArjunScanner:
    """Arjun scanner interface"""

    def __init__(self):
        self.logger = get_logger("arjun_scanner")

    async def scan(self, url: str, method: str = "GET",
                   threads: int = 2, timeout: int = 300) -> Dict[str, Any]:
        """Execute arjun scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "arjun",
                "-u", url,
                "-m", method,
                "-t", str(threads),
                "-oJ", "-"
            ]

            self.logger.info(f"Executing Arjun scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Arjun scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class ParamSpiderScanner:
    """ParamSpider scanner interface"""

    def __init__(self):
        self.logger = get_logger("paramspider_scanner")

    async def scan(self, domain: str, exclude: str = None,
                   level: str = "low", timeout: int = 600) -> Dict[str, Any]:
        """Execute paramspider scan"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")

            cmd = [
                "paramspider",
                "--domain", domain,
                "--level", level,
                "--output", "-"
            ]

            if exclude:
                cmd.extend(["--exclude", exclude])

            self.logger.info(f"Executing ParamSpider scan: {' '.join(cmd)}")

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
                "report": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"ParamSpider scan failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class X8Scanner:
    """X8 scanner interface"""

    def __init__(self):
        self.logger = get_logger("x8_scanner")

    async def scan(self, url: str, wordlist: str,
                   method: str = "GET", body: str = None,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute x8 scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "x8",
                "-u", url,
                "-w", wordlist,
                "-X", method
            ]

            if body:
                cmd.extend(["-b", body])

            self.logger.info(f"Executing X8 scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"X8 scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class TestsslScanner:
    """testssl.sh scanner interface"""

    def __init__(self):
        self.logger = get_logger("testssl_scanner")

    async def scan(self, url: str, timeout: int = 300) -> Dict[str, Any]:
        """Execute testssl.sh scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "testssl.sh",
                "--jsonfile", "-",
                url
            ]

            self.logger.info(f"Executing testssl.sh scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"testssl.sh scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class SSLScanScanner:
    """SSLScan scanner interface"""

    def __init__(self):
        self.logger = get_logger("sslscan_scanner")

    async def scan(self, host: str, port: int = 443,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute sslscan scan"""
        try:
            if not (InputValidator.validate_domain(host) or InputValidator.validate_ip_address(host)):
                raise ValueError(f"Invalid host: {host}")

            cmd = [
                "sslscan",
                f"--host={host}",
                f"--port={port}",
                "--xml=-"
            ]

            self.logger.info(f"Executing SSLScan scan: {' '.join(cmd)}")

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
                "report": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"SSLScan scan failed for {host}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class SSLyzeScanner:
    """SSLyze scanner interface"""

    def __init__(self):
        self.logger = get_logger("sslyze_scanner")

    async def scan(self, host: str, timeout: int = 300) -> Dict[str, Any]:
        """Execute sslyze scan"""
        try:
            if not (InputValidator.validate_domain(host) or InputValidator.validate_ip_address(host)):
                raise ValueError(f"Invalid host: {host}")

            cmd = [
                "sslyze",
                "--json_out=-",
                host
            ]

            self.logger.info(f"Executing SSLyze scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"SSLyze scan failed for {host}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class Anew:
    """Anew appender interface"""

    def __init__(self):
        self.logger = get_logger("anew_appender")

    async def append(self, lines: List[str], file_path: str,
                     quiet: bool = False, dry_run: bool = False) -> Dict[str, Any]:
        """Execute anew command"""
        try:
            cmd = [
                "anew",
                file_path
            ]

            if quiet:
                cmd.append("-q")

            if dry_run:
                cmd.append("-d")

            self.logger.info(f"Executing Anew command: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate(
                input='\n'.join(lines).encode()
            )

            return {
                "success": process.returncode == 0,
                "output": stdout.decode(),
                "command": f"echo <lines> | {' '.join(cmd)}",
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Anew command failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class Qsreplace:
    """qsreplace interface"""

    def __init__(self):
        self.logger = get_logger("qsreplace")

    async def replace(self, urls: List[str], new_value: str,
                      append: bool = False) -> Dict[str, Any]:
        """Execute qsreplace command"""
        try:
            cmd = [
                "qsreplace",
                new_value
            ]

            if append:
                cmd.append("-a")

            self.logger.info(f"Executing qsreplace command: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate(
                input='\n'.join(urls).encode()
            )

            return {
                "success": process.returncode == 0,
                "output": stdout.decode(),
                "command": f"echo <urls> | {' '.join(cmd)}",
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"qsreplace command failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class UroScanner:
    """Uro scanner interface"""

    def __init__(self):
        self.logger = get_logger("uro")

    async def declutter(self, urls: List[str],
                        filters: str = None) -> Dict[str, Any]:
        """Execute uro command"""
        try:
            cmd = [
                "uro",
                "-o", "-"
            ]

            if filters:
                cmd.extend(["--filters", filters])

            self.logger.info(f"Executing Uro command: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate(
                input='\n'.join(urls).encode()
            )

            return {
                "success": process.returncode == 0,
                "report": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Uro command failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class WfuzzScanner:
    """Wfuzz scanner interface"""

    def __init__(self):
        self.logger = get_logger("wfuzz_scanner")

    async def scan(self, url: str, wordlist: str,
                   payloads: str = "fuzz", sc: str = "200",
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute wfuzz scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "wfuzz",
                "-c",
                "-z", f"file,{wordlist}",
                "--hc", "404",
                "-t", "20",
                url
            ]

            self.logger.info(f"Executing Wfuzz scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Wfuzz scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class CommixScanner:
    """Commix scanner interface"""

    def __init__(self):
        self.logger = get_logger("commix_scanner")

    async def scan(self, url: str, data: str = None,
                   timeout: int = 600) -> Dict[str, Any]:
        """Execute commix scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "commix",
                "-u", url,
                "--batch"
            ]

            if data:
                cmd.extend(["--data", data])

            self.logger.info(f"Executing Commix scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Commix scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class TplmapScanner:
    """Tplmap scanner interface"""

    def __init__(self):
        self.logger = get_logger("tplmap_scanner")

    async def scan(self, url: str, data: str = None,
                   timeout: int = 600) -> Dict[str, Any]:
        """Execute tplmap scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "tplmap",
                "-u", url,
                "--batch"
            ]

            if data:
                cmd.extend(["--data", data])

            self.logger.info(f"Executing Tplmap scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Tplmap scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class WhatwebScanner:
    """Whatweb scanner interface"""

    def __init__(self):
        self.logger = get_logger("whatweb_scanner")

    async def scan(self, url: str, aggression: int = 1,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute whatweb scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "whatweb",
                f"--aggression={aggression}",
                "--no-errors",
                "--format=json",
                url
            ]

            self.logger.info(f"Executing Whatweb scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Whatweb scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class JWTToolScanner:
    """JWT Tool scanner interface"""

    def __init__(self):
        self.logger = get_logger("jwt_tool_scanner")

    async def scan(self, token: str, wordlist: str = None,
                   timeout: int = 300) -> Dict[str, Any]:
        """Execute jwt-tool scan"""
        try:
            cmd = [
                "jwt-tool",
                token
            ]

            if wordlist:
                cmd.extend(["-d", wordlist])

            self.logger.info(f"Executing JWT-tool scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"JWT-tool scan failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class GraphQLVoyagerScanner:
    """GraphQL Voyager scanner interface"""

    def __init__(self):
        self.logger = get_logger("graphql_voyager_scanner")

    async def scan(self, url: str, timeout: int = 300) -> Dict[str, Any]:
        """Execute graphql-voyager scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "graphql-voyager",
                "-u", url,
                "-o", "-"
            ]

            self.logger.info(f"Executing GraphQL-Voyager scan: {' '.join(cmd)}")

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
                "output": stdout.decode(),
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"GraphQL-Voyager scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "output": None
            }


class Wafw00fScanner:
    """Wafw00f scanner interface"""

    def __init__(self):
        self.logger = get_logger("wafw00f_scanner")

    async def scan(self, url: str, timeout: int = 300) -> Dict[str, Any]:
        """Execute wafw00f scan"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            cmd = [
                "wafw00f",
                "-f", "json",
                url
            ]

            self.logger.info(f"Executing Wafw00f scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            report = json.loads(stdout.decode())

            return {
                "success": process.returncode == 0,
                "report": report,
                "command": " ".join(cmd),
                "stderr": stderr.decode()
            }

        except Exception as e:
            self.logger.error(f"Wafw00f scan failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "report": None
            }


class ZAPScanner:
    """ZAP scanner interface"""

    def __init__(self, api_key: str, proxy: str = "http://127.0.0.1:8080"):
        self.logger = get_logger("zap_scanner")
        self.api_key = api_key
        if not ZAP_AVAILABLE:
            self.logger.warning("ZAPv2 not available. Install with: pip install python-owasp-zap-v2.4")
            self.zap = None
        else:
            self.zap = ZAPv2(apikey=self.api_key, proxies={'http': proxy, 'https': proxy})
        self.zap_process = None

    async def start_zap_daemon(self, zap_path: str, port: int, timeout: int = 60):
        """Start ZAP daemon"""
        try:
            cmd = [
                zap_path,
                '-daemon',
                '-port', str(port),
                '-config', f'api.key={self.api_key}',
                '-config', 'api.disablekey=false',
                '-config', 'api.addrs.addr.name=.*',
                '-config', 'api.addrs.addr.regex=true',
            ]
            self.logger.info(f"Starting ZAP daemon: {' '.join(cmd)}")
            self.zap_process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            # Wait for ZAP to start
            await asyncio.sleep(timeout)
            self.logger.info("ZAP daemon started.")
            return True
        except Exception as e:
            self.logger.error(f"Failed to start ZAP daemon: {e}")
            return False

    async def shutdown_zap_daemon(self):
        """Shutdown ZAP daemon"""
        try:
            self.logger.info("Shutting down ZAP daemon.")
            self.zap.core.shutdown()
            if self.zap_process:
                await self.zap_process.wait()
            self.logger.info("ZAP daemon shut down.")
            return True
        except Exception as e:
            self.logger.error(f"Failed to shut down ZAP daemon: {e}")
            return False

    async def _spider_scan(self, url: str) -> str:
        """Perform spider scan"""
        self.logger.info(f"Spidering target {url}")
        scan_id = self.zap.spider.scan(url)
        await asyncio.sleep(2)
        while int(self.zap.spider.status(scan_id)) < 100:
            self.logger.info(f"Spider progress: {self.zap.spider.status(scan_id)}%")
            await asyncio.sleep(2)
        self.logger.info("Spider scan complete.")
        return scan_id

    async def _active_scan(self, url: str) -> str:
        """Perform active scan"""
        self.logger.info(f"Active scanning target {url}")
        scan_id = self.zap.ascan.scan(url)
        while int(self.zap.ascan.status(scan_id)) < 100:
            self.logger.info(f"Active scan progress: {self.zap.ascan.status(scan_id)}%")
            await asyncio.sleep(5)
        self.logger.info("Active scan complete.")
        return scan_id

    async def _get_alerts(self, url: str) -> List[Dict[str, Any]]:
        """Get alerts from scan"""
        self.logger.info("Retrieving alerts.")
        alerts = self.zap.core.alerts(baseurl=url)
        return alerts

    async def scan(self, url: str, zap_path: str, port: int,
                   spider: bool = True, active_scan: bool = True) -> Dict[str, Any]:
        """Execute ZAP scan"""
        if not ZAP_AVAILABLE:
            return {"success": False, "error": "ZAPv2 not available. Install with: pip install python-owasp-zap-v2.4"}

        if not await self.start_zap_daemon(zap_path, port):
            return {"success": False, "error": "Failed to start ZAP daemon"}

        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")

            if spider:
                await self._spider_scan(url)

            if active_scan:
                await self._active_scan(url)

            alerts = await self._get_alerts(url)

            return {
                "success": True,
                "alerts": alerts,
                "total_alerts": len(alerts)
            }
        except Exception as e:
            self.logger.error(f"ZAP scan failed for {url}: {e}")
            return {"success": False, "error": str(e)}
        finally:
            await self.shutdown_zap_daemon()
