"""
HTTP security tools for VectorHunt AI platform.
Provides interfaces for web application testing, crawling, and exploitation.
"""

import asyncio
import json
import aiohttp
import tempfile
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup

from ..utils.logging import get_logger
from ..utils.validators import InputValidator


class WaybackMachine:
    """Wayback Machine integration for historical URL discovery"""
    
    def __init__(self):
        self.logger = get_logger("wayback_machine")
        self.base_url = "http://web.archive.org"
    
    async def get_historical_urls(self, domain: str, limit: int = 1000) -> Dict[str, Any]:
        """Get historical URLs from Wayback Machine"""
        try:
            if not InputValidator.validate_domain(domain):
                raise ValueError(f"Invalid domain: {domain}")
            
            # Wayback Machine CDX API
            cdx_url = f"{self.base_url}/cdx/search/cdx"
            params = {
                "url": f"*.{domain}/*",
                "output": "json",
                "limit": limit,
                "collapse": "urlkey"
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.get(cdx_url, params=params, timeout=30) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        # Parse CDX response
                        urls = []
                        for entry in data[1:]:  # Skip header
                            if len(entry) >= 3:
                                timestamp = entry[1]
                                original_url = entry[2]
                                urls.append({
                                    "url": original_url,
                                    "timestamp": timestamp,
                                    "archived_date": self._parse_wayback_timestamp(timestamp)
                                })
                        
                        # Filter unique URLs
                        unique_urls = []
                        seen_urls = set()
                        for url_data in urls:
                            url = url_data["url"]
                            if url not in seen_urls:
                                unique_urls.append(url_data)
                                seen_urls.add(url)
                        
                        self.logger.info(f"Found {len(unique_urls)} historical URLs for {domain}")
                        
                        return {
                            "success": True,
                            "domain": domain,
                            "total_urls": len(unique_urls),
                            "urls": unique_urls,
                            "unique_paths": self._extract_unique_paths(unique_urls)
                        }
                    else:
                        return {
                            "success": False,
                            "error": f"Wayback Machine API returned {response.status}"
                        }
                        
        except Exception as e:
            self.logger.error(f"Wayback Machine query failed for {domain}: {e}")
            return {
                "success": False,
                "error": str(e),
                "domain": domain
            }
    
    def _parse_wayback_timestamp(self, timestamp: str) -> str:
        """Parse Wayback Machine timestamp to readable date"""
        try:
            # Format: YYYYMMDDHHMMSS
            year = timestamp[:4]
            month = timestamp[4:6]
            day = timestamp[6:8]
            return f"{year}-{month}-{day}"
        except:
            return timestamp
    
    def _extract_unique_paths(self, url_data: List[Dict[str, Any]]) -> List[str]:
        """Extract unique paths from URLs"""
        paths = set()
        for data in url_data:
            try:
                parsed = urlparse(data["url"])
                if parsed.path and parsed.path != "/":
                    paths.add(parsed.path)
            except:
                continue
        return sorted(list(paths))
    
    async def get_archived_content(self, url: str, timestamp: str = None) -> Dict[str, Any]:
        """Get archived content for specific URL"""
        try:
            if timestamp:
                archive_url = f"{self.base_url}/web/{timestamp}/{url}"
            else:
                archive_url = f"{self.base_url}/web/{url}"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(archive_url, timeout=30) as response:
                    if response.status == 200:
                        content = await response.text()
                        return {
                            "success": True,
                            "url": url,
                            "archive_url": archive_url,
                            "content": content[:10000],  # Limit content size
                            "content_length": len(content)
                        }
                    else:
                        return {
                            "success": False,
                            "error": f"Archive not found or inaccessible"
                        }
                        
        except Exception as e:
            self.logger.error(f"Failed to get archived content: {e}")
            return {"success": False, "error": str(e)}


class ZAPScanner:
    """OWASP ZAP (Zed Attack Proxy) integration"""
    
    def __init__(self, zap_host: str = "localhost", zap_port: int = 8080):
        self.logger = get_logger("zap_scanner")
        self.zap_host = zap_host
        self.zap_port = zap_port
        self.base_url = f"http://{zap_host}:{zap_port}"
        self.api_key = None
    
    async def start_zap_session(self, api_key: str = None) -> Dict[str, Any]:
        """Start ZAP session and verify connection"""
        try:
            self.api_key = api_key
            
            # Test ZAP connection
            test_url = f"{self.base_url}/JSON/core/view/version/"
            if self.api_key:
                test_url += f"?apikey={self.api_key}"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(test_url, timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        version = data.get("version", "unknown")
                        
                        self.logger.info(f"ZAP connection established - Version: {version}")
                        return {
                            "success": True,
                            "version": version,
                            "host": self.zap_host,
                            "port": self.zap_port
                        }
                    else:
                        return {
                            "success": False,
                            "error": f"ZAP connection failed: HTTP {response.status}"
                        }
                        
        except Exception as e:
            self.logger.error(f"ZAP session start failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    async def spider_scan(self, target_url: str, max_depth: int = 5) -> Dict[str, Any]:
        """Execute ZAP spider scan"""
        try:
            if not InputValidator.validate_url(target_url):
                raise ValueError(f"Invalid URL: {target_url}")
            
            # Start spider
            spider_url = f"{self.base_url}/JSON/spider/action/scan/"
            params = {
                "url": target_url,
                "maxChildren": max_depth
            }
            if self.api_key:
                params["apikey"] = self.api_key
            
            async with aiohttp.ClientSession() as session:
                async with session.get(spider_url, params=params, timeout=30) as response:
                    if response.status != 200:
                        return {"success": False, "error": f"Spider start failed: {response.status}"}
                    
                    spider_data = await response.json()
                    scan_id = spider_data.get("scan")
                    
                    if not scan_id:
                        return {"success": False, "error": "No scan ID returned"}
                    
                    # Monitor spider progress
                    progress = 0
                    while progress < 100:
                        await asyncio.sleep(2)
                        
                        status_url = f"{self.base_url}/JSON/spider/view/status/"
                        status_params = {"scanId": scan_id}
                        if self.api_key:
                            status_params["apikey"] = self.api_key
                        
                        async with session.get(status_url, params=status_params) as status_response:
                            if status_response.status == 200:
                                status_data = await status_response.json()
                                progress = int(status_data.get("status", 0))
                                self.logger.debug(f"Spider progress: {progress}%")
                            else:
                                break
                    
                    # Get spider results
                    results_url = f"{self.base_url}/JSON/spider/view/results/"
                    results_params = {"scanId": scan_id}
                    if self.api_key:
                        results_params["apikey"] = self.api_key
                    
                    async with session.get(results_url, params=results_params) as results_response:
                        if results_response.status == 200:
                            results_data = await results_response.json()
                            urls_found = results_data.get("results", [])
                            
                            return {
                                "success": True,
                                "scan_id": scan_id,
                                "target_url": target_url,
                                "urls_found": urls_found,
                                "total_urls": len(urls_found),
                                "max_depth": max_depth
                            }
                        else:
                            return {"success": False, "error": "Failed to get spider results"}
                            
        except Exception as e:
            self.logger.error(f"ZAP spider scan failed for {target_url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_url": target_url
            }
    
    async def active_scan(self, target_url: str, scan_policy: str = "Default Policy") -> Dict[str, Any]:
        """Execute ZAP active scan"""
        try:
            # Start active scan
            scan_url = f"{self.base_url}/JSON/ascan/action/scan/"
            params = {
                "url": target_url,
                "scanPolicyName": scan_policy
            }
            if self.api_key:
                params["apikey"] = self.api_key
            
            async with aiohttp.ClientSession() as session:
                async with session.get(scan_url, params=params, timeout=30) as response:
                    if response.status != 200:
                        return {"success": False, "error": f"Active scan start failed: {response.status}"}
                    
                    scan_data = await response.json()
                    scan_id = scan_data.get("scan")
                    
                    if not scan_id:
                        return {"success": False, "error": "No scan ID returned"}
                    
                    # Monitor scan progress
                    progress = 0
                    while progress < 100:
                        await asyncio.sleep(5)
                        
                        status_url = f"{self.base_url}/JSON/ascan/view/status/"
                        status_params = {"scanId": scan_id}
                        if self.api_key:
                            status_params["apikey"] = self.api_key
                        
                        async with session.get(status_url, params=status_params) as status_response:
                            if status_response.status == 200:
                                status_data = await status_response.json()
                                progress = int(status_data.get("status", 0))
                                self.logger.debug(f"Active scan progress: {progress}%")
                            else:
                                break
                    
                    # Get scan alerts
                    alerts = await self._get_zap_alerts(session, target_url)
                    
                    return {
                        "success": True,
                        "scan_id": scan_id,
                        "target_url": target_url,
                        "alerts": alerts,
                        "total_alerts": len(alerts),
                        "scan_policy": scan_policy
                    }
                    
        except Exception as e:
            self.logger.error(f"ZAP active scan failed for {target_url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_url": target_url
            }
    
    async def _get_zap_alerts(self, session: aiohttp.ClientSession, 
                             base_url: str = None) -> List[Dict[str, Any]]:
        """Get ZAP alerts"""
        try:
            alerts_url = f"{self.base_url}/JSON/core/view/alerts/"
            params = {}
            if base_url:
                params["baseurl"] = base_url
            if self.api_key:
                params["apikey"] = self.api_key
            
            async with session.get(alerts_url, params=params) as response:
                if response.status == 200:
                    data = await response.json()
                    alerts = data.get("alerts", [])
                    
                    # Parse and format alerts
                    formatted_alerts = []
                    for alert in alerts:
                        formatted_alerts.append({
                            "alert_id": alert.get("id"),
                            "name": alert.get("name", "Unknown"),
                            "risk": alert.get("risk", "Informational"),
                            "confidence": alert.get("confidence", "Medium"),
                            "description": alert.get("description", ""),
                            "solution": alert.get("solution", ""),
                            "reference": alert.get("reference", ""),
                            "url": alert.get("url", ""),
                            "param": alert.get("param", ""),
                            "attack": alert.get("attack", ""),
                            "evidence": alert.get("evidence", ""),
                            "cwe_id": alert.get("cweid"),
                            "wasc_id": alert.get("wascid")
                        })
                    
                    return formatted_alerts
                else:
                    self.logger.error(f"Failed to get ZAP alerts: {response.status}")
                    return []
                    
        except Exception as e:
            self.logger.error(f"Error getting ZAP alerts: {e}")
            return []
    
    async def passive_scan(self, target_url: str) -> Dict[str, Any]:
        """Execute ZAP passive scan"""
        try:
            # Access the URL to trigger passive scanning
            access_url = f"{self.base_url}/JSON/core/action/accessUrl/"
            params = {"url": target_url}
            if self.api_key:
                params["apikey"] = self.api_key
            
            async with aiohttp.ClientSession() as session:
                async with session.get(access_url, params=params, timeout=30) as response:
                    if response.status != 200:
                        return {"success": False, "error": f"URL access failed: {response.status}"}
                
                # Wait for passive scan to process
                await asyncio.sleep(5)
                
                # Get passive scan alerts
                alerts = await self._get_zap_alerts(session, target_url)
                
                return {
                    "success": True,
                    "target_url": target_url,
                    "alerts": alerts,
                    "total_alerts": len(alerts),
                    "scan_type": "passive"
                }
                
        except Exception as e:
            self.logger.error(f"ZAP passive scan failed for {target_url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_url": target_url
            }
    
    async def generate_report(self, format_type: str = "html") -> Dict[str, Any]:
        """Generate ZAP scan report"""
        try:
            if format_type.lower() == "html":
                report_url = f"{self.base_url}/OTHER/core/other/htmlreport/"
            elif format_type.lower() == "xml":
                report_url = f"{self.base_url}/OTHER/core/other/xmlreport/"
            elif format_type.lower() == "json":
                report_url = f"{self.base_url}/JSON/core/view/alerts/"
            else:
                return {"success": False, "error": f"Unsupported format: {format_type}"}
            
            params = {}
            if self.api_key:
                params["apikey"] = self.api_key
            
            async with aiohttp.ClientSession() as session:
                async with session.get(report_url, params=params, timeout=60) as response:
                    if response.status == 200:
                        if format_type.lower() == "json":
                            report_data = await response.json()
                        else:
                            report_data = await response.text()
                        
                        return {
                            "success": True,
                            "format": format_type,
                            "report_data": report_data,
                            "generated_at": datetime.now().isoformat()
                        }
                    else:
                        return {"success": False, "error": f"Report generation failed: {response.status}"}
                        
        except Exception as e:
            self.logger.error(f"ZAP report generation failed: {e}")
            return {"success": False, "error": str(e)}


class HTTPAnalyzer:
    """HTTP analysis and security testing tool"""
    
    def __init__(self):
        self.logger = get_logger("http_analyzer")
        self.session = None
    
    async def analyze_target(self, url: str) -> Dict[str, Any]:
        """Comprehensive HTTP analysis of target"""
        try:
            if not InputValidator.validate_url(url):
                raise ValueError(f"Invalid URL: {url}")
            
            async with aiohttp.ClientSession() as session:
                self.session = session
                
                # Basic HTTP analysis
                response_data = await self._analyze_response(url)
                
                # Security headers analysis
                security_headers = await self._analyze_security_headers(url)
                
                # SSL/TLS analysis
                ssl_analysis = await self._analyze_ssl(url)
                
                # Technology detection
                technologies = await self.detect_technologies(url)
                
                return {
                    "success": True,
                    "url": url,
                    "response_analysis": response_data,
                    "security_headers": security_headers,
                    "ssl_analysis": ssl_analysis,
                    "technologies": technologies,
                    "risk_score": self._calculate_risk_score(response_data, security_headers, ssl_analysis)
                }
                
        except Exception as e:
            self.logger.error(f"HTTP analysis failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "url": url
            }
    
    async def _analyze_response(self, url: str) -> Dict[str, Any]:
        """Analyze HTTP response"""
        try:
            async with self.session.get(url, timeout=30) as response:
                content = await response.text()
                
                return {
                    "status_code": response.status,
                    "headers": dict(response.headers),
                    "content_length": len(content),
                    "content_type": response.headers.get("Content-Type", ""),
                    "server": response.headers.get("Server", ""),
                    "response_time": response.headers.get("X-Response-Time", ""),
                    "cookies": [
                        {
                            "name": cookie.key,
                            "value": cookie.value,
                            "domain": cookie.get("domain", ""),
                            "path": cookie.get("path", ""),
                            "secure": cookie.get("secure", False),
                            "httponly": cookie.get("httponly", False)
                        }
                        for cookie in response.cookies.values()
                    ]
                }
                
        except Exception as e:
            self.logger.error(f"Response analysis failed for {url}: {e}")
            return {"error": str(e)}
    
    async def _analyze_security_headers(self, url: str) -> Dict[str, Any]:
        """Analyze security headers"""
        try:
            async with self.session.get(url, timeout=30) as response:
                headers = dict(response.headers)
                
                security_headers = {
                    "X-Frame-Options": headers.get("X-Frame-Options"),
                    "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
                    "X-XSS-Protection": headers.get("X-XSS-Protection"),
                    "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
                    "Content-Security-Policy": headers.get("Content-Security-Policy"),
                    "Referrer-Policy": headers.get("Referrer-Policy"),
                    "Feature-Policy": headers.get("Feature-Policy"),
                    "Permissions-Policy": headers.get("Permissions-Policy")
                }
                
                # Analyze each header
                analysis = {}
                for header, value in security_headers.items():
                    analysis[header] = {
                        "present": value is not None,
                        "value": value,
                        "secure": self._assess_header_security(header, value)
                    }
                
                return {
                    "headers": security_headers,
                    "analysis": analysis,
                    "score": self._calculate_security_headers_score(analysis)
                }
                
        except Exception as e:
            self.logger.error(f"Security headers analysis failed for {url}: {e}")
            return {"error": str(e)}
    
    def _assess_header_security(self, header: str, value: str) -> bool:
        """Assess if security header value is secure"""
        if not value:
            return False
        
        value_lower = value.lower()
        
        if header == "X-Frame-Options":
            return value_lower in ["deny", "sameorigin"]
        elif header == "X-Content-Type-Options":
            return value_lower == "nosniff"
        elif header == "X-XSS-Protection":
            return "1" in value and "mode=block" in value_lower
        elif header == "Strict-Transport-Security":
            return "max-age" in value_lower and int(value.split("max-age=")[1].split(";")[0]) > 31536000
        elif header == "Content-Security-Policy":
            return "unsafe-inline" not in value_lower and "unsafe-eval" not in value_lower
        
        return True
    
    def _calculate_security_headers_score(self, analysis: Dict[str, Any]) -> int:
        """Calculate security headers score (0-100)"""
        score = 0
        total_headers = len(analysis)
        
        for header, data in analysis.items():
            if data["present"] and data["secure"]:
                score += 100 // total_headers
            elif data["present"]:
                score += 50 // total_headers
        
        return min(score, 100)
    
    async def _analyze_ssl(self, url: str) -> Dict[str, Any]:
        """Analyze SSL/TLS configuration"""
        try:
            if not url.startswith("https://"):
                return {"ssl_enabled": False}
            
            # Basic SSL analysis using aiohttp
            connector = aiohttp.TCPConnector(ssl=False)  # Disable SSL verification for analysis
            
            async with aiohttp.ClientSession(connector=connector) as session:
                try:
                    async with session.get(url, timeout=30) as response:
                        return {
                            "ssl_enabled": True,
                            "status": "accessible",
                            "certificate_info": "SSL certificate analysis requires additional tools"
                        }
                except aiohttp.ClientSSLError as e:
                    return {
                        "ssl_enabled": True,
                        "status": "ssl_error",
                        "error": str(e)
                    }
                
        except Exception as e:
            self.logger.error(f"SSL analysis failed for {url}: {e}")
            return {"ssl_enabled": False, "error": str(e)}
    
    async def detect_technologies(self, url: str) -> Dict[str, Any]:
        """Detect web technologies"""
        try:
            async with self.session.get(url, timeout=30) as response:
                headers = dict(response.headers)
                content = await response.text()
                
                technologies = {
                    "web_server": self._detect_web_server(headers),
                    "programming_language": self._detect_programming_language(headers, content),
                    "cms": self._detect_cms(headers, content),
                    "javascript_frameworks": self._detect_js_frameworks(content),
                    "analytics": self._detect_analytics(content)
                }
                
                return {
                    "success": True,
                    "technologies": technologies,
                    "confidence": self._calculate_detection_confidence(technologies)
                }
                
        except Exception as e:
            self.logger.error(f"Technology detection failed for {url}: {e}")
            return {"success": False, "error": str(e)}
    
    def _detect_web_server(self, headers: Dict[str, str]) -> Optional[str]:
        """Detect web server from headers"""
        server_header = headers.get("Server", "").lower()
        
        if "apache" in server_header:
            return "Apache"
        elif "nginx" in server_header:
            return "Nginx"
        elif "iis" in server_header:
            return "IIS"
        elif "cloudflare" in server_header:
            return "Cloudflare"
        
        return None
    
    def _detect_programming_language(self, headers: Dict[str, str], content: str) -> Optional[str]:
        """Detect programming language"""
        # Check headers
        powered_by = headers.get("X-Powered-By", "").lower()
        
        if "php" in powered_by:
            return "PHP"
        elif "asp.net" in powered_by:
            return "ASP.NET"
        elif "express" in powered_by:
            return "Node.js"
        
        # Check content
        content_lower = content.lower()
        if "<?php" in content_lower:
            return "PHP"
        elif "<%@" in content_lower or "<%=" in content_lower:
            return "ASP.NET"
        
        return None
    
    def _detect_cms(self, headers: Dict[str, str], content: str) -> Optional[str]:
        """Detect Content Management System"""
        content_lower = content.lower()
        
        if "wp-content" in content_lower or "wordpress" in content_lower:
            return "WordPress"
        elif "drupal" in content_lower or "/sites/default/" in content_lower:
            return "Drupal"
        elif "joomla" in content_lower or "/administrator/" in content_lower:
            return "Joomla"
        
        return None
    
    def _detect_js_frameworks(self, content: str) -> List[str]:
        """Detect JavaScript frameworks"""
        frameworks = []
        content_lower = content.lower()
        
        if "react" in content_lower or "__react" in content_lower:
            frameworks.append("React")
        if "angular" in content_lower or "ng-version" in content_lower:
            frameworks.append("Angular")
        if "vue" in content_lower or "__vue__" in content_lower:
            frameworks.append("Vue.js")
        if "jquery" in content_lower:
            frameworks.append("jQuery")
        
        return frameworks
    
    def _detect_analytics(self, content: str) -> List[str]:
        """Detect analytics platforms"""
        analytics = []
        content_lower = content.lower()
        
        if "google-analytics" in content_lower or "gtag" in content_lower:
            analytics.append("Google Analytics")
        if "facebook.com/tr" in content_lower:
            analytics.append("Facebook Pixel")
        if "hotjar" in content_lower:
            analytics.append("Hotjar")
        
        return analytics
    
    def _calculate_detection_confidence(self, technologies: Dict[str, Any]) -> float:
        """Calculate confidence in technology detection"""
        detected_count = sum(1 for tech_list in technologies.values() 
                           if tech_list and tech_list != [])
        total_categories = len(technologies)
        
        return detected_count / total_categories if total_categories > 0 else 0.0
    
    def _calculate_risk_score(self, response_data: Dict[str, Any], 
                            security_headers: Dict[str, Any], 
                            ssl_analysis: Dict[str, Any]) -> int:
        """Calculate overall risk score (0-100)"""
        risk_score = 0
        
        # Security headers score (40% weight)
        headers_score = security_headers.get("score", 0)
        risk_score += (100 - headers_score) * 0.4
        
        # SSL configuration (30% weight)
        if not ssl_analysis.get("ssl_enabled", False):
            risk_score += 30
        elif ssl_analysis.get("status") == "ssl_error":
            risk_score += 15
        
        # Response analysis (30% weight)
        if response_data.get("status_code", 0) >= 500:
            risk_score += 10
        
        # Check for sensitive information disclosure
        server_header = response_data.get("server", "").lower()
        if any(sensitive in server_header for sensitive in ["version", "apache/", "nginx/"]):
            risk_score += 10
        
        return min(int(risk_score), 100)


class WebCrawler:
    """Web crawler for endpoint discovery"""
    
    def __init__(self):
        self.logger = get_logger("web_crawler")
        self.visited_urls = set()
        self.discovered_endpoints = []
    
    async def crawl_site(self, base_url: str, max_depth: int = 3,
                        max_pages: int = 100) -> Dict[str, Any]:
        """Crawl website to discover endpoints"""
        try:
            if not InputValidator.validate_url(base_url):
                raise ValueError(f"Invalid URL: {base_url}")
            
            self.visited_urls.clear()
            self.discovered_endpoints.clear()
            
            async with aiohttp.ClientSession() as session:
                await self._crawl_recursive(session, base_url, base_url, 0, max_depth, max_pages)
            
            return {
                "success": True,
                "base_url": base_url,
                "discovered_endpoints": self.discovered_endpoints,
                "total_endpoints": len(self.discovered_endpoints),
                "visited_pages": len(self.visited_urls)
            }
            
        except Exception as e:
            self.logger.error(f"Web crawling failed for {base_url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "discovered_endpoints": [],
                "total_endpoints": 0
            }
    
    async def _crawl_recursive(self, session: aiohttp.ClientSession, base_url: str,
                              current_url: str, depth: int, max_depth: int, max_pages: int):
        """Recursively crawl website"""
        if (depth > max_depth or 
            current_url in self.visited_urls or 
            len(self.visited_urls) >= max_pages):
            return
        
        try:
            self.visited_urls.add(current_url)
            
            async with session.get(current_url, timeout=30) as response:
                if response.status == 200:
                    content = await response.text()
                    
                    # Parse HTML for links
                    soup = BeautifulSoup(content, 'html.parser')
                    
                    # Extract all links
                    for link in soup.find_all('a', href=True):
                        href = link['href']
                        full_url = urljoin(current_url, href)
                        
                        # Only crawl same domain
                        if urlparse(full_url).netloc == urlparse(base_url).netloc:
                            self.discovered_endpoints.append({
                                "url": full_url,
                                "method": "GET",
                                "found_on": current_url,
                                "link_text": link.get_text(strip=True)[:100]
                            })
                            
                            # Recursively crawl
                            await self._crawl_recursive(session, base_url, full_url, 
                                                      depth + 1, max_depth, max_pages)
                    
                    # Extract forms
                    for form in soup.find_all('form'):
                        action = form.get('action', '')
                        method = form.get('method', 'GET').upper()
                        form_url = urljoin(current_url, action)
                        
                        # Extract form parameters
                        parameters = []
                        for input_tag in form.find_all(['input', 'textarea', 'select']):
                            param_name = input_tag.get('name')
                            if param_name:
                                parameters.append({
                                    "name": param_name,
                                    "type": input_tag.get('type', 'text'),
                                    "required": input_tag.has_attr('required')
                                })
                        
                        self.discovered_endpoints.append({
                            "url": form_url,
                            "method": method,
                            "found_on": current_url,
                            "type": "form",
                            "parameters": parameters
                        })
                
        except Exception as e:
            self.logger.debug(f"Failed to crawl {current_url}: {e}")


class BrowserAgent:
    """Browser automation agent for dynamic analysis"""
    
    def __init__(self):
        self.logger = get_logger("browser_agent")
        self.driver = None
    
    async def setup_browser(self, headless: bool = True, proxy_port: int = None) -> bool:
        """Setup browser instance"""
        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            
            chrome_options = Options()
            
            if headless:
                chrome_options.add_argument('--headless')
            
            chrome_options.add_argument('--no-sandbox')
            chrome_options.add_argument('--disable-dev-shm-usage')
            chrome_options.add_argument('--disable-gpu')
            chrome_options.add_argument('--window-size=1920,1080')
            
            if proxy_port:
                chrome_options.add_argument(f'--proxy-server=http://127.0.0.1:{proxy_port}')
            
            self.driver = webdriver.Chrome(options=chrome_options)
            self.driver.set_page_load_timeout(30)
            
            self.logger.info("Browser agent initialized successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to setup browser: {e}")
            return False
    
    async def navigate_and_analyze(self, url: str) -> Dict[str, Any]:
        """Navigate to URL and perform analysis"""
        try:
            if not self.driver:
                if not await self.setup_browser():
                    raise Exception("Failed to setup browser")
            
            # Navigate to URL
            self.driver.get(url)
            
            # Wait for page load
            await asyncio.sleep(3)
            
            # Extract page information
            page_info = {
                "title": self.driver.title,
                "current_url": self.driver.current_url,
                "page_source": self.driver.page_source[:10000],  # Limit size
                "cookies": [
                    {
                        "name": cookie["name"],
                        "value": cookie["value"],
                        "domain": cookie["domain"],
                        "path": cookie["path"],
                        "secure": cookie.get("secure", False),
                        "httpOnly": cookie.get("httpOnly", False)
                    }
                    for cookie in self.driver.get_cookies()
                ],
                "local_storage": self._get_local_storage(),
                "session_storage": self._get_session_storage()
            }
            
            # Security analysis
            security_analysis = await self._analyze_page_security(page_info)
            
            return {
                "success": True,
                "url": url,
                "page_info": page_info,
                "security_analysis": security_analysis
            }
            
        except Exception as e:
            self.logger.error(f"Browser analysis failed for {url}: {e}")
            return {
                "success": False,
                "error": str(e),
                "url": url
            }
    
    def _get_local_storage(self) -> Dict[str, str]:
        """Extract local storage data"""
        try:
            return self.driver.execute_script("""
                var storage = {};
                for (var i = 0; i < localStorage.length; i++) {
                    var key = localStorage.key(i);
                    storage[key] = localStorage.getItem(key);
                }
                return storage;
            """)
        except:
            return {}
    
    def _get_session_storage(self) -> Dict[str, str]:
        """Extract session storage data"""
        try:
            return self.driver.execute_script("""
                var storage = {};
                for (var i = 0; i < sessionStorage.length; i++) {
                    var key = sessionStorage.key(i);
                    storage[key] = sessionStorage.getItem(key);
                }
                return storage;
            """)
        except:
            return {}
    
    async def _analyze_page_security(self, page_info: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze page for security issues"""
        issues = []
        
        # Check for sensitive data in storage
        for storage_type, storage_data in [
            ("localStorage", page_info.get("local_storage", {})),
            ("sessionStorage", page_info.get("session_storage", {}))
        ]:
            for key, value in storage_data.items():
                if any(sensitive in key.lower() for sensitive in ["password", "token", "secret", "key"]):
                    issues.append({
                        "type": "sensitive_data_storage",
                        "severity": "high",
                        "description": f"Sensitive data found in {storage_type}: {key}",
                        "location": storage_type
                    })
        
        # Check cookies for security flags
        for cookie in page_info.get("cookies", []):
            if not cookie.get("secure") and page_info["current_url"].startswith("https://"):
                issues.append({
                    "type": "insecure_cookie",
                    "severity": "medium",
                    "description": f"Cookie '{cookie['name']}' missing Secure flag",
                    "cookie": cookie["name"]
                })
            
            if not cookie.get("httpOnly"):
                issues.append({
                    "type": "cookie_accessible_via_js",
                    "severity": "low",
                    "description": f"Cookie '{cookie['name']}' missing HttpOnly flag",
                    "cookie": cookie["name"]
                })
        
        return {
            "total_issues": len(issues),
            "issues": issues,
            "security_score": max(0, 100 - (len(issues) * 10))
        }
    
    def close_browser(self):
        """Close browser instance"""
        if self.driver:
            self.driver.quit()
            self.driver = None
            self.logger.info("Browser agent closed")


class WebExploitFramework:
    """Web application exploitation framework"""
    
    def __init__(self):
        self.logger = get_logger("web_exploit_framework")
    
    async def execute_exploit(self, exploit_type: str, target_url: str, 
                            payload: str, safe_mode: bool = True) -> Dict[str, Any]:
        """Execute web application exploit"""
        try:
            if safe_mode:
                # In safe mode, only simulate
                return {
                    "success": False,
                    "output": "Safe mode enabled - exploit simulation only",
                    "simulated": True,
                    "exploit_type": exploit_type
                }
            
            if exploit_type == "xss":
                return await self._test_xss(target_url, payload)
            elif exploit_type == "sqli":
                return await self._test_sqli(target_url, payload)
            elif exploit_type == "lfi":
                return await self._test_lfi(target_url, payload)
            else:
                return await self._generic_web_test(target_url, payload)
                
        except Exception as e:
            self.logger.error(f"Web exploit failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "exploit_type": exploit_type
            }
    
    async def _test_xss(self, url: str, payload: str) -> Dict[str, Any]:
        """Test for XSS vulnerability"""
        try:
            async with aiohttp.ClientSession() as session:
                # Test GET parameter injection
                test_url = f"{url}?test={payload}"
                
                async with session.get(test_url, timeout=30) as response:
                    content = await response.text()
                    
                    return {
                        "success": payload in content,
                        "response_code": response.status,
                        "response_body": content[:1000],
                        "payload_reflected": payload in content,
                        "method": "GET"
                    }
                    
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def _test_sqli(self, url: str, payload: str) -> Dict[str, Any]:
        """Test for SQL injection vulnerability"""
        try:
            async with aiohttp.ClientSession() as session:
                # Test GET parameter injection
                test_url = f"{url}?id={payload}"
                
                async with session.get(test_url, timeout=30) as response:
                    content = await response.text()
                    
                    # Look for SQL error indicators
                    sql_errors = [
                        "sql syntax error",
                        "mysql_fetch_array",
                        "ora-01756",
                        "microsoft ole db provider",
                        "postgresql query failed"
                    ]
                    
                    error_found = any(error in content.lower() for error in sql_errors)
                    
                    return {
                        "success": error_found,
                        "response_code": response.status,
                        "response_body": content[:1000],
                        "sql_error_detected": error_found,
                        "method": "GET"
                    }
                    
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def _test_lfi(self, url: str, payload: str) -> Dict[str, Any]:
        """Test for Local File Inclusion vulnerability"""
        try:
            async with aiohttp.ClientSession() as session:
                # Test file parameter injection
                test_url = f"{url}?file={payload}"
                
                async with session.get(test_url, timeout=30) as response:
                    content = await response.text()
                    
                    # Look for file inclusion indicators
                    file_indicators = [
                        "root:x:0:0:",  # /etc/passwd
                        "[boot loader]",  # Windows boot.ini
                        "<?php",  # PHP files
                        "#!/bin/"  # Shell scripts
                    ]
                    
                    file_disclosed = any(indicator in content for indicator in file_indicators)
                    
                    return {
                        "success": file_disclosed,
                        "response_code": response.status,
                        "response_body": content[:1000],
                        "file_disclosure_detected": file_disclosed,
                        "method": "GET"
                    }
                    
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def _generic_web_test(self, url: str, payload: str) -> Dict[str, Any]:
        """Generic web vulnerability test"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{url}?test={payload}", timeout=30) as response:
                    content = await response.text()
                    
                    return {
                        "success": True,
                        "response_code": response.status,
                        "response_body": content[:1000],
                        "headers": dict(response.headers),
                        "method": "GET"
                    }
                    
        except Exception as e:
            return {"success": False, "error": str(e)}