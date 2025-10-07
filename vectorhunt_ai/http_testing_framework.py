"""
HTTP Testing Framework for VectorHunt AI - Advanced HTTP testing framework as Burp Suite alternative.
Provides comprehensive web application testing capabilities with proxy, interception, and analysis features.
"""

import asyncio
import json
import time
import threading
from typing import Dict, List, Any, Optional, Callable, Set
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
from http.server import HTTPServer, BaseHTTPRequestHandler
import socketserver
import requests
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.common.exceptions import WebDriverException

from .utils.logging import get_logger


@dataclass
class HTTPRequest:
    """Represents an HTTP request"""
    method: str
    url: str
    headers: Dict[str, str]
    body: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "headers": self.headers,
            "body": self.body,
            "timestamp": self.timestamp
        }


@dataclass
class HTTPResponse:
    """Represents an HTTP response"""
    status_code: int
    headers: Dict[str, str]
    body: str
    timestamp: float = field(default_factory=time.time)
    request: Optional[HTTPRequest] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_code": self.status_code,
            "headers": self.headers,
            "body": self.body,
            "timestamp": self.timestamp,
            "request_url": self.request.url if self.request else None
        }


@dataclass
class InterceptRule:
    """Represents an interception rule"""
    name: str
    condition: Callable[[HTTPRequest], bool]
    action: Callable[[HTTPRequest], HTTPRequest]
    enabled: bool = True


class HTTPTestingFramework:
    """Advanced HTTP testing framework as Burp Suite alternative"""

    def __init__(self):
        self.logger = get_logger("http_testing_framework")
        self.intercept_rules: List[InterceptRule] = []
        self.request_history: List[HTTPRequest] = []
        self.response_history: List[HTTPResponse] = []
        self.scope: Set[str] = set()
        self.proxy_port: int = 8080
        self.proxy_server = None
        self.intercept_enabled: bool = False
        self.match_replace_rules: List[Dict[str, Any]] = []

    def setup_proxy(self, proxy_port: int = 8080) -> Dict[str, Any]:
        """Setup HTTP proxy server for interception"""
        try:
            self.proxy_port = proxy_port

            # Start proxy server in background thread
            def start_proxy():
                try:
                    with socketserver.TCPServer(("", proxy_port), ProxyHTTPRequestHandler) as httpd:
                        self.logger.info(f"HTTP Proxy server started on port {proxy_port}")
                        httpd.serve_forever()
                except Exception as e:
                    self.logger.error(f"Proxy server error: {e}")

            proxy_thread = threading.Thread(target=start_proxy, daemon=True)
            proxy_thread.start()

            self.logger.info(f"✅ HTTP Testing Framework proxy initialized on port {proxy_port}")
            return {
                "success": True,
                "proxy_port": proxy_port,
                "message": f"Proxy server started on localhost:{proxy_port}"
            }

        except Exception as e:
            self.logger.error(f"❌ Failed to setup proxy: {e}")
            return {
                "success": False,
                "error": str(e)
            }

    def intercept_request(self, url: str, method: str = 'GET', data: dict = None,
                         headers: dict = None) -> Dict[str, Any]:
        """Intercept and analyze HTTP requests"""
        try:
            # Create HTTPRequest object
            request = HTTPRequest(
                method=method.upper(),
                url=url,
                headers=headers or {},
                body=json.dumps(data) if data else ""
            )

            # Check if URL is in scope
            if not self._in_scope(url):
                return {
                    "success": False,
                    "error": "URL not in scope",
                    "url": url
                }

            # Apply interception rules
            if self.intercept_enabled:
                request = self._apply_intercept_rules(request)

            # Apply match and replace rules
            request = self._apply_match_replace(request)

            # Add to history
            self.request_history.append(request)

            # Send the request
            response = self._send_request(request)

            # Add response to history
            self.response_history.append(response)

            # Analyze response for vulnerabilities
            analysis = self._analyze_response_for_vulns(url, response)

            return {
                "success": True,
                "request": request.to_dict(),
                "response": response.to_dict(),
                "vulnerability_analysis": analysis,
                "intercepted": self.intercept_enabled
            }

        except Exception as e:
            self.logger.error(f"Request interception failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }

    def _in_scope(self, url: str) -> bool:
        """Check if URL is in scope"""
        if not self.scope:
            return True  # If no scope defined, allow all

        try:
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"

            # Check if base URL or any scope item matches
            for scope_item in self.scope:
                if scope_item in url or scope_item in base_url:
                    return True

            return False

        except:
            return False

    def _apply_intercept_rules(self, request: HTTPRequest) -> HTTPRequest:
        """Apply interception rules to request"""
        modified_request = request

        for rule in self.intercept_rules:
            if rule.enabled and rule.condition(request):
                try:
                    modified_request = rule.action(modified_request)
                    self.logger.debug(f"Applied intercept rule: {rule.name}")
                except Exception as e:
                    self.logger.error(f"Error applying intercept rule {rule.name}: {e}")

        return modified_request

    def _apply_match_replace(self, request: HTTPRequest) -> HTTPRequest:
        """Apply match and replace rules"""
        modified_request = request

        for rule in self.match_replace_rules:
            try:
                where = rule.get('where', 'url').lower()
                match = rule.get('match', '')
                replace = rule.get('replace', '')

                if where == 'url' and match in request.url:
                    modified_request.url = request.url.replace(match, replace)
                elif where == 'header':
                    header_name = rule.get('header_name', '')
                    if header_name in request.headers and match in request.headers[header_name]:
                        modified_request.headers[header_name] = request.headers[header_name].replace(match, replace)
                elif where == 'body' and match in request.body:
                    modified_request.body = request.body.replace(match, replace)

            except Exception as e:
                self.logger.error(f"Error applying match/replace rule: {e}")

        return modified_request

    def _send_request(self, request: HTTPRequest) -> HTTPResponse:
        """Send HTTP request and return response"""
        try:
            # Use requests library to send the request
            response = requests.request(
                method=request.method,
                url=request.url,
                headers=request.headers,
                data=request.body if request.body else None,
                timeout=30,
                verify=False,  # For testing purposes
                allow_redirects=True
            )

            return HTTPResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                body=response.text,
                request=request
            )

        except Exception as e:
            # Return error response
            return HTTPResponse(
                status_code=0,
                headers={},
                body=f"Request failed: {str(e)}",
                request=request
            )

    def send_custom_request(self, request_spec: dict) -> dict:
        """Send a custom request with full specification"""
        try:
            method = request_spec.get('method', 'GET')
            url = request_spec.get('url', '')
            headers = request_spec.get('headers', {})
            body = request_spec.get('body', '')

            request = HTTPRequest(
                method=method,
                url=url,
                headers=headers,
                body=body
            )

            response = self._send_request(request)

            # Add to history
            self.request_history.append(request)
            self.response_history.append(response)

            return {
                "success": True,
                "request": request.to_dict(),
                "response": response.to_dict()
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    def intruder_sniper(self, url: str, method: str = 'GET', location: str = 'query',
                       payloads: List[str] = None) -> Dict[str, Any]:
        """Perform sniper-style parameter fuzzing"""
        try:
            payloads = payloads or ["'", '"', '<script>', '../../../', 'OR 1=1', '<img src=x onerror=alert(1)>']

            results = []

            # Parse URL to identify injection points
            parsed = urlparse(url)
            query_params = parse_qs(parsed.query)

            for param_name in query_params.keys():
                for payload in payloads:
                    # Create modified URL with payload
                    modified_params = query_params.copy()
                    modified_params[param_name] = [payload]

                    modified_query = urlencode(modified_params, doseq=True)
                    modified_url = parsed._replace(query=modified_query).geturl()

                    # Send request
                    request = HTTPRequest(method=method, url=modified_url, headers={})
                    response = self._send_request(request)

                    # Analyze response
                    analysis = self._analyze_response_for_vulns(modified_url, response)

                    results.append({
                        "parameter": param_name,
                        "payload": payload,
                        "url": modified_url,
                        "response_code": response.status_code,
                        "response_length": len(response.body),
                        "vulnerabilities": analysis
                    })

            return {
                "success": True,
                "attack_type": "sniper",
                "target_url": url,
                "total_tests": len(results),
                "results": results
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    def _analyze_response_for_vulns(self, url: str, response: HTTPResponse) -> List[Dict[str, Any]]:
        """Analyze HTTP response for potential vulnerabilities"""
        vulnerabilities = []

        # Check for SQL injection indicators
        if response.status_code == 500 and any(error in response.body.lower() for error in
                                               ['sql', 'mysql', 'postgresql', 'oracle', 'syntax error']):
            vulnerabilities.append({
                "type": "sql_injection",
                "severity": "high",
                "description": "Potential SQL injection vulnerability detected",
                "evidence": "Database error in response"
            })

        # Check for XSS indicators
        if '<script>' in response.body and 'onerror' in response.body:
            vulnerabilities.append({
                "type": "xss",
                "severity": "high",
                "description": "Potential XSS vulnerability detected",
                "evidence": "Script tag with event handler in response"
            })

        # Check for directory traversal
        if '../../../' in url and response.status_code in [200, 403]:
            vulnerabilities.append({
                "type": "directory_traversal",
                "severity": "medium",
                "description": "Potential directory traversal vulnerability",
                "evidence": "Traversal sequences in URL accepted"
            })

        # Check for insecure headers
        missing_headers = []
        if 'X-Frame-Options' not in response.headers:
            missing_headers.append('X-Frame-Options')
        if 'X-Content-Type-Options' not in response.headers:
            missing_headers.append('X-Content-Type-Options')
        if 'Content-Security-Policy' not in response.headers:
            missing_headers.append('Content-Security-Policy')

        if missing_headers:
            vulnerabilities.append({
                "type": "missing_security_headers",
                "severity": "medium",
                "description": f"Missing security headers: {', '.join(missing_headers)}",
                "evidence": f"Headers not present: {missing_headers}"
            })

        # Check for information disclosure
        if response.status_code == 200:
            # Check for version disclosure
            version_indicators = ['version', 'ver', 'v1', 'v2', 'v3']
            if any(indicator in response.body.lower() for indicator in version_indicators):
                vulnerabilities.append({
                    "type": "information_disclosure",
                    "severity": "low",
                    "description": "Potential information disclosure in response",
                    "evidence": "Version information detected"
                })

        return vulnerabilities

    def spider_website(self, base_url: str, max_depth: int = 3, max_pages: int = 100) -> Dict[str, Any]:
        """Spider website to discover endpoints and forms"""
        try:
            discovered_urls = set()
            forms = []
            visited = set()
            to_visit = [(base_url, 0)]  # (url, depth)

            while to_visit and len(visited) < max_pages:
                current_url, depth = to_visit.pop(0)

                if current_url in visited or depth > max_depth:
                    continue

                visited.add(current_url)

                try:
                    # Send request
                    request = HTTPRequest(method='GET', url=current_url, headers={})
                    response = self._send_request(request)

                    if response.status_code == 200:
                        # Extract URLs from response
                        new_urls = self._extract_urls_from_html(response.body, current_url)

                        # Add new URLs to visit queue
                        for new_url in new_urls:
                            if new_url not in visited and len(to_visit) < max_pages:
                                to_visit.append((new_url, depth + 1))
                                discovered_urls.add(new_url)

                        # Extract forms
                        page_forms = self._extract_forms_from_html(response.body, current_url)
                        forms.extend(page_forms)

                except Exception as e:
                    self.logger.debug(f"Error spidering {current_url}: {e}")
                    continue

            return {
                "success": True,
                "base_url": base_url,
                "total_urls_discovered": len(discovered_urls),
                "total_forms_found": len(forms),
                "max_depth": max_depth,
                "urls": list(discovered_urls),
                "forms": forms,
                "spider_stats": {
                    "pages_visited": len(visited),
                    "pages_queued": len(to_visit)
                }
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }

    def _extract_urls_from_html(self, html: str, base_url: str) -> List[str]:
        """Extract URLs from HTML content"""
        urls = []
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, 'html.parser')

            # Extract from <a> tags
            for link in soup.find_all('a', href=True):
                url = urljoin(base_url, link['href'])
                if url.startswith(('http://', 'https://')):
                    urls.append(url)

            # Extract from <form> actions
            for form in soup.find_all('form', action=True):
                url = urljoin(base_url, form['action'])
                if url.startswith(('http://', 'https://')):
                    urls.append(url)

        except ImportError:
            # Fallback without BeautifulSoup
            import re
            url_pattern = r'href=["\']([^"\']+)["\']'
            matches = re.findall(url_pattern, html, re.IGNORECASE)
            for match in matches:
                url = urljoin(base_url, match)
                if url.startswith(('http://', 'https://')):
                    urls.append(url)

        return list(set(urls))  # Remove duplicates

    def _extract_forms_from_html(self, html: str, page_url: str) -> List[Dict[str, Any]]:
        """Extract forms from HTML content"""
        forms = []
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, 'html.parser')

            for form in soup.find_all('form'):
                form_data = {
                    "action": urljoin(page_url, form.get('action', '')),
                    "method": form.get('method', 'GET').upper(),
                    "inputs": []
                }

                # Extract input fields
                for input_tag in form.find_all(['input', 'textarea', 'select']):
                    input_data = {
                        "name": input_tag.get('name', ''),
                        "type": input_tag.get('type', 'text'),
                        "value": input_tag.get('value', '')
                    }
                    form_data["inputs"].append(input_data)

                forms.append(form_data)

        except ImportError:
            # Fallback without BeautifulSoup
            pass

        return forms

    def add_intercept_rule(self, name: str, condition: Callable[[HTTPRequest], bool],
                          action: Callable[[HTTPRequest], HTTPRequest]) -> None:
        """Add an interception rule"""
        rule = InterceptRule(name=name, condition=condition, action=action)
        self.intercept_rules.append(rule)
        self.logger.info(f"Added intercept rule: {name}")

    def add_match_replace_rule(self, where: str, match: str, replace: str,
                              header_name: str = "") -> None:
        """Add a match and replace rule"""
        rule = {
            "where": where,
            "match": match,
            "replace": replace,
            "header_name": header_name
        }
        self.match_replace_rules.append(rule)
        self.logger.info(f"Added match/replace rule: {where} {match} -> {replace}")

    def set_scope(self, scope_urls: List[str]) -> None:
        """Set the testing scope"""
        self.scope = set(scope_urls)
        self.logger.info(f"Set testing scope to: {scope_urls}")

    def enable_interception(self, enabled: bool = True) -> None:
        """Enable or disable request interception"""
        self.intercept_enabled = enabled
        self.logger.info(f"Request interception {'enabled' if enabled else 'disabled'}")

    def get_request_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent request history"""
        return [req.to_dict() for req in self.request_history[-limit:]]

    def get_response_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent response history"""
        return [resp.to_dict() for resp in self.response_history[-limit:]]

    def clear_history(self) -> None:
        """Clear request and response history"""
        self.request_history.clear()
        self.response_history.clear()
        self.logger.info("Cleared HTTP testing history")


class ProxyHTTPRequestHandler(BaseHTTPRequestHandler):
    """Simple HTTP proxy request handler"""

    def do_GET(self):
        self._handle_request('GET')

    def do_POST(self):
        self._handle_request('POST')

    def do_PUT(self):
        self._handle_request('PUT')

    def do_DELETE(self):
        self._handle_request('DELETE')

    def _handle_request(self, method):
        """Handle HTTP request by forwarding to target"""
        try:
            # Parse the request
            if '://' in self.path:
                # Full URL
                target_url = self.path
            else:
                # Relative path - reconstruct full URL
                target_url = f"http://{self.headers.get('Host', 'localhost')}{self.path}"

            # Read request body for POST/PUT
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length) if content_length > 0 else b''

            # Forward the request
            headers = dict(self.headers)
            # Remove hop-by-hop headers
            hop_by_hop = ['connection', 'keep-alive', 'proxy-authenticate',
                         'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade']
            for header in hop_by_hop:
                headers.pop(header, None)

            response = requests.request(
                method=method,
                url=target_url,
                headers=headers,
                data=body,
                timeout=30,
                verify=False
            )

            # Send response back to client
            self.send_response(response.status_code)
            for header, value in response.headers.items():
                if header.lower() not in ['transfer-encoding']:
                    self.send_header(header, value)
            self.end_headers()
            self.wfile.write(response.content)

        except Exception as e:
            self.send_error(500, f"Proxy error: {str(e)}")

    def log_message(self, format, *args):
        # Suppress default logging
        pass


# Global HTTP testing framework instance
http_testing_framework = HTTPTestingFramework()