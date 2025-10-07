"""
Browser Agent for VectorHunt AI - AI-powered browser agent for web application testing and inspection.
Provides automated browser interactions, security testing, and vulnerability detection.
"""

import time
import json
import base64
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import TimeoutException, WebDriverException

from .utils.logging import get_logger
from .advanced_cache import advanced_cache


@dataclass
class BrowserSession:
    """Represents a browser session with metadata"""
    session_id: str
    url: str
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    actions_performed: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=dict)
    screenshots: List[str] = field(default_factory=list)  # Base64 encoded
    network_logs: List[Dict[str, Any]] = field(default_factory=list)
    console_errors: List[str] = field(default_factory=list)
    security_issues: List[Dict[str, Any]] = field(default_factory=list)

    def duration(self) -> float:
        """Get session duration in seconds"""
        end = self.end_time or datetime.now()
        return (end - self.start_time).total_seconds()


@dataclass
class SecurityFinding:
    """Represents a security finding from browser analysis"""
    finding_type: str
    severity: str
    description: str
    url: str
    element_info: Optional[Dict[str, Any]] = None
    evidence: Optional[str] = None
    recommendation: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)


class BrowserAgent:
    """AI-powered browser agent for web application testing and inspection"""

    def __init__(self):
        self.logger = get_logger("browser_agent")
        self.driver: Optional[webdriver.Chrome] = None
        self.active_session: Optional[BrowserSession] = None
        self.session_history: List[BrowserSession] = []
        self.security_checks = self._initialize_security_checks()

    def _initialize_security_checks(self) -> Dict[str, Dict[str, Any]]:
        """Initialize security checks for browser analysis"""
        return {
            "mixed_content": {
                "description": "Check for mixed content (HTTP resources on HTTPS pages)",
                "severity": "medium",
                "check_function": self._check_mixed_content
            },
            "insecure_forms": {
                "description": "Check for forms submitted over HTTP",
                "severity": "high",
                "check_function": self._check_insecure_forms
            },
            "missing_security_headers": {
                "description": "Check for missing security headers",
                "severity": "medium",
                "check_function": self._check_security_headers
            },
            "exposed_sensitive_data": {
                "description": "Check for exposed sensitive data in DOM",
                "severity": "high",
                "check_function": self._check_exposed_sensitive_data
            },
            "vulnerable_libraries": {
                "description": "Check for vulnerable JavaScript libraries",
                "severity": "medium",
                "check_function": self._check_vulnerable_libraries
            },
            "weak_cookies": {
                "description": "Check for weak cookie configurations",
                "severity": "medium",
                "check_function": self._check_weak_cookies
            },
            "clickjacking_vulnerability": {
                "description": "Check for clickjacking vulnerabilities",
                "severity": "medium",
                "check_function": self._check_clickjacking
            },
            "xss_vectors": {
                "description": "Check for potential XSS vectors",
                "severity": "high",
                "check_function": self._check_xss_vectors
            }
        }

    def setup_browser(self, headless: bool = True, proxy_port: Optional[int] = None) -> bool:
        """Setup Chrome browser with security testing options"""
        try:
            chrome_options = Options()

            if headless:
                chrome_options.add_argument("--headless")

            # Security testing options
            chrome_options.add_argument("--disable-web-security")
            chrome_options.add_argument("--disable-features=VizDisplayCompositor")
            chrome_options.add_argument("--no-sandbox")
            chrome_options.add_argument("--disable-dev-shm-usage")
            chrome_options.add_argument("--ignore-certificate-errors")
            chrome_options.add_argument("--ignore-ssl-errors")
            chrome_options.add_argument("--allow-running-insecure-content")

            # Performance options
            chrome_options.add_argument("--disable-extensions")
            chrome_options.add_argument("--disable-plugins")
            chrome_options.add_argument("--disable-images")  # Speed up loading
            chrome_options.add_argument("--disable-javascript")  # Can be enabled per test

            # Logging options
            chrome_options.add_experimental_option("useAutomationExtension", False)
            chrome_options.add_experimental_option("excludeSwitches", ["enable-automation"])

            # Network logging
            chrome_options.set_capability("goog:loggingPrefs", {"performance": "ALL"})

            if proxy_port:
                chrome_options.add_argument(f"--proxy-server=http://localhost:{proxy_port}")

            self.driver = webdriver.Chrome(options=chrome_options)
            self.driver.execute_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")

            self.logger.info("Browser setup completed successfully")
            return True

        except Exception as e:
            self.logger.error(f"Browser setup failed: {e}")
            return False

    def start_session(self, url: str) -> str:
        """Start a new browser session"""
        session_id = f"session_{int(time.time())}_{hash(url) % 10000}"

        self.active_session = BrowserSession(
            session_id=session_id,
            url=url
        )

        self.logger.info(f"Started browser session {session_id} for {url}")
        return session_id

    def navigate_and_inspect(self, url: str, wait_time: int = 5,
                           enable_javascript: bool = True) -> Dict[str, Any]:
        """Navigate to URL and perform comprehensive inspection"""
        try:
            if not self.driver:
                return {"error": "Browser not initialized"}

            # Start session if not already started
            if not self.active_session:
                self.start_session(url)

            # Enable/disable JavaScript
            if enable_javascript:
                self.driver.execute_script("console.log('JavaScript enabled for security testing')")
            else:
                # Note: Can't disable JS after page load, this would be set in options
                pass

            # Navigate to URL
            self.logger.info(f"Navigating to {url}")
            self.driver.get(url)

            # Wait for page to load
            WebDriverWait(self.driver, wait_time).until(
                lambda driver: driver.execute_script("return document.readyState") == "complete"
            )

            # Perform comprehensive inspection
            inspection_results = self._perform_comprehensive_inspection()

            # Record action
            self._record_action("navigate_and_inspect", {"url": url, "results": inspection_results})

            return inspection_results

        except Exception as e:
            self.logger.error(f"Navigation and inspection failed: {e}")
            return {"error": str(e)}

    def _perform_comprehensive_inspection(self) -> Dict[str, Any]:
        """Perform comprehensive security inspection"""
        results = {
            "url": self.driver.current_url,
            "title": self.driver.title,
            "security_findings": [],
            "page_info": {},
            "forms": [],
            "links": [],
            "scripts": [],
            "cookies": [],
            "local_storage": {},
            "session_storage": {},
            "network_requests": []
        }

        try:
            # Get page information
            results["page_info"] = self._get_page_info()

            # Analyze security
            results["security_findings"] = self._analyze_page_security()

            # Extract forms
            results["forms"] = self._extract_forms()

            # Extract links
            results["links"] = self._extract_links()

            # Extract scripts
            results["scripts"] = self._extract_scripts()

            # Get cookies
            results["cookies"] = self._get_cookies()

            # Get storage data
            results["local_storage"] = self._get_local_storage()
            results["session_storage"] = self._get_session_storage()

            # Get network logs
            results["network_requests"] = self._get_network_logs()

            # Take screenshot
            screenshot = self._take_screenshot()
            if screenshot:
                results["screenshot"] = screenshot

        except Exception as e:
            self.logger.error(f"Comprehensive inspection failed: {e}")
            results["error"] = str(e)

        return results

    def _get_page_info(self) -> Dict[str, Any]:
        """Get basic page information"""
        try:
            return {
                "url": self.driver.current_url,
                "title": self.driver.title,
                "domain": self.driver.current_url.split('/')[2] if '/' in self.driver.current_url else "",
                "protocol": self.driver.current_url.split(':')[0],
                "user_agent": self.driver.execute_script("return navigator.userAgent"),
                "viewport": self.driver.execute_script("return {width: window.innerWidth, height: window.innerHeight}"),
                "document_ready_state": self.driver.execute_script("return document.readyState"),
                "content_type": self.driver.execute_script("return document.contentType"),
                "character_set": self.driver.execute_script("return document.characterSet")
            }
        except Exception as e:
            return {"error": str(e)}

    def _analyze_page_security(self) -> List[Dict[str, Any]]:
        """Analyze page for security issues"""
        findings = []

        for check_name, check_config in self.security_checks.items():
            try:
                check_function = check_config["check_function"]
                result = check_function()

                if result:
                    finding = {
                        "type": check_name,
                        "severity": check_config["severity"],
                        "description": check_config["description"],
                        "details": result,
                        "timestamp": datetime.now().isoformat()
                    }
                    findings.append(finding)

                    # Record in session
                    if self.active_session:
                        self.active_session.security_issues.append(finding)

            except Exception as e:
                self.logger.debug(f"Security check {check_name} failed: {e}")

        return findings

    def _check_mixed_content(self) -> Optional[Dict[str, Any]]:
        """Check for mixed content issues"""
        try:
            # Get all resource URLs
            resources = self.driver.execute_script("""
                var resources = [];
                var elements = document.querySelectorAll('img, script, link, iframe, source');

                elements.forEach(function(el) {
                    var url = el.src || el.href;
                    if (url && url.startsWith('http:')) {
                        resources.push({
                            url: url,
                            tag: el.tagName.toLowerCase(),
                            type: el.type || 'unknown'
                        });
                    }
                });

                return resources;
            """)

            if resources:
                return {
                    "issue": "Mixed content detected",
                    "resources": resources,
                    "count": len(resources)
                }

        except Exception as e:
            self.logger.debug(f"Mixed content check failed: {e}")

        return None

    def _check_insecure_forms(self) -> Optional[Dict[str, Any]]:
        """Check for forms submitted over HTTP"""
        try:
            forms = self.driver.find_elements(By.TAG_NAME, "form")

            insecure_forms = []
            for form in forms:
                action = form.get_attribute("action") or self.driver.current_url
                if action.startswith("http://"):
                    insecure_forms.append({
                        "action": action,
                        "method": form.get_attribute("method") or "GET"
                    })

            if insecure_forms:
                return {
                    "issue": "Insecure form submissions detected",
                    "forms": insecure_forms,
                    "count": len(insecure_forms)
                }

        except Exception as e:
            self.logger.debug(f"Insecure forms check failed: {e}")

        return None

    def _check_security_headers(self) -> Optional[Dict[str, Any]]:
        """Check for missing security headers"""
        try:
            # Get response headers from performance logs
            logs = self.driver.get_log("performance")

            headers = {}
            for log in logs:
                try:
                    message = json.loads(log["message"])["message"]
                    if message["method"] == "Network.responseReceived":
                        response = message["params"]["response"]
                        if "headers" in response:
                            headers.update(response["headers"])
                except:
                    continue

            missing_headers = []
            important_headers = [
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Strict-Transport-Security",
                "X-XSS-Protection"
            ]

            for header in important_headers:
                if header not in headers:
                    missing_headers.append(header)

            if missing_headers:
                return {
                    "issue": "Missing security headers",
                    "missing_headers": missing_headers,
                    "present_headers": list(headers.keys())
                }

        except Exception as e:
            self.logger.debug(f"Security headers check failed: {e}")

        return None

    def _check_exposed_sensitive_data(self) -> Optional[Dict[str, Any]]:
        """Check for exposed sensitive data in DOM"""
        try:
            sensitive_patterns = [
                r'\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b',  # Credit cards
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # Emails
                r'\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b',  # Phone numbers
                r'\b(?:\d{4}[\s\-]){3}\d{4}\b',  # SSN-like
                r'password|passwd|pwd',  # Password hints
                r'api[_-]?key|apikey',  # API keys
                r'token|bearer|jwt',  # Tokens
            ]

            page_text = self.driver.find_element(By.TAG_NAME, "body").text

            exposed_data = []
            for pattern in sensitive_patterns:
                matches = re.findall(pattern, page_text, re.IGNORECASE)
                if matches:
                    exposed_data.extend(matches[:5])  # Limit matches

            if exposed_data:
                return {
                    "issue": "Potentially sensitive data exposed in DOM",
                    "exposed_items": list(set(exposed_data))[:10],  # Unique items, limit to 10
                    "patterns_matched": len(exposed_data)
                }

        except Exception as e:
            self.logger.debug(f"Sensitive data check failed: {e}")

        return None

    def _check_vulnerable_libraries(self) -> Optional[Dict[str, Any]]:
        """Check for vulnerable JavaScript libraries"""
        try:
            scripts = self.driver.find_elements(By.TAG_NAME, "script")

            vulnerable_libs = []
            known_vulnerable = {
                "jquery": ["1.6.0", "1.7.0", "1.8.0", "1.9.0"],
                "bootstrap": ["3.3.0", "3.4.0"],
                "angular": ["1.0.0", "1.1.0", "1.2.0"]
            }

            for script in scripts:
                src = script.get_attribute("src")
                if src:
                    for lib, versions in known_vulnerable.items():
                        if lib in src.lower():
                            vulnerable_libs.append({
                                "library": lib,
                                "url": src,
                                "potentially_vulnerable": True
                            })

            if vulnerable_libs:
                return {
                    "issue": "Potentially vulnerable JavaScript libraries detected",
                    "libraries": vulnerable_libs
                }

        except Exception as e:
            self.logger.debug(f"Vulnerable libraries check failed: {e}")

        return None

    def _check_weak_cookies(self) -> Optional[Dict[str, Any]]:
        """Check for weak cookie configurations"""
        try:
            cookies = self.driver.get_cookies()

            weak_cookies = []
            for cookie in cookies:
                issues = []

                if not cookie.get("secure", False):
                    issues.append("not_secure")
                if not cookie.get("httpOnly", False):
                    issues.append("not_httpOnly")
                if cookie.get("sameSite", "").lower() not in ["strict", "lax"]:
                    issues.append("weak_sameSite")

                if issues:
                    weak_cookies.append({
                        "name": cookie.get("name"),
                        "domain": cookie.get("domain"),
                        "issues": issues
                    })

            if weak_cookies:
                return {
                    "issue": "Weak cookie configurations detected",
                    "cookies": weak_cookies,
                    "count": len(weak_cookies)
                }

        except Exception as e:
            self.logger.debug(f"Weak cookies check failed: {e}")

        return None

    def _check_clickjacking(self) -> Optional[Dict[str, Any]]:
        """Check for clickjacking vulnerabilities"""
        try:
            # Check for X-Frame-Options header
            logs = self.driver.get_log("performance")

            x_frame_options = None
            for log in logs:
                try:
                    message = json.loads(log["message"])["message"]
                    if message["method"] == "Network.responseReceived":
                        response = message["params"]["response"]
                        headers = response.get("headers", {})
                        if "X-Frame-Options" in headers:
                            x_frame_options = headers["X-Frame-Options"]
                            break
                except:
                    continue

            if not x_frame_options or x_frame_options.upper() not in ["DENY", "SAMEORIGIN"]:
                return {
                    "issue": "Potential clickjacking vulnerability",
                    "x_frame_options": x_frame_options or "Not set",
                    "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN"
                }

        except Exception as e:
            self.logger.debug(f"Clickjacking check failed: {e}")

        return None

    def _check_xss_vectors(self) -> Optional[Dict[str, Any]]:
        """Check for potential XSS vectors"""
        try:
            # Look for user input reflection
            inputs = self.driver.find_elements(By.TAG_NAME, "input")
            textareas = self.driver.find_elements(By.TAG_NAME, "textarea")

            potential_vectors = []

            for element in inputs + textareas:
                element_type = element.tag_name
                name = element.get_attribute("name")
                value = element.get_attribute("value") or ""

                # Check if input appears in page content
                page_source = self.driver.page_source
                if name and name in page_source:
                    potential_vectors.append({
                        "type": element_type,
                        "name": name,
                        "value": value[:50]  # Truncate long values
                    })

            if potential_vectors:
                return {
                    "issue": "Potential XSS vectors detected",
                    "vectors": potential_vectors,
                    "count": len(potential_vectors)
                }

        except Exception as e:
            self.logger.debug(f"XSS vectors check failed: {e}")

        return None

    def _extract_forms(self) -> List[Dict[str, Any]]:
        """Extract all forms from the page"""
        try:
            forms = self.driver.find_elements(By.TAG_NAME, "form")

            form_data = []
            for form in forms:
                inputs = form.find_elements(By.TAG_NAME, "input")
                textareas = form.find_elements(By.TAG_NAME, "textarea")
                selects = form.find_elements(By.TAG_NAME, "select")

                form_info = {
                    "action": form.get_attribute("action"),
                    "method": form.get_attribute("method") or "GET",
                    "inputs": []
                }

                for element in inputs + textareas + selects:
                    element_info = {
                        "type": element.tag_name,
                        "name": element.get_attribute("name"),
                        "input_type": element.get_attribute("type") if element.tag_name == "input" else None,
                        "value": element.get_attribute("value")
                    }
                    form_info["inputs"].append(element_info)

                form_data.append(form_info)

            return form_data

        except Exception as e:
            self.logger.error(f"Form extraction failed: {e}")
            return []

    def _extract_links(self) -> List[Dict[str, Any]]:
        """Extract all links from the page"""
        try:
            links = self.driver.find_elements(By.TAG_NAME, "a")

            link_data = []
            for link in links:
                href = link.get_attribute("href")
                if href:
                    link_data.append({
                        "url": href,
                        "text": link.text,
                        "title": link.get_attribute("title")
                    })

            return link_data

        except Exception as e:
            self.logger.error(f"Link extraction failed: {e}")
            return []

    def _extract_scripts(self) -> List[Dict[str, Any]]:
        """Extract script sources and inline scripts"""
        try:
            scripts = self.driver.find_elements(By.TAG_NAME, "script")

            script_data = []
            for script in scripts:
                src = script.get_attribute("src")
                if src:
                    script_data.append({
                        "type": "external",
                        "src": src,
                        "integrity": script.get_attribute("integrity"),
                        "crossorigin": script.get_attribute("crossorigin")
                    })
                else:
                    content = script.get_attribute("innerHTML")
                    if content and len(content.strip()) > 0:
                        script_data.append({
                            "type": "inline",
                            "content_length": len(content),
                            "content_preview": content[:100] + "..." if len(content) > 100 else content
                        })

            return script_data

        except Exception as e:
            self.logger.error(f"Script extraction failed: {e}")
            return []

    def _get_cookies(self) -> List[Dict[str, Any]]:
        """Get all cookies"""
        try:
            cookies = self.driver.get_cookies()
            return cookies
        except Exception as e:
            self.logger.error(f"Cookie retrieval failed: {e}")
            return []

    def _get_local_storage(self) -> Dict[str, Any]:
        """Extract local storage data"""
        try:
            local_storage = self.driver.execute_script("""
                var items = {};
                for (var i = 0; i < localStorage.length; i++) {
                    var key = localStorage.key(i);
                    items[key] = localStorage.getItem(key);
                }
                return items;
            """)
            return local_storage or {}
        except Exception as e:
            self.logger.error(f"Local storage extraction failed: {e}")
            return {}

    def _get_session_storage(self) -> Dict[str, Any]:
        """Extract session storage data"""
        try:
            session_storage = self.driver.execute_script("""
                var items = {};
                for (var i = 0; i < sessionStorage.length; i++) {
                    var key = sessionStorage.key(i);
                    items[key] = sessionStorage.getItem(key);
                }
                return items;
            """)
            return session_storage or {}
        except Exception as e:
            self.logger.error(f"Session storage extraction failed: {e}")
            return {}

    def _get_network_logs(self) -> List[Dict[str, Any]]:
        """Get network request logs"""
        try:
            logs = self.driver.get_log("performance")

            network_requests = []
            for log in logs:
                try:
                    message = json.loads(log["message"])["message"]
                    if message["method"] == "Network.requestWillBeSent":
                        request = message["params"]["request"]
                        network_requests.append({
                            "url": request.get("url"),
                            "method": request.get("method"),
                            "headers": request.get("headers", {}),
                            "timestamp": message.get("timestamp")
                        })
                except:
                    continue

            return network_requests

        except Exception as e:
            self.logger.error(f"Network log retrieval failed: {e}")
            return []

    def _take_screenshot(self) -> Optional[str]:
        """Take a screenshot and return as base64"""
        try:
            screenshot = self.driver.get_screenshot_as_base64()
            if self.active_session:
                self.active_session.screenshots.append(screenshot)
            return screenshot
        except Exception as e:
            self.logger.error(f"Screenshot failed: {e}")
            return None

    def run_active_tests(self, page_info: Dict[str, Any], payload: str = '<hexstrikeXSSTest123>') -> Dict[str, Any]:
        """Run active tests on the page"""
        results = {
            "tests_run": [],
            "vulnerabilities_found": [],
            "test_results": {}
        }

        try:
            # Test for XSS in forms
            form_xss_results = self._test_forms_for_xss(payload)
            results["tests_run"].append("form_xss_injection")
            results["test_results"]["form_xss_injection"] = form_xss_results

            if form_xss_results.get("vulnerable", False):
                results["vulnerabilities_found"].append({
                    "type": "XSS",
                    "severity": "high",
                    "description": "XSS vulnerability found in form input",
                    "details": form_xss_results
                })

            # Test for SQL injection patterns
            sqli_results = self._test_for_sqli_indicators()
            results["tests_run"].append("sqli_indicators")
            results["test_results"]["sqli_indicators"] = sqli_results

            if sqli_results.get("indicators_found", False):
                results["vulnerabilities_found"].append({
                    "type": "SQL_Injection",
                    "severity": "medium",
                    "description": "SQL injection indicators detected",
                    "details": sqli_results
                })

        except Exception as e:
            self.logger.error(f"Active testing failed: {e}")
            results["error"] = str(e)

        return results

    def _test_forms_for_xss(self, payload: str) -> Dict[str, Any]:
        """Test forms for XSS vulnerabilities"""
        try:
            forms = self.driver.find_elements(By.TAG_NAME, "form")
            vulnerable_forms = []

            for i, form in enumerate(forms):
                inputs = form.find_elements(By.TAG_NAME, "input")
                textareas = form.find_elements(By.TAG_NAME, "textarea")

                for input_element in inputs + textareas:
                    input_type = input_element.get_attribute("type")
                    if input_type in ["text", "search", "url", "email"] or input_element.tag_name == "textarea":
                        # Try to inject payload
                        original_value = input_element.get_attribute("value") or ""
                        input_element.clear()
                        input_element.send_keys(payload)

                        # Submit form
                        submit_buttons = form.find_elements(By.CSS_SELECTOR, "input[type='submit'], button[type='submit'], button")
                        if submit_buttons:
                            # Note: In real testing, you might want to handle form submission differently
                            # For now, just check if the payload appears in the page after input
                            page_source = self.driver.page_source
                            if payload in page_source:
                                vulnerable_forms.append({
                                    "form_index": i,
                                    "input_name": input_element.get_attribute("name"),
                                    "input_type": input_type,
                                    "payload_reflected": True
                                })

                        # Restore original value
                        input_element.clear()
                        input_element.send_keys(original_value)

            return {
                "forms_tested": len(forms),
                "vulnerable_forms": vulnerable_forms,
                "vulnerable": len(vulnerable_forms) > 0
            }

        except Exception as e:
            return {"error": str(e), "vulnerable": False}

    def _test_for_sqli_indicators(self) -> Dict[str, Any]:
        """Test for SQL injection indicators"""
        try:
            # Look for common SQL error patterns in page source
            page_source = self.driver.page_source.lower()

            sqli_indicators = [
                "you have an error in your sql syntax",
                "mysql_fetch_array",
                "mysql_fetch_row",
                "pg_query",
                "sqlite3",
                "odbc_exec",
                "microsoft sql server",
                "ora-",
                "sqlstate"
            ]

            found_indicators = []
            for indicator in sqli_indicators:
                if indicator in page_source:
                    found_indicators.append(indicator)

            return {
                "indicators_found": len(found_indicators) > 0,
                "indicators": found_indicators,
                "severity": "high" if len(found_indicators) > 2 else "medium"
            }

        except Exception as e:
            return {"error": str(e), "indicators_found": False}

    def _record_action(self, action_type: str, details: Dict[str, Any]) -> None:
        """Record an action in the current session"""
        if self.active_session:
            action = {
                "type": action_type,
                "timestamp": datetime.now().isoformat(),
                "details": details
            }
            self.active_session.actions_performed.append(action)

    def end_session(self) -> Optional[Dict[str, Any]]:
        """End the current browser session"""
        if not self.active_session:
            return None

        self.active_session.end_time = datetime.now()

        # Calculate session summary
        summary = {
            "session_id": self.active_session.session_id,
            "url": self.active_session.url,
            "duration_seconds": self.active_session.duration(),
            "actions_performed": len(self.active_session.actions_performed),
            "security_issues_found": len(self.active_session.security_issues),
            "screenshots_taken": len(self.active_session.screenshots)
        }

        # Add to history
        self.session_history.append(self.active_session)
        self.active_session = None

        self.logger.info(f"Ended browser session: {summary}")
        return summary

    def close_browser(self) -> None:
        """Close the browser instance"""
        try:
            if self.driver:
                self.driver.quit()
                self.driver = None
            self.logger.info("Browser closed successfully")
        except Exception as e:
            self.logger.error(f"Browser close failed: {e}")

    def get_session_history(self) -> List[Dict[str, Any]]:
        """Get browser session history"""
        return [
            {
                "session_id": session.session_id,
                "url": session.url,
                "start_time": session.start_time.isoformat(),
                "end_time": session.end_time.isoformat() if session.end_time else None,
                "duration": session.duration(),
                "actions_count": len(session.actions_performed),
                "security_issues": len(session.security_issues),
                "screenshots": len(session.screenshots)
            }
            for session in self.session_history[-20:]  # Last 20 sessions
        ]

    def perform_comprehensive_scan(self, url: str) -> Dict[str, Any]:
        """Perform a comprehensive browser-based security scan"""
        try:
            # Check cache first
            cache_key = f"browser_scan_{url}"
            cached_result = advanced_cache.get(cache_key)
            if cached_result:
                return cached_result

            # Setup browser if needed
            if not self.driver:
                if not self.setup_browser():
                    return {"error": "Failed to setup browser"}

            # Start session
            self.start_session(url)

            # Navigate and inspect
            inspection_results = self.navigate_and_inspect(url)

            if "error" in inspection_results:
                return inspection_results

            # Run active tests
            active_tests = self.run_active_tests(inspection_results.get("page_info", {}))

            # Combine results
            comprehensive_results = {
                "scan_type": "comprehensive_browser_scan",
                "target_url": url,
                "timestamp": datetime.now().isoformat(),
                "inspection_results": inspection_results,
                "active_test_results": active_tests,
                "summary": {
                    "security_findings": len(inspection_results.get("security_findings", [])),
                    "vulnerabilities_found": len(active_tests.get("vulnerabilities_found", [])),
                    "forms_analyzed": len(inspection_results.get("forms", [])),
                    "links_discovered": len(inspection_results.get("links", [])),
                    "scripts_analyzed": len(inspection_results.get("scripts", []))
                }
            }

            # End session
            session_summary = self.end_session()
            if session_summary:
                comprehensive_results["session_summary"] = session_summary

            # Cache results
            advanced_cache.set(cache_key, comprehensive_results, ttl=1800)  # Cache for 30 minutes

            return comprehensive_results

        except Exception as e:
            self.logger.error(f"Comprehensive scan failed: {e}")
            return {"error": str(e)}

        finally:
            # Close browser
            self.close_browser()


# Global browser agent instance
browser_agent = BrowserAgent()