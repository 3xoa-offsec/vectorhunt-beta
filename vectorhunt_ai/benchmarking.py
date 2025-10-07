"""
Benchmarking module for VectorHunt AI platform.
Provides PortSwigger Web Security Academy lab testing and performance benchmarks.
"""

import asyncio
import json
import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum

from .utils.logging import get_logger
from .tools.http_tools import HTTPAnalyzer, WebCrawler, BrowserAgent
from .knowledge_base import knowledge_base


class LabCategory(Enum):
    """PortSwigger lab categories"""
    SQL_INJECTION = "sql_injection"
    XSS = "cross_site_scripting"
    CSRF = "csrf"
    CLICKJACKING = "clickjacking"
    DOM_XSS = "dom_xss"
    CORS = "cors"
    XXE = "xxe"
    SSRF = "ssrf"
    REQUEST_SMUGGLING = "request_smuggling"
    OS_COMMAND_INJECTION = "os_command_injection"
    SERVER_SIDE_TEMPLATE_INJECTION = "server_side_template_injection"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    ACCESS_CONTROL = "access_control"
    AUTHENTICATION = "authentication"
    WEBSOCKETS = "websockets"
    WEB_CACHE_POISONING = "web_cache_poisoning"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    INFORMATION_DISCLOSURE = "information_disclosure"
    BUSINESS_LOGIC = "business_logic"
    HOST_HEADER_INJECTION = "host_header_injection"
    OAUTH = "oauth"
    FILE_UPLOAD = "file_upload"
    JWT = "jwt"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    ESSENTIAL_SKILLS = "essential_skills"


@dataclass
class LabTest:
    """PortSwigger lab test definition"""
    id: str
    name: str
    category: LabCategory
    difficulty: str  # apprentice, practitioner, expert
    url: str
    description: str
    learning_objectives: List[str]
    solution_steps: List[str]
    expected_tools: List[str]
    estimated_time: int  # minutes


class PortSwiggerLabTester:
    """PortSwigger Web Security Academy lab testing framework"""
    
    def __init__(self):
        self.logger = get_logger("portswigger_tester")
        self.http_analyzer = HTTPAnalyzer()
        self.web_crawler = WebCrawler()
        self.browser_agent = BrowserAgent()
        
        # Initialize lab definitions
        self.labs = self._initialize_lab_definitions()
        
        # Performance tracking
        self.test_results = []
        self.performance_metrics = {
            "total_tests": 0,
            "passed_tests": 0,
            "failed_tests": 0,
            "average_time": 0.0,
            "success_rate": 0.0
        }
    
    def _initialize_lab_definitions(self) -> Dict[str, LabTest]:
        """Initialize PortSwigger lab definitions"""
        labs = {}
        
        # SQL Injection Labs
        labs["sqli_union_1"] = LabTest(
            id="sqli_union_1",
            name="SQL injection UNION attack, determining the number of columns returned by the query",
            category=LabCategory.SQL_INJECTION,
            difficulty="apprentice",
            url="https://portswigger.net/web-security/sql-injection/union-attacks/lab-determine-number-of-columns",
            description="Determine the number of columns returned by the query by performing a SQL injection UNION attack",
            learning_objectives=[
                "Understand UNION-based SQL injection",
                "Learn to determine column count",
                "Practice ORDER BY technique"
            ],
            solution_steps=[
                "Intercept request to category filter",
                "Test with ORDER BY to find column count",
                "Use UNION SELECT with NULL values",
                "Confirm successful injection"
            ],
            expected_tools=["burpsuite", "sqlmap", "browser"],
            estimated_time=15
        )
        
        labs["sqli_union_2"] = LabTest(
            id="sqli_union_2",
            name="SQL injection UNION attack, finding a column containing text",
            category=LabCategory.SQL_INJECTION,
            difficulty="apprentice",
            url="https://portswigger.net/web-security/sql-injection/union-attacks/lab-find-column-containing-text",
            description="Find a column containing text data in a SQL injection UNION attack",
            learning_objectives=[
                "Identify text columns in UNION attacks",
                "Understand data type compatibility",
                "Practice column enumeration"
            ],
            solution_steps=[
                "Determine number of columns",
                "Test each column for text data compatibility",
                "Use UNION SELECT with string values",
                "Identify which column displays text"
            ],
            expected_tools=["burpsuite", "sqlmap"],
            estimated_time=20
        )
        
        # XSS Labs
        labs["xss_reflected_1"] = LabTest(
            id="xss_reflected_1",
            name="Reflected XSS into HTML context with nothing encoded",
            category=LabCategory.XSS,
            difficulty="apprentice",
            url="https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded",
            description="Perform a reflected XSS attack that calls the alert function",
            learning_objectives=[
                "Understand reflected XSS",
                "Learn basic XSS payload construction",
                "Practice payload delivery"
            ],
            solution_steps=[
                "Identify reflection point in search parameter",
                "Test with basic XSS payload",
                "Confirm script execution",
                "Call alert function"
            ],
            expected_tools=["browser", "burpsuite"],
            estimated_time=10
        )
        
        labs["xss_stored_1"] = LabTest(
            id="xss_stored_1",
            name="Stored XSS into HTML context with nothing encoded",
            category=LabCategory.XSS,
            difficulty="apprentice",
            url="https://portswigger.net/web-security/cross-site-scripting/stored/lab-html-context-nothing-encoded",
            description="Perform a stored XSS attack that calls the alert function",
            learning_objectives=[
                "Understand stored XSS",
                "Learn persistent payload storage",
                "Practice comment-based injection"
            ],
            solution_steps=[
                "Navigate to blog post",
                "Submit comment with XSS payload",
                "Verify payload storage",
                "Confirm script execution on page load"
            ],
            expected_tools=["browser", "burpsuite"],
            estimated_time=15
        )
        
        # CSRF Labs
        labs["csrf_basic"] = LabTest(
            id="csrf_basic",
            name="CSRF vulnerability with no defenses",
            category=LabCategory.CSRF,
            difficulty="apprentice",
            url="https://portswigger.net/web-security/csrf/lab-no-defenses",
            description="Exploit a CSRF vulnerability to change the email address on a user's account",
            learning_objectives=[
                "Understand CSRF attacks",
                "Learn to craft CSRF payloads",
                "Practice social engineering delivery"
            ],
            solution_steps=[
                "Analyze email change functionality",
                "Craft CSRF HTML payload",
                "Host payload on exploit server",
                "Deliver to victim"
            ],
            expected_tools=["browser", "burpsuite"],
            estimated_time=20
        )
        
        return labs
    
    async def run_lab_test(self, lab_id: str, automated: bool = True) -> Dict[str, Any]:
        """Run a specific PortSwigger lab test"""
        try:
            if lab_id not in self.labs:
                raise ValueError(f"Lab not found: {lab_id}")
            
            lab = self.labs[lab_id]
            start_time = time.time()
            
            self.logger.info(f"Starting lab test: {lab.name}")
            
            test_result = {
                "lab_id": lab_id,
                "lab_name": lab.name,
                "category": lab.category.value,
                "difficulty": lab.difficulty,
                "start_time": start_time,
                "automated": automated,
                "steps_completed": [],
                "vulnerabilities_found": [],
                "success": False,
                "completion_time": 0.0,
                "notes": []
            }
            
            if automated:
                # Automated testing
                result = await self._run_automated_test(lab)
                test_result.update(result)
            else:
                # Manual testing guidance
                result = await self._provide_manual_guidance(lab)
                test_result.update(result)
            
            # Calculate completion time
            test_result["completion_time"] = time.time() - start_time
            
            # Update performance metrics
            self._update_performance_metrics(test_result)
            
            # Store result
            self.test_results.append(test_result)
            
            self.logger.info(f"Lab test completed: {lab_id} - {'PASSED' if test_result['success'] else 'FAILED'}")
            
            return test_result
            
        except Exception as e:
            self.logger.error(f"Lab test failed for {lab_id}: {e}")
            return {
                "lab_id": lab_id,
                "success": False,
                "error": str(e),
                "completion_time": time.time() - start_time if 'start_time' in locals() else 0
            }
    
    async def _run_automated_test(self, lab: LabTest) -> Dict[str, Any]:
        """Run automated test for lab"""
        try:
            result = {
                "steps_completed": [],
                "vulnerabilities_found": [],
                "success": False,
                "notes": []
            }
            
            # Category-specific automated testing
            if lab.category == LabCategory.SQL_INJECTION:
                result = await self._automated_sqli_test(lab)
            elif lab.category == LabCategory.XSS:
                result = await self._automated_xss_test(lab)
            elif lab.category == LabCategory.CSRF:
                result = await self._automated_csrf_test(lab)
            else:
                result = await self._generic_automated_test(lab)
            
            return result
            
        except Exception as e:
            self.logger.error(f"Automated test failed for {lab.id}: {e}")
            return {
                "steps_completed": [],
                "vulnerabilities_found": [],
                "success": False,
                "error": str(e)
            }
    
    async def _automated_sqli_test(self, lab: LabTest) -> Dict[str, Any]:
        """Automated SQL injection testing"""
        result = {
            "steps_completed": [],
            "vulnerabilities_found": [],
            "success": False,
            "notes": []
        }
        
        try:
            # Step 1: Analyze target
            analysis = await self.http_analyzer.analyze_target(lab.url)
            result["steps_completed"].append("target_analysis")
            
            # Step 2: Crawl for injection points
            crawl_result = await self.web_crawler.crawl_site(lab.url, max_depth=2)
            result["steps_completed"].append("endpoint_discovery")
            
            # Step 3: Test common SQL injection payloads
            sqli_payloads = [
                "' OR '1'='1",
                "' UNION SELECT NULL--",
                "' AND 1=1--",
                "' ORDER BY 1--"
            ]
            
            for endpoint in crawl_result.get("discovered_endpoints", [])[:5]:
                endpoint_url = endpoint["url"]
                
                for payload in sqli_payloads:
                    test_url = f"{endpoint_url}?test={payload}"
                    
                    # Use HTTP analyzer to test
                    test_result = await self.http_analyzer.analyze_target(test_url)
                    
                    if test_result.get("success"):
                        # Check for SQL error indicators
                        response_data = test_result.get("response_analysis", {})
                        if response_data.get("status_code") == 500:
                            result["vulnerabilities_found"].append({
                                "type": "sql_injection",
                                "endpoint": endpoint_url,
                                "payload": payload,
                                "evidence": "HTTP 500 error indicating SQL error"
                            })
            
            result["steps_completed"].append("vulnerability_testing")
            result["success"] = len(result["vulnerabilities_found"]) > 0
            
            if result["success"]:
                result["notes"].append("SQL injection vulnerabilities detected")
            else:
                result["notes"].append("No SQL injection vulnerabilities found with automated testing")
            
            return result
            
        except Exception as e:
            result["error"] = str(e)
            return result
    
    async def _automated_xss_test(self, lab: LabTest) -> Dict[str, Any]:
        """Automated XSS testing"""
        result = {
            "steps_completed": [],
            "vulnerabilities_found": [],
            "success": False,
            "notes": []
        }
        
        try:
            # XSS payloads
            xss_payloads = [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "javascript:alert('XSS')",
                "<svg onload=alert('XSS')>"
            ]
            
            # Test with browser agent for better XSS detection
            if await self.browser_agent.setup_browser():
                result["steps_completed"].append("browser_setup")
                
                for payload in xss_payloads:
                    test_url = f"{lab.url}?search={payload}"
                    
                    browser_result = await self.browser_agent.navigate_and_analyze(test_url)
                    
                    if browser_result.get("success"):
                        # Check if payload executed (simplified detection)
                        page_source = browser_result.get("page_info", {}).get("page_source", "")
                        if payload in page_source:
                            result["vulnerabilities_found"].append({
                                "type": "xss",
                                "payload": payload,
                                "evidence": "Payload reflected in page source"
                            })
                
                result["steps_completed"].append("xss_testing")
                self.browser_agent.close_browser()
            
            result["success"] = len(result["vulnerabilities_found"]) > 0
            
            if result["success"]:
                result["notes"].append("XSS vulnerabilities detected")
            else:
                result["notes"].append("No XSS vulnerabilities found with automated testing")
            
            return result
            
        except Exception as e:
            result["error"] = str(e)
            return result
    
    async def _automated_csrf_test(self, lab: LabTest) -> Dict[str, Any]:
        """Automated CSRF testing"""
        result = {
            "steps_completed": [],
            "vulnerabilities_found": [],
            "success": False,
            "notes": []
        }
        
        try:
            # Analyze target for forms
            crawl_result = await self.web_crawler.crawl_site(lab.url, max_depth=2)
            result["steps_completed"].append("form_discovery")
            
            # Look for state-changing forms without CSRF protection
            for endpoint in crawl_result.get("discovered_endpoints", []):
                if endpoint.get("type") == "form" and endpoint.get("method") == "POST":
                    # Check if form has CSRF token
                    parameters = endpoint.get("parameters", [])
                    has_csrf_token = any(
                        "csrf" in param["name"].lower() or "token" in param["name"].lower()
                        for param in parameters
                    )
                    
                    if not has_csrf_token:
                        result["vulnerabilities_found"].append({
                            "type": "csrf",
                            "endpoint": endpoint["url"],
                            "method": endpoint["method"],
                            "evidence": "Form without CSRF protection"
                        })
            
            result["steps_completed"].append("csrf_analysis")
            result["success"] = len(result["vulnerabilities_found"]) > 0
            
            if result["success"]:
                result["notes"].append("CSRF vulnerabilities detected")
            else:
                result["notes"].append("No obvious CSRF vulnerabilities found")
            
            return result
            
        except Exception as e:
            result["error"] = str(e)
            return result
    
    async def _generic_automated_test(self, lab: LabTest) -> Dict[str, Any]:
        """Generic automated testing for other lab types"""
        result = {
            "steps_completed": [],
            "vulnerabilities_found": [],
            "success": False,
            "notes": []
        }
        
        try:
            # Basic analysis
            analysis = await self.http_analyzer.analyze_target(lab.url)
            result["steps_completed"].append("basic_analysis")
            
            # Crawl for endpoints
            crawl_result = await self.web_crawler.crawl_site(lab.url, max_depth=2)
            result["steps_completed"].append("endpoint_discovery")
            
            # Generic vulnerability indicators
            if analysis.get("success"):
                risk_score = analysis.get("risk_score", 0)
                if risk_score > 50:
                    result["vulnerabilities_found"].append({
                        "type": "generic_security_issue",
                        "evidence": f"High risk score: {risk_score}",
                        "details": analysis
                    })
            
            result["success"] = len(result["vulnerabilities_found"]) > 0
            result["notes"].append(f"Generic analysis completed for {lab.category.value}")
            
            return result
            
        except Exception as e:
            result["error"] = str(e)
            return result
    
    async def _provide_manual_guidance(self, lab: LabTest) -> Dict[str, Any]:
        """Provide manual testing guidance"""
        return {
            "steps_completed": ["manual_guidance_provided"],
            "vulnerabilities_found": [],
            "success": True,
            "notes": [
                f"Manual testing guidance for {lab.name}",
                f"Category: {lab.category.value}",
                f"Difficulty: {lab.difficulty}",
                f"Estimated time: {lab.estimated_time} minutes"
            ],
            "manual_steps": lab.solution_steps,
            "learning_objectives": lab.learning_objectives,
            "recommended_tools": lab.expected_tools
        }
    
    def _update_performance_metrics(self, test_result: Dict[str, Any]):
        """Update performance metrics"""
        self.performance_metrics["total_tests"] += 1
        
        if test_result.get("success"):
            self.performance_metrics["passed_tests"] += 1
        else:
            self.performance_metrics["failed_tests"] += 1
        
        # Update average time
        total_time = (self.performance_metrics["average_time"] * (self.performance_metrics["total_tests"] - 1) + 
                     test_result.get("completion_time", 0))
        self.performance_metrics["average_time"] = total_time / self.performance_metrics["total_tests"]
        
        # Update success rate
        self.performance_metrics["success_rate"] = (
            self.performance_metrics["passed_tests"] / self.performance_metrics["total_tests"]
        )
    
    async def run_category_tests(self, category: LabCategory, automated: bool = True) -> Dict[str, Any]:
        """Run all tests in a specific category"""
        try:
            category_labs = [lab for lab in self.labs.values() if lab.category == category]
            
            if not category_labs:
                return {
                    "success": False,
                    "error": f"No labs found for category: {category.value}"
                }
            
            self.logger.info(f"Running {len(category_labs)} tests for category: {category.value}")
            
            category_results = {
                "category": category.value,
                "total_labs": len(category_labs),
                "results": [],
                "summary": {
                    "passed": 0,
                    "failed": 0,
                    "total_time": 0.0,
                    "success_rate": 0.0
                }
            }
            
            # Run each lab test
            for lab in category_labs:
                test_result = await self.run_lab_test(lab.id, automated)
                category_results["results"].append(test_result)
                
                # Update summary
                if test_result.get("success"):
                    category_results["summary"]["passed"] += 1
                else:
                    category_results["summary"]["failed"] += 1
                
                category_results["summary"]["total_time"] += test_result.get("completion_time", 0)
            
            # Calculate success rate
            if category_results["total_labs"] > 0:
                category_results["summary"]["success_rate"] = (
                    category_results["summary"]["passed"] / category_results["total_labs"]
                )
            
            self.logger.info(f"Category tests completed: {category.value} - "
                           f"{category_results['summary']['passed']}/{category_results['total_labs']} passed")
            
            return {
                "success": True,
                "category_results": category_results
            }
            
        except Exception as e:
            self.logger.error(f"Category test failed for {category.value}: {e}")
            return {
                "success": False,
                "error": str(e),
                "category": category.value
            }
    
    async def run_benchmark_suite(self, categories: List[LabCategory] = None,
                                 automated: bool = True) -> Dict[str, Any]:
        """Run comprehensive benchmark suite"""
        try:
            if categories is None:
                categories = [
                    LabCategory.SQL_INJECTION,
                    LabCategory.XSS,
                    LabCategory.CSRF
                ]
            
            self.logger.info(f"Starting benchmark suite with {len(categories)} categories")
            
            benchmark_results = {
                "start_time": time.time(),
                "categories": categories,
                "category_results": [],
                "overall_summary": {
                    "total_categories": len(categories),
                    "total_labs": 0,
                    "total_passed": 0,
                    "total_failed": 0,
                    "overall_success_rate": 0.0,
                    "total_execution_time": 0.0
                },
                "performance_metrics": {},
                "recommendations": []
            }
            
            # Run tests for each category
            for category in categories:
                category_result = await self.run_category_tests(category, automated)
                
                if category_result.get("success"):
                    benchmark_results["category_results"].append(category_result["category_results"])
                    
                    # Update overall summary
                    summary = category_result["category_results"]["summary"]
                    benchmark_results["overall_summary"]["total_labs"] += summary["passed"] + summary["failed"]
                    benchmark_results["overall_summary"]["total_passed"] += summary["passed"]
                    benchmark_results["overall_summary"]["total_failed"] += summary["failed"]
                    benchmark_results["overall_summary"]["total_execution_time"] += summary["total_time"]
            
            # Calculate overall success rate
            total_labs = benchmark_results["overall_summary"]["total_labs"]
            if total_labs > 0:
                benchmark_results["overall_summary"]["overall_success_rate"] = (
                    benchmark_results["overall_summary"]["total_passed"] / total_labs
                )
            
            # Add performance metrics
            benchmark_results["performance_metrics"] = self.performance_metrics.copy()
            
            # Generate recommendations
            benchmark_results["recommendations"] = self._generate_benchmark_recommendations(benchmark_results)
            
            benchmark_results["completion_time"] = time.time() - benchmark_results["start_time"]
            
            self.logger.info(f"Benchmark suite completed - "
                           f"{benchmark_results['overall_summary']['total_passed']}/{total_labs} passed")
            
            return {
                "success": True,
                "benchmark_results": benchmark_results
            }
            
        except Exception as e:
            self.logger.error(f"Benchmark suite failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    def _generate_benchmark_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on benchmark results"""
        recommendations = []
        
        success_rate = results["overall_summary"]["overall_success_rate"]
        
        if success_rate < 0.5:
            recommendations.extend([
                "Consider improving automated testing capabilities",
                "Review tool configurations and parameters",
                "Enhance vulnerability detection algorithms"
            ])
        elif success_rate < 0.8:
            recommendations.extend([
                "Good performance with room for improvement",
                "Focus on failed test categories for enhancement",
                "Consider adding more sophisticated detection methods"
            ])
        else:
            recommendations.extend([
                "Excellent benchmark performance",
                "Consider expanding test coverage",
                "Maintain current testing methodologies"
            ])
        
        # Category-specific recommendations
        for category_result in results["category_results"]:
            category = category_result["category"]
            category_success_rate = category_result["summary"]["success_rate"]
            
            if category_success_rate < 0.5:
                recommendations.append(f"Improve {category} testing capabilities")
        
        return recommendations
    
    def get_available_labs(self, category: LabCategory = None, 
                          difficulty: str = None) -> List[Dict[str, Any]]:
        """Get available labs with optional filtering"""
        labs = list(self.labs.values())
        
        if category:
            labs = [lab for lab in labs if lab.category == category]
        
        if difficulty:
            labs = [lab for lab in labs if lab.difficulty == difficulty]
        
        return [
            {
                "id": lab.id,
                "name": lab.name,
                "category": lab.category.value,
                "difficulty": lab.difficulty,
                "estimated_time": lab.estimated_time,
                "description": lab.description
            }
            for lab in labs
        ]
    
    def get_performance_report(self) -> Dict[str, Any]:
        """Get comprehensive performance report"""
        return {
            "performance_metrics": self.performance_metrics,
            "recent_results": self.test_results[-10:],  # Last 10 results
            "category_breakdown": self._get_category_breakdown(),
            "difficulty_breakdown": self._get_difficulty_breakdown(),
            "tool_effectiveness": self._analyze_tool_effectiveness()
        }
    
    def _get_category_breakdown(self) -> Dict[str, Any]:
        """Get performance breakdown by category"""
        breakdown = {}
        
        for result in self.test_results:
            category = result.get("category", "unknown")
            if category not in breakdown:
                breakdown[category] = {"passed": 0, "failed": 0, "total": 0}
            
            breakdown[category]["total"] += 1
            if result.get("success"):
                breakdown[category]["passed"] += 1
            else:
                breakdown[category]["failed"] += 1
        
        # Calculate success rates
        for category_data in breakdown.values():
            if category_data["total"] > 0:
                category_data["success_rate"] = category_data["passed"] / category_data["total"]
        
        return breakdown
    
    def _get_difficulty_breakdown(self) -> Dict[str, Any]:
        """Get performance breakdown by difficulty"""
        breakdown = {}
        
        for result in self.test_results:
            difficulty = result.get("difficulty", "unknown")
            if difficulty not in breakdown:
                breakdown[difficulty] = {"passed": 0, "failed": 0, "total": 0}
            
            breakdown[difficulty]["total"] += 1
            if result.get("success"):
                breakdown[difficulty]["passed"] += 1
            else:
                breakdown[difficulty]["failed"] += 1
        
        # Calculate success rates
        for difficulty_data in breakdown.values():
            if difficulty_data["total"] > 0:
                difficulty_data["success_rate"] = difficulty_data["passed"] / difficulty_data["total"]
        
        return breakdown
    
    def _analyze_tool_effectiveness(self) -> Dict[str, Any]:
        """Analyze tool effectiveness across tests"""
        tool_stats = {}
        
        for result in self.test_results:
            for tool in result.get("expected_tools", []):
                if tool not in tool_stats:
                    tool_stats[tool] = {"used": 0, "successful": 0}
                
                tool_stats[tool]["used"] += 1
                if result.get("success"):
                    tool_stats[tool]["successful"] += 1
        
        # Calculate effectiveness rates
        for tool, stats in tool_stats.items():
            if stats["used"] > 0:
                stats["effectiveness_rate"] = stats["successful"] / stats["used"]
        
        return tool_stats


class PerformanceBenchmark:
    """Performance benchmarking for VectorHunt AI tools"""
    
    def __init__(self):
        self.logger = get_logger("performance_benchmark")
        self.benchmark_results = []
    
    async def benchmark_tool_performance(self, tool_name: str, target: str, 
                                       iterations: int = 5) -> Dict[str, Any]:
        """Benchmark individual tool performance"""
        try:
            self.logger.info(f"Benchmarking {tool_name} performance against {target}")
            
            execution_times = []
            success_count = 0
            
            for i in range(iterations):
                start_time = time.time()
                
                # Execute tool based on type
                if tool_name == "nmap":
                    from .core_tools import NmapScanner
                    scanner = NmapScanner()
                    result = await scanner.scan_target(target, timeout=60)
                elif tool_name == "nuclei":
                    from .core_tools import NucleiScanner
                    scanner = NucleiScanner()
                    result = await scanner.scan_target(target, timeout=120)
                else:
                    # Generic tool execution
                    result = {"success": True, "simulated": True}
                
                execution_time = time.time() - start_time
                execution_times.append(execution_time)
                
                if result.get("success"):
                    success_count += 1
                
                self.logger.debug(f"Iteration {i+1}: {execution_time:.2f}s - {'SUCCESS' if result.get('success') else 'FAILED'}")
            
            # Calculate statistics
            avg_time = sum(execution_times) / len(execution_times)
            min_time = min(execution_times)
            max_time = max(execution_times)
            success_rate = success_count / iterations
            
            benchmark_result = {
                "tool_name": tool_name,
                "target": target,
                "iterations": iterations,
                "average_time": avg_time,
                "min_time": min_time,
                "max_time": max_time,
                "success_rate": success_rate,
                "execution_times": execution_times,
                "timestamp": datetime.now().isoformat()
            }
            
            self.benchmark_results.append(benchmark_result)
            
            self.logger.info(f"Benchmark completed for {tool_name}: "
                           f"avg={avg_time:.2f}s, success_rate={success_rate:.2%}")
            
            return {
                "success": True,
                "benchmark_result": benchmark_result
            }
            
        except Exception as e:
            self.logger.error(f"Benchmark failed for {tool_name}: {e}")
            return {
                "success": False,
                "error": str(e),
                "tool_name": tool_name
            }
    
    async def benchmark_suite(self, tools: List[str], target: str) -> Dict[str, Any]:
        """Benchmark multiple tools"""
        try:
            self.logger.info(f"Running benchmark suite for {len(tools)} tools")
            
            suite_results = {
                "target": target,
                "tools": tools,
                "individual_results": [],
                "comparative_analysis": {},
                "recommendations": []
            }
            
            # Benchmark each tool
            for tool in tools:
                result = await self.benchmark_tool_performance(tool, target)
                if result.get("success"):
                    suite_results["individual_results"].append(result["benchmark_result"])
            
            # Comparative analysis
            if suite_results["individual_results"]:
                suite_results["comparative_analysis"] = self._analyze_comparative_performance(
                    suite_results["individual_results"]
                )
                
                suite_results["recommendations"] = self._generate_performance_recommendations(
                    suite_results["comparative_analysis"]
                )
            
            return {
                "success": True,
                "benchmark_suite": suite_results
            }
            
        except Exception as e:
            self.logger.error(f"Benchmark suite failed: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    def _analyze_comparative_performance(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze comparative performance across tools"""
        if not results:
            return {}
        
        # Find fastest and slowest tools
        fastest_tool = min(results, key=lambda x: x["average_time"])
        slowest_tool = max(results, key=lambda x: x["average_time"])
        
        # Find most reliable tool
        most_reliable = max(results, key=lambda x: x["success_rate"])
        
        # Calculate overall statistics
        avg_execution_time = sum(r["average_time"] for r in results) / len(results)
        avg_success_rate = sum(r["success_rate"] for r in results) / len(results)
        
        return {
            "fastest_tool": {
                "name": fastest_tool["tool_name"],
                "time": fastest_tool["average_time"]
            },
            "slowest_tool": {
                "name": slowest_tool["tool_name"],
                "time": slowest_tool["average_time"]
            },
            "most_reliable_tool": {
                "name": most_reliable["tool_name"],
                "success_rate": most_reliable["success_rate"]
            },
            "overall_stats": {
                "average_execution_time": avg_execution_time,
                "average_success_rate": avg_success_rate,
                "total_tools_tested": len(results)
            }
        }
    
    def _generate_performance_recommendations(self, analysis: Dict[str, Any]) -> List[str]:
        """Generate performance recommendations"""
        recommendations = []
        
        fastest = analysis.get("fastest_tool", {})
        slowest = analysis.get("slowest_tool", {})
        most_reliable = analysis.get("most_reliable_tool", {})
        
        if fastest:
            recommendations.append(f"Consider using {fastest['name']} for time-critical scans ({fastest['time']:.2f}s avg)")
        
        if most_reliable and most_reliable["success_rate"] > 0.9:
            recommendations.append(f"Use {most_reliable['name']} for reliable results ({most_reliable['success_rate']:.2%} success rate)")
        
        overall_stats = analysis.get("overall_stats", {})
        if overall_stats.get("average_success_rate", 0) < 0.8:
            recommendations.append("Consider improving tool configurations to increase success rates")
        
        if slowest and fastest and slowest["time"] > fastest["time"] * 3:
            recommendations.append(f"Consider optimizing {slowest['name']} or using alternatives for better performance")
        
        return recommendations


# Global instances
portswigger_tester = PortSwiggerLabTester()
performance_benchmark = PerformanceBenchmark()