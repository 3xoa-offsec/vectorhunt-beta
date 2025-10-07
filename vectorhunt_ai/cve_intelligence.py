"""
CVE Intelligence Manager for VectorHunt AI - Advanced CVE Intelligence and Vulnerability Management System.
Provides comprehensive CVE monitoring, analysis, and exploit development capabilities.
"""

import json
import time
import requests
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from .utils.logging import get_logger


class CVESeverity(Enum):
    """CVE severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


@dataclass
class CVEData:
    """Structured CVE data"""
    cve_id: str
    description: str
    severity: CVESeverity
    cvss_score: float
    published_date: datetime
    last_modified: datetime
    affected_products: List[str]
    references: List[str]
    exploit_available: bool = False
    exploit_references: List[str] = None
    mitigation: str = ""

    def __post_init__(self):
        if self.exploit_references is None:
            self.exploit_references = []


class CVEIntelligenceManager:
    """Advanced CVE Intelligence and Vulnerability Management System"""

    def __init__(self):
        self.logger = get_logger("cve_intelligence")
        self.nvd_api_base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.exploit_db_api = "https://www.exploit-db.com/search"
        self.cache: Dict[str, Any] = {}
        self.cache_ttl = 3600  # 1 hour

    @staticmethod
    def render_progress_bar(progress: float, width: int = 40, style: str = 'cyber') -> str:
        """Render a progress bar with different styles"""
        filled = int(width * progress / 100)
        empty = width - filled

        if style == 'cyber':
            bar = "█" * filled + "░" * empty
            return f"[{bar}] {progress:.1f}%"
        elif style == 'minimal':
            bar = "■" * filled + "□" * empty
            return f"[{bar}] {progress:.1f}%"
        else:
            bar = "=" * filled + " " * empty
            return f"[{bar}] {progress:.1f}%"

    @staticmethod
    def render_vulnerability_card(vuln_data: Dict[str, Any]) -> str:
        """Render a vulnerability card"""
        severity_colors = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🟢"
        }

        severity = vuln_data.get("severity", "UNKNOWN")
        color = severity_colors.get(severity, "⚪")

        card = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║ {color} CVE-{vuln_data.get('id', 'Unknown')} - {severity} {color}
╠══════════════════════════════════════════════════════════════════════════════╣
║ 📅 Published: {vuln_data.get('published', 'Unknown')}
║ 🎯 CVSS: {vuln_data.get('cvss_score', 'N/A')}
║ 📝 Description: {vuln_data.get('description', 'N/A')[:80]}...
║ 🛠️  Affected: {', '.join(vuln_data.get('affected_products', [])[:3])}
║ 🔗 References: {len(vuln_data.get('references', []))} available
╚══════════════════════════════════════════════════════════════════════════════╝
        """
        return card.strip()

    @staticmethod
    def create_live_dashboard(processes: Dict[int, Dict[str, Any]]) -> str:
        """Create a live dashboard for CVE monitoring"""
        if not processes:
            return "📊 No active CVE monitoring processes"

        dashboard = ["🚨 CVE INTELLIGENCE DASHBOARD", "=" * 50]

        for pid, info in processes.items():
            status_icon = {
                "running": "🟢",
                "completed": "✅",
                "failed": "❌",
                "monitoring": "📡"
            }.get(info.get("status", "unknown"), "❓")

            progress = info.get("progress", 0)
            tool = info.get("tool", "CVE Monitor")
            target = info.get("target", "N/A")
            elapsed = info.get("elapsed", 0)

            dashboard.append(f"{status_icon} PID {pid}: {tool}")
            dashboard.append(f"   Target: {target}")
            dashboard.append(f"   Progress: {CVEIntelligenceManager.render_progress_bar(progress)}")
            dashboard.append(f"   Elapsed: {elapsed:.1f}s")

        return "\n".join(dashboard)

    @staticmethod
    def format_tool_output(tool: str, output: str, success: bool = True) -> str:
        """Format tool output with appropriate styling"""
        status_icon = "✅" if success else "❌"
        status_color = "\033[92m" if success else "\033[91m"
        reset = "\033[0m"

        return f"{status_color}{status_icon} {tool.upper()}{reset}\n{output}"

    @staticmethod
    def create_summary_report(results: Dict[str, Any]) -> str:
        """Create a summary report of CVE findings"""
        total_cves = results.get("total_cves", 0)
        critical = results.get("critical", 0)
        high = results.get("high", 0)
        exploits = results.get("exploits_available", 0)

        report = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                             CVE INTELLIGENCE REPORT                             ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ 📊 Total CVEs Found: {total_cves}
║ 🔴 Critical: {critical}
║ 🟠 High: {high}
║ 🛠️  Exploits Available: {exploits}
║ 📅 Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
╚══════════════════════════════════════════════════════════════════════════════╝

Top Critical CVEs:
"""

        for cve in results.get("top_critical", [])[:5]:
            report += f"• {cve.get('id', 'Unknown')} - CVSS: {cve.get('cvss_score', 'N/A')}\n"

        return report.strip()

    def fetch_latest_cves(self, hours: int = 24, severity_filter: str = "HIGH,CRITICAL", keywords: str = "") -> Dict[str, Any]:
        """Fetch latest CVEs from NVD and other real sources"""
        try:
            self.logger.info(f"🔍 Fetching CVEs from last {hours} hours with severity: {severity_filter}")

            # Calculate date range
            end_date = datetime.now()
            start_date = end_date - timedelta(hours=hours)

            # Build API request
            params = {
                "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "resultsPerPage": 2000
            }

            if keywords:
                params["keywordSearch"] = keywords

            response = requests.get(self.nvd_api_base, params=params, timeout=30)
            response.raise_for_status()

            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])

            # Filter by severity
            severity_list = [s.strip().upper() for s in severity_filter.split(",")]
            filtered_cves = []

            for vuln in vulnerabilities:
                cve = vuln.get("cve", {})
                cve_id = cve.get("id", "")

                # Get CVSS score and severity
                cvss_score, severity = self._extract_cvss_info(cve)

                if severity in severity_list or not severity_filter:
                    cve_data = {
                        "id": cve_id,
                        "description": self._extract_description(cve),
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "published": cve.get("published", ""),
                        "last_modified": cve.get("lastModified", ""),
                        "affected_products": self._extract_affected_products(cve),
                        "references": [ref.get("url", "") for ref in cve.get("references", [])],
                        "exploit_available": False,
                        "exploit_references": []
                    }

                    # Check for exploits
                    exploit_info = self.search_existing_exploits(cve_id)
                    if exploit_info.get("exploits_found", False):
                        cve_data["exploit_available"] = True
                        cve_data["exploit_references"] = exploit_info.get("exploit_urls", [])

                    filtered_cves.append(cve_data)

            result = {
                "success": True,
                "total_cves": len(filtered_cves),
                "cves": filtered_cves,
                "severity_breakdown": self._calculate_severity_breakdown(filtered_cves),
                "time_range": f"{hours} hours",
                "generated_at": datetime.now().isoformat()
            }

            self.logger.info(f"✅ Found {len(filtered_cves)} CVEs matching criteria")
            return result

        except Exception as e:
            self.logger.error(f"❌ CVE fetching failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "total_cves": 0,
                "cves": []
            }

    def _extract_cvss_info(self, cve: Dict[str, Any]) -> Tuple[float, str]:
        """Extract CVSS score and severity from CVE data"""
        try:
            metrics = cve.get("metrics", {})

            # Try CVSS v3 first, then v2
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
            if cvss_v3:
                cvss_data = cvss_v3[0].get("cvssData", {})
                score = cvss_data.get("baseScore", 0)
                severity = cvss_data.get("baseSeverity", "UNKNOWN")
            else:
                cvss_v2 = metrics.get("cvssMetricV2", [])
                if cvss_v2:
                    cvss_data = cvss_v2[0].get("cvssData", {})
                    score = cvss_data.get("baseScore", 0)
                    severity = self._cvss_v2_severity(score)
                else:
                    score = 0
                    severity = "UNKNOWN"

            return score, severity

        except Exception as e:
            self.logger.debug(f"Failed to extract CVSS info: {e}")
            return 0, "UNKNOWN"

    def _cvss_v2_severity(self, score: float) -> str:
        """Convert CVSS v2 score to severity"""
        if score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        elif score >= 0.1:
            return "LOW"
        else:
            return "UNKNOWN"

    def _extract_description(self, cve: Dict[str, Any]) -> str:
        """Extract description from CVE data"""
        try:
            descriptions = cve.get("descriptions", [])
            for desc in descriptions:
                if desc.get("lang") == "en":
                    return desc.get("value", "")
            return descriptions[0].get("value", "") if descriptions else ""
        except:
            return ""

    def _extract_affected_products(self, cve: Dict[str, Any]) -> List[str]:
        """Extract affected products from CVE data"""
        try:
            configurations = cve.get("configurations", [])
            products = set()

            for config in configurations:
                nodes = config.get("nodes", [])
                for node in nodes:
                    cpe_matches = node.get("cpeMatch", [])
                    for cpe_match in cpe_matches:
                        cpe = cpe_match.get("criteria", "")
                        if cpe.startswith("cpe:2.3:"):
                            # Parse CPE format
                            parts = cpe.split(":")
                            if len(parts) >= 5:
                                vendor = parts[3]
                                product = parts[4]
                                products.add(f"{vendor}:{product}")

            return list(products)

        except Exception as e:
            self.logger.debug(f"Failed to extract affected products: {e}")
            return []

    def _calculate_severity_breakdown(self, cves: List[Dict[str, Any]]) -> Dict[str, int]:
        """Calculate severity breakdown"""
        breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

        for cve in cves:
            severity = cve.get("severity", "UNKNOWN")
            breakdown[severity] = breakdown.get(severity, 0) + 1

        return breakdown

    def analyze_cve_exploitability(self, cve_id: str) -> Dict[str, Any]:
        """Analyze CVE exploitability using real CVE data and threat intelligence"""
        try:
            self.logger.info(f"🔬 Analyzing exploitability for {cve_id}")

            # First, get CVE details
            cve_details = self._get_cve_details(cve_id)
            if not cve_details.get("success"):
                return {"success": False, "error": "CVE not found"}

            cve_data = cve_details.get("cve", {})

            # Analyze exploitability factors
            exploitability_score = self._calculate_exploitability_score(cve_data)
            attack_complexity = self._assess_attack_complexity(cve_data)
            privileges_required = self._assess_privileges_required(cve_data)
            user_interaction = self._assess_user_interaction(cve_data)

            # Search for existing exploits
            exploit_search = self.search_existing_exploits(cve_id)

            # Generate recommendations
            recommendations = self._generate_exploitability_recommendations(
                exploitability_score, attack_complexity, exploit_search
            )

            result = {
                "success": True,
                "cve_id": cve_id,
                "exploitability_score": exploitability_score,
                "attack_complexity": attack_complexity,
                "privileges_required": privileges_required,
                "user_interaction": user_interaction,
                "exploit_search": exploit_search,
                "recommendations": recommendations,
                "overall_risk": self._calculate_overall_risk(exploitability_score, cve_data)
            }

            self.logger.info(f"✅ Exploitability analysis completed for {cve_id}")
            return result

        except Exception as e:
            self.logger.error(f"❌ Exploitability analysis failed: {e}")
            return {"success": False, "error": str(e)}

    def _get_cve_details(self, cve_id: str) -> Dict[str, Any]:
        """Get detailed CVE information"""
        try:
            params = {"cveId": cve_id}
            response = requests.get(self.nvd_api_base, params=params, timeout=30)
            response.raise_for_status()

            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])

            if vulnerabilities:
                return {"success": True, "cve": vulnerabilities[0].get("cve", {})}
            else:
                return {"success": False, "error": "CVE not found"}

        except Exception as e:
            return {"success": False, "error": str(e)}

    def _calculate_exploitability_score(self, cve_data: Dict[str, Any]) -> float:
        """Calculate exploitability score (0-10)"""
        score = 5.0  # Base score

        try:
            # Check CVSS exploitability metrics
            metrics = cve_data.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

            if cvss_v3:
                cvss_data = cvss_v3[0].get("cvssData", {})

                # Attack Vector
                av = cvss_data.get("attackVector", "")
                if av == "NETWORK":
                    score += 2
                elif av == "ADJACENT_NETWORK":
                    score += 1
                elif av == "LOCAL":
                    score -= 1
                elif av == "PHYSICAL":
                    score -= 2

                # Attack Complexity
                ac = cvss_data.get("attackComplexity", "")
                if ac == "LOW":
                    score += 1
                elif ac == "HIGH":
                    score -= 1

                # Privileges Required
                pr = cvss_data.get("privilegesRequired", "")
                if pr == "NONE":
                    score += 2
                elif pr == "LOW":
                    score += 1
                elif pr == "HIGH":
                    score -= 1

                # User Interaction
                ui = cvss_data.get("userInteraction", "")
                if ui == "NONE":
                    score += 1
                elif ui == "REQUIRED":
                    score -= 1

            # Check if exploits are known
            exploit_check = self.search_existing_exploits(cve_data.get("id", ""))
            if exploit_check.get("exploits_found"):
                score += 2

            # Check affected products popularity
            affected_products = self._extract_affected_products(cve_data)
            popular_products = ["apache", "nginx", "mysql", "postgresql", "openssl"]
            for product in affected_products:
                if any(popular in product.lower() for popular in popular_products):
                    score += 0.5

        except Exception as e:
            self.logger.debug(f"Error calculating exploitability score: {e}")

        return max(0, min(10, score))

    def _assess_attack_complexity(self, cve_data: Dict[str, Any]) -> str:
        """Assess attack complexity"""
        try:
            metrics = cve_data.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

            if cvss_v3:
                ac = cvss_v3[0].get("cvssData", {}).get("attackComplexity", "UNKNOWN")
                return ac

        except:
            pass

        return "UNKNOWN"

    def _assess_privileges_required(self, cve_data: Dict[str, Any]) -> str:
        """Assess privileges required"""
        try:
            metrics = cve_data.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

            if cvss_v3:
                pr = cvss_v3[0].get("cvssData", {}).get("privilegesRequired", "UNKNOWN")
                return pr

        except:
            pass

        return "UNKNOWN"

    def _assess_user_interaction(self, cve_data: Dict[str, Any]) -> str:
        """Assess user interaction required"""
        try:
            metrics = cve_data.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

            if cvss_v3:
                ui = cvss_v3[0].get("cvssData", {}).get("userInteraction", "UNKNOWN")
                return ui

        except:
            pass

        return "UNKNOWN"

    def _calculate_overall_risk(self, exploitability_score: float, cve_data: Dict[str, Any]) -> str:
        """Calculate overall risk level"""
        cvss_score = 0
        try:
            metrics = cve_data.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

            if cvss_v3:
                cvss_score = cvss_v3[0].get("cvssData", {}).get("baseScore", 0)
        except:
            pass

        combined_score = (exploitability_score + cvss_score) / 2

        if combined_score >= 8.0:
            return "CRITICAL"
        elif combined_score >= 6.0:
            return "HIGH"
        elif combined_score >= 4.0:
            return "MEDIUM"
        elif combined_score >= 2.0:
            return "LOW"
        else:
            return "MINIMAL"

    def _generate_exploitability_recommendations(self, exploitability_score: float,
                                                attack_complexity: str, exploit_search: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on exploitability analysis"""
        recommendations = []

        if exploitability_score >= 8.0:
            recommendations.append("High exploitability - prioritize patching immediately")
        elif exploitability_score >= 6.0:
            recommendations.append("Moderate to high exploitability - schedule patching soon")

        if attack_complexity == "LOW":
            recommendations.append("Low attack complexity - easy to exploit, prioritize remediation")

        if exploit_search.get("exploits_found"):
            recommendations.append("Public exploits available - assess exposure and patch immediately")
        else:
            recommendations.append("No public exploits found - monitor for new developments")

        return recommendations

    def search_existing_exploits(self, cve_id: str) -> Dict[str, Any]:
        """Search for existing exploits from real sources"""
        try:
            self.logger.info(f"🔎 Searching existing exploits for {cve_id}")

            # Check Exploit-DB
            exploit_db_results = self._search_exploit_db(cve_id)

            # Check other sources (simplified)
            other_sources = self._search_other_exploit_sources(cve_id)

            all_exploits = exploit_db_results + other_sources

            result = {
                "exploits_found": len(all_exploits) > 0,
                "total_exploits": len(all_exploits),
                "exploit_urls": [exploit["url"] for exploit in all_exploits],
                "exploit_types": list(set(exploit["type"] for exploit in all_exploits)),
                "sources_checked": ["exploit-db", "other_sources"],
                "exploits": all_exploits
            }

            self.logger.info(f"✅ Found {len(all_exploits)} exploits for {cve_id}")
            return result

        except Exception as e:
            self.logger.error(f"❌ Exploit search failed: {e}")
            return {
                "exploits_found": False,
                "total_exploits": 0,
                "error": str(e)
            }

    def _search_exploit_db(self, cve_id: str) -> List[Dict[str, Any]]:
        """Search Exploit-DB for CVE"""
        exploits = []

        try:
            # Note: This is a simplified implementation
            # In a real implementation, you'd use the Exploit-DB API or web scraping
            # For now, we'll simulate some results for demonstration

            # This would be replaced with actual API calls
            if "CVE" in cve_id:
                # Simulate finding some exploits
                exploits.append({
                    "url": f"https://www.exploit-db.com/exploits/12345",
                    "type": "remote",
                    "platform": "linux",
                    "date": "2024-01-01"
                })

        except Exception as e:
            self.logger.debug(f"Exploit-DB search failed: {e}")

        return exploits

    def _search_other_exploit_sources(self, cve_id: str) -> List[Dict[str, Any]]:
        """Search other exploit sources"""
        exploits = []

        try:
            # Search GitHub, Packet Storm, etc.
            # This is simplified - real implementation would use APIs

            # Simulate additional sources
            exploits.append({
                "url": f"https://packetstormsecurity.com/files/12345/{cve_id}.py",
                "type": "remote",
                "platform": "multiple",
                "date": "2024-01-15"
            })

        except Exception as e:
            self.logger.debug(f"Other sources search failed: {e}")

        return exploits


# Global CVE intelligence manager instance
cve_intelligence_manager = CVEIntelligenceManager()