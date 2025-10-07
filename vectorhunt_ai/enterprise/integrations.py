"""
Enterprise integrations for VectorHunt AI.
Connects with SIEM, ticketing systems, and external security tools.
"""

import json
import aiohttp
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime

from ..utils.logging import get_logger
from ..config import config

logger = get_logger("integrations")


@dataclass
class IntegrationConfig:
    """Configuration for external integration"""
    name: str
    type: str
    endpoint: str
    api_key: str
    enabled: bool = True
    settings: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.settings is None:
            self.settings = {}


class SIEMIntegration:
    """SIEM integration for security event forwarding"""
    
    def __init__(self, config: IntegrationConfig):
        self.config = config
        self.session = aiohttp.ClientSession()
        self.logger = get_logger(f"siem_{config.name}")
    
    async def send_vulnerability(self, vulnerability: Dict[str, Any]) -> bool:
        """Send vulnerability to SIEM"""
        try:
            # Format for SIEM
            siem_event = {
                "timestamp": datetime.now().isoformat(),
                "source": "VectorHunt AI",
                "event_type": "vulnerability_detected",
                "severity": vulnerability.get("severity", "medium").upper(),
                "target": vulnerability.get("target", "unknown"),
                "vulnerability_name": vulnerability.get("name", "Unknown"),
                "description": vulnerability.get("description", ""),
                "cve_id": vulnerability.get("cve_id"),
                "cvss_score": vulnerability.get("cvss_score"),
                "discovered_by": vulnerability.get("discovered_by_tool", "VectorHunt AI"),
                "remediation": vulnerability.get("remediation", ""),
                "tags": vulnerability.get("tags", [])
            }
            
            # Send to SIEM endpoint
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.post(
                self.config.endpoint,
                json=siem_event,
                headers=headers
            ) as response:
                if response.status == 200:
                    self.logger.info(f"Vulnerability sent to SIEM: {vulnerability.get('name')}")
                    return True
                else:
                    self.logger.error(f"SIEM integration failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"SIEM integration error: {e}")
            return False
    
    async def send_scan_results(self, scan_results: Dict[str, Any]) -> bool:
        """Send scan completion event to SIEM"""
        try:
            siem_event = {
                "timestamp": datetime.now().isoformat(),
                "source": "VectorHunt AI",
                "event_type": "security_scan_completed",
                "severity": "INFO",
                "target": scan_results.get("target", "unknown"),
                "scan_type": scan_results.get("scan_type", "unknown"),
                "tool_name": scan_results.get("tool_name", "unknown"),
                "vulnerabilities_found": scan_results.get("vulnerabilities_found", 0),
                "execution_time": scan_results.get("execution_time", 0),
                "status": scan_results.get("status", "unknown")
            }
            
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.post(
                self.config.endpoint,
                json=siem_event,
                headers=headers
            ) as response:
                return response.status == 200
                
        except Exception as e:
            self.logger.error(f"SIEM scan results error: {e}")
            return False


class TicketingIntegration:
    """Integration with ticketing systems (Jira, ServiceNow, etc.)"""
    
    def __init__(self, config: IntegrationConfig):
        self.config = config
        self.session = aiohttp.ClientSession()
        self.logger = get_logger(f"ticketing_{config.name}")
    
    async def create_vulnerability_ticket(self, vulnerability: Dict[str, Any]) -> Optional[str]:
        """Create ticket for vulnerability"""
        try:
            # Format ticket based on system type
            if self.config.type.lower() == "jira":
                return await self._create_jira_ticket(vulnerability)
            elif self.config.type.lower() == "servicenow":
                return await self._create_servicenow_ticket(vulnerability)
            else:
                return await self._create_generic_ticket(vulnerability)
                
        except Exception as e:
            self.logger.error(f"Ticket creation error: {e}")
            return None
    
    async def _create_jira_ticket(self, vulnerability: Dict[str, Any]) -> Optional[str]:
        """Create Jira ticket"""
        try:
            severity_mapping = {
                "critical": "Highest",
                "high": "High", 
                "medium": "Medium",
                "low": "Low",
                "info": "Lowest"
            }
            
            ticket_data = {
                "fields": {
                    "project": {"key": self.config.settings.get("project_key", "SEC")},
                    "summary": f"Security Vulnerability: {vulnerability.get('name', 'Unknown')}",
                    "description": f"""
*Vulnerability Details:*
- Name: {vulnerability.get('name', 'Unknown')}
- Severity: {vulnerability.get('severity', 'unknown').upper()}
- Target: {vulnerability.get('target', 'unknown')}
- CVE ID: {vulnerability.get('cve_id', 'N/A')}
- CVSS Score: {vulnerability.get('cvss_score', 'N/A')}

*Description:*
{vulnerability.get('description', 'No description available')}

*Remediation:*
{vulnerability.get('remediation', 'No remediation steps provided')}

*Discovered by:* VectorHunt AI - {vulnerability.get('discovered_by_tool', 'Unknown tool')}
*Discovery Date:* {vulnerability.get('discovered_at', datetime.now().isoformat())}
                    """,
                    "issuetype": {"name": "Bug"},
                    "priority": {"name": severity_mapping.get(vulnerability.get('severity', 'medium'), "Medium")}
                }
            }
            
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.post(
                f"{self.config.endpoint}/rest/api/3/issue",
                json=ticket_data,
                headers=headers
            ) as response:
                if response.status == 201:
                    result = await response.json()
                    ticket_id = result.get("key")
                    self.logger.info(f"Jira ticket created: {ticket_id}")
                    return ticket_id
                else:
                    self.logger.error(f"Jira ticket creation failed: {response.status}")
                    return None
                    
        except Exception as e:
            self.logger.error(f"Jira integration error: {e}")
            return None
    
    async def _create_servicenow_ticket(self, vulnerability: Dict[str, Any]) -> Optional[str]:
        """Create ServiceNow ticket"""
        try:
            severity_mapping = {
                "critical": "1",
                "high": "2",
                "medium": "3", 
                "low": "4",
                "info": "4"
            }
            
            ticket_data = {
                "short_description": f"Security Vulnerability: {vulnerability.get('name', 'Unknown')}",
                "description": f"""
Vulnerability Details:
- Name: {vulnerability.get('name', 'Unknown')}
- Severity: {vulnerability.get('severity', 'unknown').upper()}
- Target: {vulnerability.get('target', 'unknown')}
- CVE ID: {vulnerability.get('cve_id', 'N/A')}
- CVSS Score: {vulnerability.get('cvss_score', 'N/A')}

Description:
{vulnerability.get('description', 'No description available')}

Remediation:
{vulnerability.get('remediation', 'No remediation steps provided')}

Discovered by: VectorHunt AI - {vulnerability.get('discovered_by_tool', 'Unknown tool')}
Discovery Date: {vulnerability.get('discovered_at', datetime.now().isoformat())}
                """,
                "category": "Security",
                "subcategory": "Vulnerability",
                "priority": severity_mapping.get(vulnerability.get('severity', 'medium'), "3"),
                "impact": severity_mapping.get(vulnerability.get('severity', 'medium'), "3"),
                "urgency": severity_mapping.get(vulnerability.get('severity', 'medium'), "3"),
                "assignment_group": self.config.settings.get("assignment_group", "Security Team")
            }
            
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.post(
                f"{self.config.endpoint}/api/now/table/incident",
                json=ticket_data,
                headers=headers
            ) as response:
                if response.status == 201:
                    result = await response.json()
                    ticket_id = result.get("result", {}).get("number")
                    self.logger.info(f"ServiceNow ticket created: {ticket_id}")
                    return ticket_id
                else:
                    self.logger.error(f"ServiceNow ticket creation failed: {response.status}")
                    return None
                    
        except Exception as e:
            self.logger.error(f"ServiceNow integration error: {e}")
            return None
    
    async def _create_generic_ticket(self, vulnerability: Dict[str, Any]) -> Optional[str]:
        """Create generic ticket via webhook"""
        try:
            ticket_data = {
                "title": f"Security Vulnerability: {vulnerability.get('name', 'Unknown')}",
                "description": vulnerability.get('description', ''),
                "severity": vulnerability.get('severity', 'medium'),
                "target": vulnerability.get('target', 'unknown'),
                "source": "VectorHunt AI",
                "timestamp": datetime.now().isoformat()
            }
            
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.post(
                self.config.endpoint,
                json=ticket_data,
                headers=headers
            ) as response:
                if response.status in [200, 201]:
                    self.logger.info("Generic ticket created successfully")
                    return "generic_ticket_created"
                else:
                    return None
                    
        except Exception as e:
            self.logger.error(f"Generic ticketing error: {e}")
            return None


class ThreatIntelligenceIntegration:
    """Integration with threat intelligence platforms"""
    
    def __init__(self, config: IntegrationConfig):
        self.config = config
        self.session = aiohttp.ClientSession()
        self.logger = get_logger(f"threat_intel_{config.name}")
    
    async def enrich_vulnerability(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich vulnerability with threat intelligence"""
        try:
            enriched = vulnerability.copy()
            
            # Get CVE information if available
            cve_id = vulnerability.get("cve_id")
            if cve_id:
                cve_info = await self._get_cve_info(cve_id)
                if cve_info:
                    enriched["threat_intelligence"] = cve_info
            
            # Get exploit information
            exploit_info = await self._get_exploit_info(vulnerability)
            if exploit_info:
                enriched["exploit_intelligence"] = exploit_info
            
            return enriched
            
        except Exception as e:
            self.logger.error(f"Vulnerability enrichment error: {e}")
            return vulnerability
    
    async def _get_cve_info(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get CVE information from threat intelligence"""
        try:
            # Example: NIST NVD API
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
            
            async with self.session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    
                    if vulnerabilities:
                        cve_data = vulnerabilities[0]["cve"]
                        return {
                            "source": "NIST NVD",
                            "published_date": cve_data.get("published"),
                            "last_modified": cve_data.get("lastModified"),
                            "description": cve_data.get("descriptions", [{}])[0].get("value", ""),
                            "cvss_v3": cve_data.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {}),
                            "references": [ref.get("url") for ref in cve_data.get("references", [])]
                        }
            
            return None
            
        except Exception as e:
            self.logger.error(f"CVE info retrieval error: {e}")
            return None
    
    async def _get_exploit_info(self, vulnerability: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Get exploit information"""
        try:
            # Search for exploits related to this vulnerability
            search_terms = [
                vulnerability.get("name", ""),
                vulnerability.get("cve_id", ""),
                vulnerability.get("affected_component", "")
            ]
            
            # This would integrate with ExploitDB, Metasploit, etc.
            # For now, return placeholder data
            return {
                "source": "ExploitDB",
                "exploits_available": 0,
                "public_exploits": [],
                "exploit_complexity": "unknown",
                "weaponization_likelihood": "low"
            }
            
        except Exception as e:
            self.logger.error(f"Exploit info retrieval error: {e}")
            return None


class SlackIntegration:
    """Slack integration for notifications"""
    
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url
        self.session = aiohttp.ClientSession()
        self.logger = get_logger("slack_integration")
    
    async def send_vulnerability_alert(self, vulnerability: Dict[str, Any]) -> bool:
        """Send vulnerability alert to Slack"""
        try:
            severity = vulnerability.get("severity", "medium").upper()
            severity_emoji = {
                "CRITICAL": "🔥",
                "HIGH": "🚨", 
                "MEDIUM": "⚠️",
                "LOW": "ℹ️",
                "INFO": "📝"
            }.get(severity, "❓")
            
            message = {
                "text": f"{severity_emoji} Security Vulnerability Detected",
                "attachments": [
                    {
                        "color": {
                            "CRITICAL": "danger",
                            "HIGH": "danger",
                            "MEDIUM": "warning",
                            "LOW": "good",
                            "INFO": "#36a64f"
                        }.get(severity, "warning"),
                        "fields": [
                            {
                                "title": "Vulnerability",
                                "value": vulnerability.get("name", "Unknown"),
                                "short": True
                            },
                            {
                                "title": "Severity",
                                "value": severity,
                                "short": True
                            },
                            {
                                "title": "Target",
                                "value": vulnerability.get("target", "Unknown"),
                                "short": True
                            },
                            {
                                "title": "CVE ID",
                                "value": vulnerability.get("cve_id", "N/A"),
                                "short": True
                            },
                            {
                                "title": "Description",
                                "value": vulnerability.get("description", "No description")[:200] + "...",
                                "short": False
                            }
                        ],
                        "footer": "VectorHunt AI",
                        "ts": int(datetime.now().timestamp())
                    }
                ]
            }
            
            async with self.session.post(self.webhook_url, json=message) as response:
                if response.status == 200:
                    self.logger.info("Vulnerability alert sent to Slack")
                    return True
                else:
                    self.logger.error(f"Slack notification failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"Slack integration error: {e}")
            return False


class IntegrationManager:
    """Manages all external integrations"""
    
    def __init__(self):
        self.integrations: Dict[str, Any] = {}
        self.logger = get_logger("integration_manager")
        
        # Initialize integrations from config
        self._initialize_integrations()
    
    def _initialize_integrations(self):
        """Initialize integrations from configuration"""
        try:
            # SIEM integrations
            if hasattr(config, 'integrations') and hasattr(config.integrations, 'siem') and config.integrations.siem:
                for siem_config in config.integrations.siem:
                    integration_config = IntegrationConfig(**siem_config)
                    self.integrations[f"siem_{integration_config.name}"] = SIEMIntegration(integration_config)
            
            # Ticketing integrations
            if hasattr(config, 'integrations') and hasattr(config.integrations, 'ticketing') and config.integrations.ticketing:
                for ticket_config in config.integrations.ticketing:
                    integration_config = IntegrationConfig(**ticket_config)
                    self.integrations[f"ticketing_{integration_config.name}"] = TicketingIntegration(integration_config)
            
            # Slack integration
            if hasattr(config, 'integrations') and hasattr(config.integrations, 'slack_webhook') and config.integrations.slack_webhook:
                self.integrations["slack"] = SlackIntegration(config.integrations.slack_webhook)
            
            self.logger.info(f"Initialized {len(self.integrations)} integrations")
            
        except Exception as e:
            self.logger.error(f"Integration initialization error: {e}")
    
    async def notify_vulnerability_found(self, vulnerability: Dict[str, Any]):
        """Notify all integrations about new vulnerability"""
        try:
            # Send to SIEM systems
            for name, integration in self.integrations.items():
                if name.startswith("siem_") and isinstance(integration, SIEMIntegration):
                    await integration.send_vulnerability(vulnerability)
            
            # Create tickets for high/critical vulnerabilities
            severity = vulnerability.get("severity", "").lower()
            if severity in ["critical", "high"]:
                for name, integration in self.integrations.items():
                    if name.startswith("ticketing_") and isinstance(integration, TicketingIntegration):
                        ticket_id = await integration.create_vulnerability_ticket(vulnerability)
                        if ticket_id:
                            vulnerability["ticket_id"] = ticket_id
            
            # Send Slack notifications for critical vulnerabilities
            if severity == "critical" and "slack" in self.integrations:
                await self.integrations["slack"].send_vulnerability_alert(vulnerability)
                
        except Exception as e:
            self.logger.error(f"Vulnerability notification error: {e}")
    
    async def notify_scan_completed(self, scan_results: Dict[str, Any]):
        """Notify integrations about scan completion"""
        try:
            # Send to SIEM systems
            for name, integration in self.integrations.items():
                if name.startswith("siem_") and isinstance(integration, SIEMIntegration):
                    await integration.send_scan_results(scan_results)
                    
        except Exception as e:
            self.logger.error(f"Scan completion notification error: {e}")
    
    def get_integration_status(self) -> Dict[str, Any]:
        """Get status of all integrations"""
        return {
            "total_integrations": len(self.integrations),
            "active_integrations": [name for name in self.integrations.keys()],
            "integration_types": {
                "siem": len([n for n in self.integrations.keys() if n.startswith("siem_")]),
                "ticketing": len([n for n in self.integrations.keys() if n.startswith("ticketing_")]),
                "notifications": len([n for n in self.integrations.keys() if n in ["slack", "teams", "email"]])
            }
        }


# Global integration manager
integration_manager = IntegrationManager()