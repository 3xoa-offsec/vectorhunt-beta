"""
AI-Powered Threat Intelligence for VectorHunt AI.
Automated IOC correlation and intelligent threat analysis.
"""

import asyncio
import json
import re
import hashlib
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict
import aiohttp
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib

from ..utils.logging import get_logger
from ..database import database_manager

logger = get_logger("threat_intelligence_ai")


@dataclass
class ThreatIndicator:
    """Represents a threat indicator (IOC)"""
    indicator_type: str  # ip, domain, hash, url, etc.
    value: str
    confidence: float
    severity: str
    source: str
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    related_indicators: List[str] = field(default_factory=list)


@dataclass
class ThreatCampaign:
    """Represents a threat campaign"""
    campaign_id: str
    name: str
    description: str
    indicators: List[ThreatIndicator]
    tactics: List[str]
    techniques: List[str]
    confidence: float
    first_seen: datetime
    last_seen: datetime
    attribution: str = ""
    mitre_ttps: List[str] = field(default_factory=list)


@dataclass
class ThreatAnalysis:
    """Result of threat intelligence analysis"""
    target: str
    threat_score: float
    associated_campaigns: List[str]
    high_confidence_indicators: List[ThreatIndicator]
    suspicious_patterns: List[Dict[str, Any]]
    recommended_actions: List[str]
    analysis_timestamp: datetime
    confidence: float


class AIPoweredThreatIntelligence:
    """
    Advanced AI-powered threat intelligence system.
    Automatically correlates IOCs and provides intelligent threat analysis.
    """

    def __init__(self, api_keys: Dict[str, str] = None, cache_ttl: int = 3600):
        self.api_keys = api_keys or {}
        self.cache_ttl = cache_ttl

        # Threat intelligence feeds
        self.threat_feeds = {
            'alienvault': 'https://otx.alienvault.com/api/v1',
            'virustotal': 'https://www.virustotal.com/api/v3',
            'abuseipdb': 'https://api.abuseipdb.com/api/v2',
            'shodan': 'https://api.shodan.io',
            'urlhaus': 'https://urlhaus-api.abuse.ch/v1'
        }

        # Local threat database
        self.indicators: Dict[str, ThreatIndicator] = {}
        self.campaigns: Dict[str, ThreatCampaign] = {}

        # AI models for threat detection
        self.anomaly_detector = None
        self.threat_classifier = None
        self.feature_scaler = StandardScaler()

        # Cache for API responses
        self.api_cache: Dict[str, Dict[str, Any]] = {}

        # Correlation rules
        self.correlation_rules = self._initialize_correlation_rules()

        self._load_models()
        logger.info("AI-Powered Threat Intelligence initialized")

    def _initialize_correlation_rules(self) -> Dict[str, Dict[str, Any]]:
        """Initialize rules for correlating threat indicators"""
        return {
            'ip_domain_correlation': {
                'description': 'IP addresses associated with malicious domains',
                'weight': 0.8,
                'indicators': ['ip', 'domain']
            },
            'hash_url_correlation': {
                'description': 'Malicious file hashes associated with URLs',
                'weight': 0.9,
                'indicators': ['hash', 'url']
            },
            'campaign_pattern': {
                'description': 'Indicators matching known campaign patterns',
                'weight': 0.7,
                'indicators': ['ip', 'domain', 'hash', 'url']
            },
            'temporal_correlation': {
                'description': 'Indicators appearing in similar timeframes',
                'weight': 0.6,
                'time_window': timedelta(hours=24)
            },
            'attribution_correlation': {
                'description': 'Indicators linked to known threat actors',
                'weight': 0.95,
                'indicators': ['ip', 'domain', 'hash']
            }
        }

    def _load_models(self) -> None:
        """Load trained AI models"""
        try:
            # Load anomaly detector
            if (self.model_path / "threat_anomaly_detector.pkl").exists():
                self.anomaly_detector = joblib.load(f"{self.model_path}/threat_anomaly_detector.pkl")

            # Load threat classifier
            if (self.model_path / "threat_classifier.pkl").exists():
                self.threat_classifier = joblib.load(f"{self.model_path}/threat_classifier.pkl")

            # Load scaler
            if (self.model_path / "threat_scaler.pkl").exists():
                self.feature_scaler = joblib.load(f"{self.model_path}/threat_scaler.pkl")

            # Load indicators and campaigns
            self._load_threat_data()

            logger.info(f"Loaded threat intelligence models with {len(self.indicators)} indicators")

        except Exception as e:
            logger.error(f"Failed to load threat intelligence models: {e}")

    def _load_threat_data(self) -> None:
        """Load threat indicators and campaigns from storage"""
        try:
            # Load indicators
            indicators_file = f"{self.model_path}/indicators.json"
            if os.path.exists(indicators_file):
                with open(indicators_file, 'r') as f:
                    indicators_data = json.load(f)
                    for key, data in indicators_data.items():
                        # Convert datetime strings back to datetime objects
                        data['first_seen'] = datetime.fromisoformat(data['first_seen'])
                        data['last_seen'] = datetime.fromisoformat(data['last_seen'])
                        self.indicators[key] = ThreatIndicator(**data)

            # Load campaigns
            campaigns_file = f"{self.model_path}/campaigns.json"
            if os.path.exists(campaigns_file):
                with open(campaigns_file, 'r') as f:
                    campaigns_data = json.load(f)
                    for key, data in campaigns_data.items():
                        # Convert datetime strings
                        data['first_seen'] = datetime.fromisoformat(data['first_seen'])
                        data['last_seen'] = datetime.fromisoformat(data['last_seen'])
                        # Convert indicators back to ThreatIndicator objects
                        data['indicators'] = [ThreatIndicator(**ind) for ind in data['indicators']]
                        self.campaigns[key] = ThreatCampaign(**data)

        except Exception as e:
            logger.error(f"Failed to load threat data: {e}")

    def _save_threat_data(self) -> None:
        """Save threat indicators and campaigns"""
        try:
            import os
            os.makedirs(self.model_path, exist_ok=True)

            # Save indicators
            indicators_data = {}
            for key, indicator in self.indicators.items():
                indicators_data[key] = {
                    'indicator_type': indicator.indicator_type,
                    'value': indicator.value,
                    'confidence': indicator.confidence,
                    'severity': indicator.severity,
                    'source': indicator.source,
                    'first_seen': indicator.first_seen.isoformat(),
                    'last_seen': indicator.last_seen.isoformat(),
                    'tags': indicator.tags,
                    'context': indicator.context,
                    'related_indicators': indicator.related_indicators
                }

            with open(f"{self.model_path}/indicators.json", 'w') as f:
                json.dump(indicators_data, f, indent=2)

            # Save campaigns
            campaigns_data = {}
            for key, campaign in self.campaigns.items():
                campaigns_data[key] = {
                    'campaign_id': campaign.campaign_id,
                    'name': campaign.name,
                    'description': campaign.description,
                    'indicators': [{
                        'indicator_type': ind.indicator_type,
                        'value': ind.value,
                        'confidence': ind.confidence,
                        'severity': ind.severity,
                        'source': ind.source,
                        'first_seen': ind.first_seen.isoformat(),
                        'last_seen': ind.last_seen.isoformat(),
                        'tags': ind.tags,
                        'context': ind.context,
                        'related_indicators': ind.related_indicators
                    } for ind in campaign.indicators],
                    'tactics': campaign.tactics,
                    'techniques': campaign.techniques,
                    'confidence': campaign.confidence,
                    'first_seen': campaign.first_seen.isoformat(),
                    'last_seen': campaign.last_seen.isoformat(),
                    'attribution': campaign.attribution,
                    'mitre_ttps': campaign.mitre_ttps
                }

            with open(f"{self.model_path}/campaigns.json", 'w') as f:
                json.dump(campaigns_data, f, indent=2)

        except Exception as e:
            logger.error(f"Failed to save threat data: {e}")

    async def analyze_target_threats(self, target: str, indicators: List[str] = None) -> ThreatAnalysis:
        """
        Analyze threats associated with a target using AI-powered correlation.
        """
        try:
            logger.info(f"Starting threat intelligence analysis for {target}")

            # Gather indicators if not provided
            if not indicators:
                indicators = await self._gather_target_indicators(target)

            # Correlate with known threats
            correlated_threats = await self._correlate_indicators(indicators)

            # Identify associated campaigns
            associated_campaigns = self._identify_campaigns(correlated_threats)

            # Calculate threat score
            threat_score = self._calculate_threat_score(correlated_threats, associated_campaigns)

            # Identify high-confidence indicators
            high_confidence_indicators = [
                indicator for indicator in correlated_threats
                if indicator.confidence > 0.8
            ]

            # Detect suspicious patterns
            suspicious_patterns = self._detect_suspicious_patterns(indicators, correlated_threats)

            # Generate recommended actions
            recommended_actions = self._generate_recommendations(
                threat_score, associated_campaigns, high_confidence_indicators
            )

            # Calculate analysis confidence
            confidence = self._calculate_analysis_confidence(correlated_threats)

            analysis = ThreatAnalysis(
                target=target,
                threat_score=threat_score,
                associated_campaigns=associated_campaigns,
                high_confidence_indicators=high_confidence_indicators,
                suspicious_patterns=suspicious_patterns,
                recommended_actions=recommended_actions,
                analysis_timestamp=datetime.now(),
                confidence=confidence
            )

            logger.info(f"Threat analysis completed for {target}: score {threat_score:.2f}")
            return analysis

        except Exception as e:
            logger.error(f"Threat analysis failed for {target}: {e}")
            return ThreatAnalysis(
                target=target,
                threat_score=0.0,
                associated_campaigns=[],
                high_confidence_indicators=[],
                suspicious_patterns=[],
                recommended_actions=["Conduct manual threat assessment"],
                analysis_timestamp=datetime.now(),
                confidence=0.0
            )

    async def _gather_target_indicators(self, target: str) -> List[str]:
        """Gather threat indicators associated with a target"""
        indicators = []

        # Extract potential indicators from target
        indicators.extend(self._extract_ip_addresses(target))
        indicators.extend(self._extract_domains(target))
        indicators.extend(self._extract_urls(target))
        indicators.extend(self._extract_hashes(target))

        # Query external threat intelligence feeds
        feed_indicators = await self._query_threat_feeds(target)
        indicators.extend(feed_indicators)

        return list(set(indicators))  # Remove duplicates

    def _extract_ip_addresses(self, text: str) -> List[str]:
        """Extract IP addresses from text"""
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        return re.findall(ip_pattern, text)

    def _extract_domains(self, text: str) -> List[str]:
        """Extract domain names from text"""
        domain_pattern = r'\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, text)
        # Filter out common false positives
        exclude_patterns = ['localhost', 'example.com', 'test.com']
        return [d for d in domains if not any(excl in d for excl in exclude_patterns)]

    def _extract_urls(self, text: str) -> List[str]:
        """Extract URLs from text"""
        url_pattern = r'https?://[^\s<>"{}|\\^`[\]]+'
        return re.findall(url_pattern, text)

    def _extract_hashes(self, text: str) -> List[str]:
        """Extract file hashes from text"""
        hash_patterns = [
            r'\b[a-fA-F0-9]{32}\b',   # MD5
            r'\b[a-fA-F0-9]{40}\b',   # SHA1
            r'\b[a-fA-F0-9]{64}\b',   # SHA256
        ]
        hashes = []
        for pattern in hash_patterns:
            hashes.extend(re.findall(pattern, text))
        return hashes

    async def _query_threat_feeds(self, target: str) -> List[str]:
        """Query external threat intelligence feeds"""
        indicators = []

        try:
            async with aiohttp.ClientSession() as session:
                # Query AlienVault OTX
                if 'alienvault' in self.api_keys:
                    otx_indicators = await self._query_alienvault(session, target)
                    indicators.extend(otx_indicators)

                # Query VirusTotal
                if 'virustotal' in self.api_keys:
                    vt_indicators = await self._query_virustotal(session, target)
                    indicators.extend(vt_indicators)

                # Query AbuseIPDB
                if 'abuseipdb' in self.api_keys:
                    abuse_indicators = await self._query_abuseipdb(session, target)
                    indicators.extend(abuse_indicators)

        except Exception as e:
            logger.error(f"Failed to query threat feeds: {e}")

        return indicators

    async def _query_alienvault(self, session: aiohttp.ClientSession, target: str) -> List[str]:
        """Query AlienVault OTX for indicators"""
        indicators = []
        try:
            headers = {'X-OTX-API-KEY': self.api_keys.get('alienvault', '')}
            url = f"{self.threat_feeds['alienvault']}/indicators/export"

            async with session.get(url, headers=headers) as response:
                if response.status == 200:
                    data = await response.json()
                    # Process OTX indicators
                    for indicator in data.get('results', []):
                        indicators.append(indicator.get('indicator', ''))

        except Exception as e:
            logger.error(f"AlienVault query failed: {e}")

        return indicators

    async def _query_virustotal(self, session: aiohttp.ClientSession, target: str) -> List[str]:
        """Query VirusTotal for indicators"""
        indicators = []
        try:
            headers = {'x-apikey': self.api_keys.get('virustotal', '')}
            url = f"{self.threat_feeds['virustotal']}/intelligence/search"
            params = {'query': f'entity:{target}'}

            async with session.get(url, headers=headers, params=params) as response:
                if response.status == 200:
                    data = await response.json()
                    # Process VT indicators
                    for result in data.get('data', []):
                        indicators.append(result.get('id', ''))

        except Exception as e:
            logger.error(f"VirusTotal query failed: {e}")

        return indicators

    async def _query_abuseipdb(self, session: aiohttp.ClientSession, target: str) -> List[str]:
        """Query AbuseIPDB for indicators"""
        indicators = []
        try:
            headers = {'Key': self.api_keys.get('abuseipdb', '')}
            url = f"{self.threat_feeds['abuseipdb']}/check"
            params = {'ipAddress': target, 'maxAgeInDays': 90}

            async with session.get(url, headers=headers, params=params) as response:
                if response.status == 200:
                    data = await response.json()
                    if data.get('data', {}).get('abuseConfidenceScore', 0) > 50:
                        indicators.append(target)

        except Exception as e:
            logger.error(f"AbuseIPDB query failed: {e}")

        return indicators

    async def _correlate_indicators(self, indicators: List[str]) -> List[ThreatIndicator]:
        """Correlate indicators with known threats"""
        correlated_indicators = []

        for indicator_value in indicators:
            # Check local database first
            local_indicator = self._find_local_indicator(indicator_value)
            if local_indicator:
                correlated_indicators.append(local_indicator)
                continue

            # Check external feeds
            external_indicator = await self._check_external_feeds(indicator_value)
            if external_indicator:
                correlated_indicators.append(external_indicator)
                # Store for future use
                self._store_indicator(external_indicator)

        # Apply correlation rules
        correlated_indicators = self._apply_correlation_rules(correlated_indicators)

        return correlated_indicators

    def _find_local_indicator(self, value: str) -> Optional[ThreatIndicator]:
        """Find indicator in local database"""
        indicator_key = self._generate_indicator_key(value)
        return self.indicators.get(indicator_key)

    async def _check_external_feeds(self, indicator: str) -> Optional[ThreatIndicator]:
        """Check external feeds for indicator information"""
        # This would implement checks against various threat feeds
        # For now, return None (would be implemented with actual API calls)
        return None

    def _generate_indicator_key(self, value: str) -> str:
        """Generate a unique key for an indicator"""
        return hashlib.md5(value.encode()).hexdigest()

    def _store_indicator(self, indicator: ThreatIndicator) -> None:
        """Store indicator in local database"""
        key = self._generate_indicator_key(indicator.value)
        self.indicators[key] = indicator
        self._save_threat_data()

    def _apply_correlation_rules(self, indicators: List[ThreatIndicator]) -> List[ThreatIndicator]:
        """Apply correlation rules to enhance indicator analysis"""
        enhanced_indicators = []

        for indicator in indicators:
            enhanced_indicator = indicator

            # Apply temporal correlation
            related_temporal = self._find_temporal_correlations(indicator)
            if related_temporal:
                enhanced_indicator.related_indicators.extend(related_temporal)
                enhanced_indicator.confidence *= 1.2  # Boost confidence

            # Apply campaign correlation
            campaign_matches = self._find_campaign_correlations(indicator)
            if campaign_matches:
                enhanced_indicator.tags.extend([f"campaign:{c}" for c in campaign_matches])
                enhanced_indicator.confidence *= 1.3  # Significant boost

            enhanced_indicators.append(enhanced_indicator)

        return enhanced_indicators

    def _find_temporal_correlations(self, indicator: ThreatIndicator) -> List[str]:
        """Find indicators that appeared in similar timeframes"""
        related = []
        time_window = timedelta(hours=24)

        for other_key, other_indicator in self.indicators.items():
            if other_indicator.value != indicator.value:
                time_diff = abs((indicator.first_seen - other_indicator.first_seen).total_seconds())
                if time_diff <= time_window.total_seconds():
                    related.append(other_indicator.value)

        return related[:5]  # Limit to top 5

    def _find_campaign_correlations(self, indicator: ThreatIndicator) -> List[str]:
        """Find campaigns that match this indicator"""
        matching_campaigns = []

        for campaign_id, campaign in self.campaigns.items():
            for camp_indicator in campaign.indicators:
                if (camp_indicator.indicator_type == indicator.indicator_type and
                    camp_indicator.value == indicator.value):
                    matching_campaigns.append(campaign_id)
                    break

        return matching_campaigns

    def _identify_campaigns(self, indicators: List[ThreatIndicator]) -> List[str]:
        """Identify threat campaigns from correlated indicators"""
        campaigns = set()

        for indicator in indicators:
            # Check indicator tags for campaign associations
            for tag in indicator.tags:
                if tag.startswith('campaign:'):
                    campaigns.add(tag.replace('campaign:', ''))

        return list(campaigns)

    def _calculate_threat_score(self, indicators: List[ThreatIndicator],
                              campaigns: List[str]) -> float:
        """Calculate overall threat score"""
        base_score = 0.0

        # Score from indicators
        for indicator in indicators:
            severity_weights = {
                'low': 1.0,
                'medium': 2.0,
                'high': 3.0,
                'critical': 4.0
            }
            weight = severity_weights.get(indicator.severity, 1.0)
            base_score += indicator.confidence * weight

        # Bonus for campaign association
        campaign_bonus = len(campaigns) * 2.0
        base_score += campaign_bonus

        # Normalize to 0-10 scale
        return min(base_score / 10.0, 10.0)

    def _detect_suspicious_patterns(self, raw_indicators: List[str],
                                 correlated_indicators: List[ThreatIndicator]) -> List[Dict[str, Any]]:
        """Detect suspicious patterns in indicators"""
        patterns = []

        # Pattern: Multiple indicators from same source
        source_counts = defaultdict(int)
        for indicator in correlated_indicators:
            source_counts[indicator.source] += 1

        for source, count in source_counts.items():
            if count >= 3:
                patterns.append({
                    'pattern_type': 'multiple_indicators_same_source',
                    'description': f'Multiple indicators ({count}) from {source}',
                    'severity': 'medium',
                    'indicators': [i.value for i in correlated_indicators if i.source == source]
                })

        # Pattern: High-confidence indicators cluster
        high_conf = [i for i in correlated_indicators if i.confidence > 0.8]
        if len(high_conf) >= 2:
            patterns.append({
                'pattern_type': 'high_confidence_cluster',
                'description': f'Cluster of {len(high_conf)} high-confidence indicators',
                'severity': 'high',
                'indicators': [i.value for i in high_conf]
            })

        # Pattern: Mixed indicator types
        types = set(i.indicator_type for i in correlated_indicators)
        if len(types) >= 3:
            patterns.append({
                'pattern_type': 'mixed_indicator_types',
                'description': f'Multiple indicator types: {", ".join(types)}',
                'severity': 'medium',
                'indicators': list(types)
            })

        return patterns

    def _generate_recommendations(self, threat_score: float, campaigns: List[str],
                                high_confidence_indicators: List[ThreatIndicator]) -> List[str]:
        """Generate recommended actions based on threat analysis"""
        recommendations = []

        if threat_score >= 8.0:
            recommendations.extend([
                "Immediate isolation of affected systems",
                "Engage incident response team",
                "Preserve forensic evidence",
                "Consider business continuity measures"
            ])
        elif threat_score >= 6.0:
            recommendations.extend([
                "Increase monitoring of affected systems",
                "Review and update security controls",
                "Conduct thorough vulnerability assessment",
                "Implement additional logging"
            ])
        elif threat_score >= 4.0:
            recommendations.extend([
                "Monitor for suspicious activity",
                "Review recent security events",
                "Update security signatures",
                "Conduct targeted security assessment"
            ])

        if campaigns:
            recommendations.append(f"Investigate association with known campaigns: {', '.join(campaigns)}")

        if high_confidence_indicators:
            recommendations.append("Focus remediation on high-confidence indicators")

        if not recommendations:
            recommendations.append("Continue regular security monitoring")

        return recommendations

    def _calculate_analysis_confidence(self, indicators: List[ThreatIndicator]) -> float:
        """Calculate confidence in the threat analysis"""
        if not indicators:
            return 0.0

        # Base confidence from indicator quality
        confidences = [i.confidence for i in indicators]
        avg_confidence = sum(confidences) / len(confidences)

        # Boost confidence with multiple sources
        sources = set(i.source for i in indicators)
        source_bonus = min(len(sources) * 0.1, 0.3)

        # Boost confidence with campaign associations
        campaign_bonus = 0.2 if any('campaign:' in tag for i in indicators for tag in i.tags) else 0.0

        total_confidence = avg_confidence + source_bonus + campaign_bonus
        return min(total_confidence, 1.0)

    def add_threat_indicator(self, indicator: ThreatIndicator) -> None:
        """Add a new threat indicator to the database"""
        key = self._generate_indicator_key(indicator.value)
        self.indicators[key] = indicator
        self._save_threat_data()
        logger.info(f"Added threat indicator: {indicator.value}")

    def add_threat_campaign(self, campaign: ThreatCampaign) -> None:
        """Add a new threat campaign to the database"""
        self.campaigns[campaign.campaign_id] = campaign
        self._save_threat_data()
        logger.info(f"Added threat campaign: {campaign.name}")

    def get_threat_statistics(self) -> Dict[str, Any]:
        """Get statistics about the threat intelligence database"""
        stats = {
            'total_indicators': len(self.indicators),
            'total_campaigns': len(self.campaigns),
            'indicator_types': defaultdict(int),
            'severity_distribution': defaultdict(int),
            'source_distribution': defaultdict(int),
            'recent_indicators': 0
        }

        cutoff_date = datetime.now() - timedelta(days=7)

        for indicator in self.indicators.values():
            stats['indicator_types'][indicator.indicator_type] += 1
            stats['severity_distribution'][indicator.severity] += 1
            stats['source_distribution'][indicator.source] += 1

            if indicator.last_seen > cutoff_date:
                stats['recent_indicators'] += 1

        # Convert defaultdicts to regular dicts
        stats['indicator_types'] = dict(stats['indicator_types'])
        stats['severity_distribution'] = dict(stats['severity_distribution'])
        stats['source_distribution'] = dict(stats['source_distribution'])

        return stats

    async def update_threat_feeds(self) -> Dict[str, Any]:
        """Update threat intelligence from external feeds"""
        update_stats = {
            'feeds_updated': 0,
            'new_indicators': 0,
            'errors': []
        }

        try:
            async with aiohttp.ClientSession() as session:
                # Update from configured feeds
                for feed_name, feed_url in self.threat_feeds.items():
                    if feed_name in self.api_keys:
                        try:
                            new_indicators = await self._update_feed(session, feed_name, feed_url)
                            update_stats['new_indicators'] += len(new_indicators)
                            update_stats['feeds_updated'] += 1
                        except Exception as e:
                            update_stats['errors'].append(f"{feed_name}: {str(e)}")

        except Exception as e:
            update_stats['errors'].append(f"General error: {str(e)}")

        logger.info(f"Threat feed update completed: {update_stats}")
        return update_stats

    async def _update_feed(self, session: aiohttp.ClientSession, feed_name: str, feed_url: str) -> List[ThreatIndicator]:
        """Update from a specific threat feed"""
        # Implementation would depend on specific feed APIs
        # This is a placeholder for the actual implementation
        return []

    @property
    def model_path(self) -> str:
        """Get the path for storing AI models"""
        return "threat_intelligence_models"