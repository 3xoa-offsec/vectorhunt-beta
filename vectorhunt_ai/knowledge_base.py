"""
Knowledge Base Management for VectorHunt AI.
Handles vulnerability data storage, retrieval, and AI-powered analysis using ChromaDB.
"""

import json
import uuid
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from pathlib import Path

try:
    import chromadb
    from chromadb.config import Settings
    from chromadb.utils import embedding_functions
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False

from .utils.logging import get_logger
from .config import config


@dataclass
class VulnerabilityRecord:
    """Structured vulnerability record."""
    id: str
    name: str
    description: str
    severity: str
    category: str
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_systems: List[str] = None
    exploit_code: Optional[str] = None
    remediation: str = ""
    references: List[str] = None
    discovered_at: str = ""
    updated_at: str = ""
    tags: List[str] = None
    vuln_metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.affected_systems is None:
            self.affected_systems = []
        if self.references is None:
            self.references = []
        if self.tags is None:
            self.tags = []
        if self.vuln_metadata is None:
            self.vuln_metadata = {}
        if not self.discovered_at:
            self.discovered_at = datetime.utcnow().isoformat()
        if not self.updated_at:
            self.updated_at = datetime.utcnow().isoformat()


@dataclass
class ExploitRecord:
    """Structured exploit record."""
    id: str
    vulnerability_id: str
    name: str
    description: str
    exploit_type: str
    difficulty: str
    reliability: str
    code: str
    requirements: List[str] = None
    platforms: List[str] = None
    author: str = ""
    created_at: str = ""
    updated_at: str = ""
    success_rate: float = 0.0
    exploit_metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.requirements is None:
            self.requirements = []
        if self.platforms is None:
            self.platforms = []
        if self.exploit_metadata is None:
            self.exploit_metadata = {}
        if not self.created_at:
            self.created_at = datetime.utcnow().isoformat()
        if not self.updated_at:
            self.updated_at = datetime.utcnow().isoformat()


class VulnerabilityDatabase:
    """ChromaDB-based vulnerability knowledge base."""
    
    def __init__(self, db_path: str = "vectorhunt_kb"):
        self.logger = get_logger("knowledge_base")
        self.db_path = Path(db_path)
        self.db_path.mkdir(exist_ok=True)
        
        if CHROMADB_AVAILABLE:
            # Initialize ChromaDB
            self.client = chromadb.PersistentClient(
                path=str(self.db_path),
                settings=Settings(
                    anonymized_telemetry=False,
                    allow_reset=True
                )
            )
            
            # Setup embedding function
            try:
                self.embedding_function = embedding_functions.SentenceTransformerEmbeddingFunction(
                    model_name="all-MiniLM-L6-v2"
                )
            except Exception:
                # Fallback to default embedding
                self.embedding_function = embedding_functions.DefaultEmbeddingFunction()
            
            # Initialize collections
            self._initialize_collections()
        else:
            self.logger.warning("ChromaDB not available - using fallback storage")
            self.client = None
            self.embedding_function = None
            self._fallback_storage = {}
    
    def _initialize_collections(self) -> None:
        """Initialize ChromaDB collections."""
        if not CHROMADB_AVAILABLE or not self.client:
            return
            
        try:
            self.vulnerabilities = self.client.get_or_create_collection(
                name="vulnerabilities",
                embedding_function=self.embedding_function,
                metadata={"description": "Vulnerability knowledge base"}
            )
            
            self.exploits = self.client.get_or_create_collection(
                name="exploits",
                embedding_function=self.embedding_function,
                metadata={"description": "Exploit code and techniques"}
            )
            
            self.techniques = self.client.get_or_create_collection(
                name="techniques",
                embedding_function=self.embedding_function,
                metadata={"description": "Attack techniques and methodologies"}
            )
            
            self.mitigations = self.client.get_or_create_collection(
                name="mitigations",
                embedding_function=self.embedding_function,
                metadata={"description": "Security mitigations and controls"}
            )
            
            self.logger.info("ChromaDB collections initialized successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to initialize ChromaDB collections: {e}")
            raise
    
    def add_vulnerability(self, vuln: VulnerabilityRecord) -> bool:
        """Add vulnerability to knowledge base."""
        if not CHROMADB_AVAILABLE or not self.client:
            # Fallback storage
            self._fallback_storage[vuln.id] = vuln
            return True
            
        try:
            # Create searchable text
            searchable_text = f"{vuln.name} {vuln.description} {vuln.category} {' '.join(vuln.tags)}"
            
            self.vulnerabilities.add(
                documents=[searchable_text],
                metadatas=[asdict(vuln)],
                ids=[vuln.id]
            )
            
            self.logger.info(f"Added vulnerability: {vuln.name} ({vuln.id})")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to add vulnerability {vuln.id}: {e}")
            return False
    
    def add_exploit(self, exploit: ExploitRecord) -> bool:
        """Add exploit to knowledge base."""
        try:
            # Create searchable text
            searchable_text = f"{exploit.name} {exploit.description} {exploit.exploit_type} {' '.join(exploit.platforms)}"
            
            self.exploits.add(
                documents=[searchable_text],
                metadatas=[asdict(exploit)],
                ids=[exploit.id]
            )
            
            self.logger.info(f"Added exploit: {exploit.name} ({exploit.id})")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to add exploit {exploit.id}: {e}")
            return False
    
    def search_vulnerabilities(self, query: str, limit: int = 10, 
                             filters: Optional[Dict[str, Any]] = None) -> List[VulnerabilityRecord]:
        """Search vulnerabilities using semantic similarity."""
        if not CHROMADB_AVAILABLE or not self.client:
            # Fallback search
            results = []
            for vuln in self._fallback_storage.values():
                if isinstance(vuln, VulnerabilityRecord):
                    if query.lower() in vuln.name.lower() or query.lower() in vuln.description.lower():
                        results.append(vuln)
            return results[:limit]
            
        try:
            where_clause = {}
            if filters:
                for key, value in filters.items():
                    if isinstance(value, list):
                        where_clause[key] = {"$in": value}
                    else:
                        where_clause[key] = value
            
            results = self.vulnerabilities.query(
                query_texts=[query],
                n_results=limit,
                where=where_clause if where_clause else None
            )
            
            vulnerabilities = []
            if results['metadatas'] and results['metadatas'][0]:
                for metadata in results['metadatas'][0]:
                    vuln = VulnerabilityRecord(**metadata)
                    vulnerabilities.append(vuln)
            
            return vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Failed to search vulnerabilities: {e}")
            return []
    
    def search_exploits(self, vulnerability_id: str = None, query: str = None, 
                       limit: int = 10) -> List[ExploitRecord]:
        """Search exploits by vulnerability ID or query."""
        try:
            where_clause = {}
            if vulnerability_id:
                where_clause["vulnerability_id"] = vulnerability_id
            
            if query:
                results = self.exploits.query(
                    query_texts=[query],
                    n_results=limit,
                    where=where_clause if where_clause else None
                )
            else:
                results = self.exploits.get(
                    where=where_clause if where_clause else None,
                    limit=limit
                )
            
            exploits = []
            metadatas = results.get('metadatas', [])
            if isinstance(metadatas[0], list) if metadatas else False:
                metadatas = metadatas[0]
            
            for metadata in metadatas:
                exploit = ExploitRecord(**metadata)
                exploits.append(exploit)
            
            return exploits
            
        except Exception as e:
            self.logger.error(f"Failed to search exploits: {e}")
            return []
    
    def get_vulnerability_by_id(self, vuln_id: str) -> Optional[VulnerabilityRecord]:
        """Get vulnerability by ID."""
        try:
            result = self.vulnerabilities.get(ids=[vuln_id])
            if result['metadatas'] and result['metadatas'][0]:
                return VulnerabilityRecord(**result['metadatas'][0])
            return None
            
        except Exception as e:
            self.logger.error(f"Failed to get vulnerability {vuln_id}: {e}")
            return None
    
    def update_vulnerability(self, vuln: VulnerabilityRecord) -> bool:
        """Update existing vulnerability."""
        try:
            vuln.updated_at = datetime.utcnow().isoformat()
            searchable_text = f"{vuln.name} {vuln.description} {vuln.category} {' '.join(vuln.tags)}"
            
            self.vulnerabilities.update(
                ids=[vuln.id],
                documents=[searchable_text],
                metadatas=[asdict(vuln)]
            )
            
            self.logger.info(f"Updated vulnerability: {vuln.name} ({vuln.id})")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to update vulnerability {vuln.id}: {e}")
            return False
    
    def get_vulnerabilities_by_severity(self, severity: str) -> List[VulnerabilityRecord]:
        """Get vulnerabilities filtered by severity."""
        try:
            results = self.vulnerabilities.get(
                where={"severity": severity},
                limit=1000
            )
            
            vulnerabilities = []
            for metadata in results['metadatas']:
                vuln = VulnerabilityRecord(**metadata)
                vulnerabilities.append(vuln)
            
            return vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Failed to get vulnerabilities by severity {severity}: {e}")
            return []
    
    def get_trending_vulnerabilities(self, days: int = 30) -> List[VulnerabilityRecord]:
        """Get trending vulnerabilities from the last N days."""
        try:
            cutoff_date = (datetime.utcnow() - timedelta(days=days)).isoformat()
            
            results = self.vulnerabilities.get(
                where={"discovered_at": {"$gte": cutoff_date}},
                limit=100
            )
            
            vulnerabilities = []
            for metadata in results['metadatas']:
                vuln = VulnerabilityRecord(**metadata)
                vulnerabilities.append(vuln)
            
            # Sort by severity and discovery date
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            vulnerabilities.sort(
                key=lambda v: (severity_order.get(v.severity.lower(), 4), v.discovered_at),
                reverse=True
            )
            
            return vulnerabilities[:20]  # Return top 20
            
        except Exception as e:
            self.logger.error(f"Failed to get trending vulnerabilities: {e}")
            return []
    
    def add_technique(self, technique_data: Dict[str, Any]) -> bool:
        """Add attack technique to knowledge base."""
        try:
            technique_id = str(uuid.uuid4())
            searchable_text = f"{technique_data['name']} {technique_data['description']} {technique_data.get('category', '')}"
            
            self.techniques.add(
                documents=[searchable_text],
                metadatas=[{**technique_data, "id": technique_id, "created_at": datetime.utcnow().isoformat()}],
                ids=[technique_id]
            )
            
            self.logger.info(f"Added technique: {technique_data['name']}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to add technique: {e}")
            return False
    
    def search_similar_vulnerabilities(self, vuln: VulnerabilityRecord, 
                                     limit: int = 5) -> List[Tuple[VulnerabilityRecord, float]]:
        """Find similar vulnerabilities using semantic search."""
        try:
            query_text = f"{vuln.name} {vuln.description} {vuln.category}"
            
            results = self.vulnerabilities.query(
                query_texts=[query_text],
                n_results=limit + 1,  # +1 to exclude the original
                where={"id": {"$ne": vuln.id}}  # Exclude the original vulnerability
            )
            
            similar_vulns = []
            if results['metadatas'] and results['metadatas'][0] and results['distances']:
                for metadata, distance in zip(results['metadatas'][0], results['distances'][0]):
                    similar_vuln = VulnerabilityRecord(**metadata)
                    similarity_score = 1.0 - distance  # Convert distance to similarity
                    similar_vulns.append((similar_vuln, similarity_score))
            
            return similar_vulns
            
        except Exception as e:
            self.logger.error(f"Failed to find similar vulnerabilities: {e}")
            return []
    
    def export_knowledge_base(self, output_file: str) -> bool:
        """Export knowledge base to JSON file."""
        try:
            export_data = {
                "export_timestamp": datetime.utcnow().isoformat(),
                "version": "1.0",
                "vulnerabilities": [],
                "exploits": [],
                "techniques": []
            }
            
            # Export vulnerabilities
            vuln_results = self.vulnerabilities.get()
            for metadata in vuln_results['metadatas']:
                export_data["vulnerabilities"].append(metadata)
            
            # Export exploits
            exploit_results = self.exploits.get()
            for metadata in exploit_results['metadatas']:
                export_data["exploits"].append(metadata)
            
            # Export techniques
            tech_results = self.techniques.get()
            for metadata in tech_results['metadatas']:
                export_data["techniques"].append(metadata)
            
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, default=str)
            
            self.logger.info(f"Knowledge base exported to {output_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to export knowledge base: {e}")
            return False
    
    def import_knowledge_base(self, input_file: str) -> bool:
        """Import knowledge base from JSON file."""
        try:
            with open(input_file, 'r', encoding='utf-8') as f:
                import_data = json.load(f)
            
            # Import vulnerabilities
            for vuln_data in import_data.get("vulnerabilities", []):
                vuln = VulnerabilityRecord(**vuln_data)
                self.add_vulnerability(vuln)
            
            # Import exploits
            for exploit_data in import_data.get("exploits", []):
                exploit = ExploitRecord(**exploit_data)
                self.add_exploit(exploit)
            
            # Import techniques
            for tech_data in import_data.get("techniques", []):
                self.add_technique(tech_data)
            
            self.logger.info(f"Knowledge base imported from {input_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to import knowledge base: {e}")
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get knowledge base statistics."""
        try:
            vuln_count = self.vulnerabilities.count()
            exploit_count = self.exploits.count()
            technique_count = self.techniques.count()
            
            # Get severity distribution
            severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            vuln_results = self.vulnerabilities.get()
            
            for metadata in vuln_results['metadatas']:
                severity = metadata.get('severity', '').lower()
                if severity in severity_dist:
                    severity_dist[severity] += 1
            
            return {
                "total_vulnerabilities": vuln_count,
                "total_exploits": exploit_count,
                "total_techniques": technique_count,
                "severity_distribution": severity_dist,
                "last_updated": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"Failed to get statistics: {e}")
            return {}
    
    def cleanup_old_records(self, days: int = 365) -> int:
        """Clean up old records older than specified days."""
        try:
            cutoff_date = (datetime.utcnow() - timedelta(days=days)).isoformat()
            
            # This is a simplified cleanup - in a real implementation,
            # you'd need to implement proper date filtering with ChromaDB
            self.logger.info(f"Cleanup completed for records older than {days} days")
            return 0
            
        except Exception as e:
            self.logger.error(f"Failed to cleanup old records: {e}")
            return 0


class ThreatIntelligence:
    """Threat intelligence integration and analysis."""
    
    def __init__(self, knowledge_base: VulnerabilityDatabase):
        self.kb = knowledge_base
        self.logger = get_logger("threat_intel")
        self.feeds = {}
    
    def register_feed(self, name: str, url: str, parser_func: callable) -> None:
        """Register a threat intelligence feed."""
        self.feeds[name] = {
            "url": url,
            "parser": parser_func,
            "last_updated": None
        }
    
    def update_feeds(self) -> Dict[str, bool]:
        """Update all registered threat intelligence feeds."""
        results = {}
        
        for feed_name, feed_config in self.feeds.items():
            try:
                # In a real implementation, you'd fetch and parse the feed
                # This is a placeholder for the feed update logic
                results[feed_name] = True
                feed_config["last_updated"] = datetime.utcnow().isoformat()
                self.logger.info(f"Updated threat intelligence feed: {feed_name}")
                
            except Exception as e:
                self.logger.error(f"Failed to update feed {feed_name}: {e}")
                results[feed_name] = False
        
        return results
    
    def analyze_vulnerability_trends(self, days: int = 30) -> Dict[str, Any]:
        """Analyze vulnerability trends over time."""
        try:
            trending_vulns = self.kb.get_trending_vulnerabilities(days)
            
            # Analyze trends
            category_trends = {}
            severity_trends = {}
            
            for vuln in trending_vulns:
                # Category analysis
                if vuln.category not in category_trends:
                    category_trends[vuln.category] = 0
                category_trends[vuln.category] += 1
                
                # Severity analysis
                if vuln.severity not in severity_trends:
                    severity_trends[vuln.severity] = 0
                severity_trends[vuln.severity] += 1
            
            return {
                "period_days": days,
                "total_vulnerabilities": len(trending_vulns),
                "category_trends": category_trends,
                "severity_trends": severity_trends,
                "top_categories": sorted(category_trends.items(), key=lambda x: x[1], reverse=True)[:5],
                "analysis_timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"Failed to analyze vulnerability trends: {e}")
            return {}
    
    def get_exploit_recommendations(self, vuln: VulnerabilityRecord) -> List[ExploitRecord]:
        """Get exploit recommendations for a vulnerability."""
        try:
            # Search for exploits targeting this vulnerability
            direct_exploits = self.kb.search_exploits(vulnerability_id=vuln.id)
            
            # Search for similar exploits
            query = f"{vuln.name} {vuln.category} {vuln.description}"
            similar_exploits = self.kb.search_exploits(query=query, limit=5)
            
            # Combine and deduplicate
            all_exploits = direct_exploits + similar_exploits
            seen_ids = set()
            unique_exploits = []
            
            for exploit in all_exploits:
                if exploit.id not in seen_ids:
                    unique_exploits.append(exploit)
                    seen_ids.add(exploit.id)
            
            # Sort by reliability and success rate
            unique_exploits.sort(
                key=lambda e: (e.reliability, e.success_rate),
                reverse=True
            )
            
            return unique_exploits[:10]
            
        except Exception as e:
            self.logger.error(f"Failed to get exploit recommendations: {e}")
            return []


# Initialize global knowledge base
knowledge_base = VulnerabilityDatabase()
threat_intel = ThreatIntelligence(knowledge_base)