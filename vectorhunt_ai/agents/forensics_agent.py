"""
Forensics Agent for VectorHunt AI.
Handles digital forensics, memory analysis, file analysis, and evidence collection.
"""

import asyncio
import os
import hashlib
import json
from typing import Dict, List, Any, Optional
from datetime import datetime
from dataclasses import dataclass
from pathlib import Path

from .base_agent import BaseAgent, AgentTask, AgentCapability, AgentStatus
from ..tools.core_tools import VolatilityAnalyzer, GDBAnalyzer, BinwalkAnalyzer, FileOperations
from ..database import database_manager
from ..utils.logging import get_logger


@dataclass
class EvidenceItem:
    """Digital evidence item."""
    id: str
    type: str
    source: str
    hash_value: str
    collected_at: str
    metadata: Dict[str, Any]


@dataclass
class TimelineEvent:
    """Timeline event for forensic analysis."""
    timestamp: str
    event_type: str
    description: str
    source: str
    evidence_id: str


class ForensicsAgent(BaseAgent):
    """
    Digital Forensics Agent.
    Performs memory analysis, file forensics, timeline reconstruction, and evidence collection.
    """

    def __init__(self, agent_id: str = None):
        super().__init__(agent_id, "ForensicsAgent")
        self.capabilities = [
            AgentCapability.FORENSICS,
            AgentCapability.ANALYSIS,
            AgentCapability.RESEARCH,
            AgentCapability.THREAT_INTELLIGENCE
        ]

        # Initialize forensics tools
        self.volatility_analyzer = VolatilityAnalyzer()
        self.gdb_analyzer = GDBAnalyzer()
        self.binwalk_analyzer = BinwalkAnalyzer()
        self.file_ops = FileOperations()

        # Forensics-specific attributes
        self.evidence_store: Dict[str, EvidenceItem] = {}
        self.timeline_events: List[TimelineEvent] = []
        self.analysis_results: Dict[str, Any] = {}

        # Evidence storage
        self.evidence_dir = "evidence"
        os.makedirs(self.evidence_dir, exist_ok=True)

        # Chain of custody
        self.chain_of_custody: List[Dict[str, Any]] = []

        self.logger.info("ForensicsAgent initialized with comprehensive digital forensics capabilities")

    def get_capabilities(self) -> List[AgentCapability]:
        """Return forensics capabilities."""
        return self.capabilities

    async def execute_task(self, task: AgentTask) -> Dict[str, Any]:
        """Execute forensics task."""
        task_type = task.parameters.get('type', 'memory_analysis')

        task_handlers = {
            'memory_analysis': self._execute_memory_analysis,
            'file_analysis': self._execute_file_analysis,
            'timeline_reconstruction': self._execute_timeline_reconstruction,
            'evidence_collection': self._execute_evidence_collection,
            'artifact_extraction': self._execute_artifact_extraction,
            'hash_verification': self._execute_hash_verification,
            'comprehensive_forensics': self._execute_comprehensive_forensics,
            'forensic_report': self._execute_forensic_report,
        }

        handler = task_handlers.get(task_type)
        if not handler:
            raise ValueError(f"Unknown forensics task type: {task_type}")

        return await handler(task)

    async def _execute_memory_analysis(self, task: AgentTask) -> Dict[str, Any]:
        """Execute memory forensics analysis."""
        memory_file = task.parameters.get('memory_file')
        profile = task.parameters.get('profile', '')
        plugins = task.parameters.get('plugins', ['pslist', 'netscan', 'cmdline'])

        if not memory_file or not os.path.exists(memory_file):
            raise ValueError("Valid memory file path required")

        self.logger.info(f"Performing memory analysis on {memory_file}")

        results = {
            'memory_file': memory_file,
            'profile': profile,
            'analysis_results': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Run multiple Volatility plugins
        for plugin in plugins:
            try:
                plugin_result = await self.volatility_analyzer.analyze_memory(
                    memory_file=memory_file,
                    plugin=plugin,
                    profile=profile,
                    additional_args='',
                    timeout=300
                )

                results['analysis_results'][plugin] = {
                    'success': plugin_result.get('success', False),
                    'output': plugin_result.get('analysis_results', ''),
                    'error': plugin_result.get('stderr', '')
                }

                # Store as evidence
                await self._store_evidence(
                    content=plugin_result.get('analysis_results', ''),
                    evidence_type=f'memory_{plugin}',
                    source=memory_file,
                    metadata={'plugin': plugin, 'profile': profile}
                )

            except Exception as e:
                self.logger.error(f"Memory analysis plugin {plugin} failed: {e}")
                results['analysis_results'][plugin] = {'success': False, 'error': str(e)}

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_memory_analysis(results)

        return results

    async def _execute_file_analysis(self, task: AgentTask) -> Dict[str, Any]:
        """Execute file forensics analysis."""
        file_path = task.parameters.get('file_path')
        analysis_types = task.parameters.get('analysis_types', ['metadata', 'signatures', 'strings'])

        if not file_path or not os.path.exists(file_path):
            raise ValueError("Valid file path required")

        self.logger.info(f"Performing file analysis on {file_path}")

        results = {
            'file_path': file_path,
            'file_hash': self._calculate_file_hash(file_path),
            'analysis_results': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # File metadata analysis
        if 'metadata' in analysis_types:
            results['analysis_results']['metadata'] = self._analyze_file_metadata(file_path)

        # Binwalk signature analysis
        if 'signatures' in analysis_types:
            try:
                binwalk_result = await self.binwalk_analyzer.analyze_file(
                    file_path=file_path,
                    extract=False,
                    additional_args='',
                    timeout=300
                )
                results['analysis_results']['signatures'] = binwalk_result
            except Exception as e:
                results['analysis_results']['signatures'] = {'success': False, 'error': str(e)}

        # Strings analysis
        if 'strings' in analysis_types:
            results['analysis_results']['strings'] = self._extract_strings(file_path)

        # GDB analysis for binaries
        if 'binary' in analysis_types and self._is_binary_file(file_path):
            try:
                gdb_result = await self.gdb_analyzer.analyze_binary(
                    binary=file_path,
                    commands='info functions\nquit',
                    script_file='',
                    additional_args='',
                    timeout=300
                )
                results['analysis_results']['binary_analysis'] = gdb_result
            except Exception as e:
                results['analysis_results']['binary_analysis'] = {'success': False, 'error': str(e)}

        # Store file as evidence
        await self._store_evidence(
            content=str(results),
            evidence_type='file_analysis',
            source=file_path,
            metadata={'analysis_types': analysis_types}
        )

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_file_analysis(results)

        return results

    async def _execute_timeline_reconstruction(self, task: AgentTask) -> Dict[str, Any]:
        """Execute timeline reconstruction."""
        sources = task.parameters.get('sources', [])
        time_range = task.parameters.get('time_range', {})

        if not sources:
            raise ValueError("Timeline sources required")

        self.logger.info(f"Reconstructing timeline from {len(sources)} sources")

        results = {
            'sources': sources,
            'time_range': time_range,
            'timeline_events': [],
            'start_time': datetime.utcnow().isoformat()
        }

        # Collect timeline events from various sources
        for source in sources:
            if os.path.exists(source):
                events = await self._extract_timeline_from_source(source)
                results['timeline_events'].extend(events)
                self.timeline_events.extend(events)

        # Sort events by timestamp
        results['timeline_events'].sort(key=lambda x: x['timestamp'])

        # Filter by time range if specified
        if time_range:
            start_time = time_range.get('start')
            end_time = time_range.get('end')
            if start_time and end_time:
                filtered_events = [
                    event for event in results['timeline_events']
                    if start_time <= event['timestamp'] <= end_time
                ]
                results['timeline_events'] = filtered_events

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_timeline(results)

        return results

    async def _execute_evidence_collection(self, task: AgentTask) -> Dict[str, Any]:
        """Execute evidence collection."""
        targets = task.parameters.get('targets', [])
        collection_methods = task.parameters.get('collection_methods', ['file_copy', 'metadata'])

        if not targets:
            raise ValueError("Evidence collection targets required")

        self.logger.info(f"Collecting evidence from {len(targets)} targets")

        results = {
            'targets': targets,
            'collection_methods': collection_methods,
            'collected_evidence': [],
            'start_time': datetime.utcnow().isoformat()
        }

        for target in targets:
            if os.path.exists(target):
                evidence_items = await self._collect_evidence_from_target(
                    target, collection_methods
                )
                results['collected_evidence'].extend(evidence_items)

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_evidence_collection(results)

        return results

    async def _execute_artifact_extraction(self, task: AgentTask) -> Dict[str, Any]:
        """Execute artifact extraction."""
        source = task.parameters.get('source')
        artifact_types = task.parameters.get('artifact_types', ['files', 'registry', 'logs'])

        if not source or not os.path.exists(source):
            raise ValueError("Valid source path required")

        self.logger.info(f"Extracting artifacts from {source}")

        results = {
            'source': source,
            'artifact_types': artifact_types,
            'extracted_artifacts': {},
            'start_time': datetime.utcnow().isoformat()
        }

        for artifact_type in artifact_types:
            try:
                artifacts = await self._extract_artifacts_by_type(source, artifact_type)
                results['extracted_artifacts'][artifact_type] = artifacts

                # Store artifacts as evidence
                for artifact in artifacts:
                    await self._store_evidence(
                        content=str(artifact),
                        evidence_type=f'artifact_{artifact_type}',
                        source=source,
                        metadata={'artifact_type': artifact_type}
                    )

            except Exception as e:
                self.logger.error(f"Artifact extraction failed for {artifact_type}: {e}")
                results['extracted_artifacts'][artifact_type] = {'success': False, 'error': str(e)}

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_artifact_extraction(results)

        return results

    async def _execute_hash_verification(self, task: AgentTask) -> Dict[str, Any]:
        """Execute hash verification for integrity checking."""
        files = task.parameters.get('files', [])
        expected_hashes = task.parameters.get('expected_hashes', {})

        if not files:
            raise ValueError("Files for hash verification required")

        self.logger.info(f"Verifying hashes for {len(files)} files")

        results = {
            'files': files,
            'verification_results': {},
            'start_time': datetime.utcnow().isoformat()
        }

        for file_path in files:
            if os.path.exists(file_path):
                calculated_hash = self._calculate_file_hash(file_path)
                expected_hash = expected_hashes.get(file_path, '')

                verification = {
                    'file_path': file_path,
                    'calculated_hash': calculated_hash,
                    'expected_hash': expected_hash,
                    'match': calculated_hash == expected_hash if expected_hash else None
                }

                results['verification_results'][file_path] = verification
            else:
                results['verification_results'][file_path] = {
                    'error': 'File not found'
                }

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_hash_verification(results)

        return results

    async def _execute_comprehensive_forensics(self, task: AgentTask) -> Dict[str, Any]:
        """Execute comprehensive forensic analysis."""
        target = task.parameters.get('target')
        analysis_scope = task.parameters.get('scope', ['memory', 'files', 'timeline'])

        if not target:
            raise ValueError("Target for comprehensive forensics required")

        self.logger.info(f"Performing comprehensive forensics on {target}")

        results = {
            'target': target,
            'analysis_scope': analysis_scope,
            'phases': {},
            'start_time': datetime.utcnow().isoformat()
        }

        # Phase 1: Evidence Collection
        if 'evidence' in analysis_scope:
            evidence_results = await self._execute_evidence_collection(
                AgentTask(id=str(uuid.uuid4()), name="evidence_collection",
                         parameters={'targets': [target], 'collection_methods': ['file_copy', 'metadata']})
            )
            results['phases']['evidence_collection'] = evidence_results

        # Phase 2: Memory Analysis
        if 'memory' in analysis_scope and self._has_memory_files(target):
            memory_files = self._find_memory_files(target)
            for mem_file in memory_files:
                mem_results = await self._execute_memory_analysis(
                    AgentTask(id=str(uuid.uuid4()), name="memory_analysis",
                             parameters={'memory_file': mem_file})
                )
                results['phases'][f'memory_analysis_{mem_file}'] = mem_results

        # Phase 3: File Analysis
        if 'files' in analysis_scope:
            file_results = await self._execute_file_analysis(
                AgentTask(id=str(uuid.uuid4()), name="file_analysis",
                         parameters={'file_path': target, 'analysis_types': ['metadata', 'signatures']})
            )
            results['phases']['file_analysis'] = file_results

        # Phase 4: Timeline Reconstruction
        if 'timeline' in analysis_scope:
            timeline_results = await self._execute_timeline_reconstruction(
                AgentTask(id=str(uuid.uuid4()), name="timeline_reconstruction",
                         parameters={'sources': [target]})
            )
            results['phases']['timeline_reconstruction'] = timeline_results

        # Phase 5: Artifact Extraction
        if 'artifacts' in analysis_scope:
            artifact_results = await self._execute_artifact_extraction(
                AgentTask(id=str(uuid.uuid4()), name="artifact_extraction",
                         parameters={'source': target})
            )
            results['phases']['artifact_extraction'] = artifact_results

        results['end_time'] = datetime.utcnow().isoformat()
        results['summary'] = self._summarize_comprehensive_forensics(results)

        return results

    async def _execute_forensic_report(self, task: AgentTask) -> Dict[str, Any]:
        """Generate forensic report."""
        analysis_results = task.parameters.get('analysis_results', {})
        report_format = task.parameters.get('format', 'detailed')

        self.logger.info("Generating forensic report")

        report = {
            'report_type': 'Digital Forensics Analysis',
            'generated_at': datetime.utcnow().isoformat(),
            'target': analysis_results.get('target'),
            'executive_summary': self._generate_forensic_executive_summary(analysis_results),
            'methodology': self._generate_forensic_methodology(analysis_results),
            'findings': self._compile_forensic_findings(analysis_results),
            'evidence_summary': self._generate_evidence_summary(),
            'timeline': self.timeline_events,
            'conclusions': self._generate_forensic_conclusions(analysis_results),
            'recommendations': self._generate_forensic_recommendations(analysis_results)
        }

        return report

    # Helper methods

    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA256 hash of file."""
        sha256 = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            self.logger.error(f"Hash calculation failed for {file_path}: {e}")
            return ''

    def _analyze_file_metadata(self, file_path: str) -> Dict[str, Any]:
        """Analyze file metadata."""
        try:
            stat = os.stat(file_path)
            return {
                'file_path': file_path,
                'size': stat.st_size,
                'created': datetime.fromtimestamp(stat.st_ctime).isoformat(),
                'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                'accessed': datetime.fromtimestamp(stat.st_atime).isoformat(),
                'permissions': oct(stat.st_mode),
                'file_type': self._determine_file_type(file_path)
            }
        except Exception as e:
            return {'error': str(e)}

    def _extract_strings(self, file_path: str) -> Dict[str, Any]:
        """Extract strings from file."""
        try:
            # Simple string extraction (in production, use strings tool)
            with open(file_path, 'rb') as f:
                data = f.read()

            strings = []
            current_string = b''

            for byte in data:
                if 32 <= byte <= 126:  # Printable ASCII
                    current_string += bytes([byte])
                else:
                    if len(current_string) >= 4:  # Minimum string length
                        strings.append(current_string.decode('ascii', errors='ignore'))
                    current_string = b''

            return {
                'total_strings': len(strings),
                'sample_strings': strings[:50],  # First 50 strings
                'longest_string': max(strings, key=len) if strings else ''
            }
        except Exception as e:
            return {'error': str(e)}

    def _is_binary_file(self, file_path: str) -> bool:
        """Check if file is binary."""
        try:
            with open(file_path, 'rb') as f:
                chunk = f.read(1024)
                return b'\x00' in chunk  # Simple binary check
        except:
            return False

    def _determine_file_type(self, file_path: str) -> str:
        """Determine file type."""
        try:
            import magic
            return magic.from_file(file_path)
        except:
            # Fallback to extension-based detection
            ext = Path(file_path).suffix.lower()
            return f"Unknown ({ext})" if ext else "Unknown"

    async def _extract_timeline_from_source(self, source: str) -> List[Dict[str, Any]]:
        """Extract timeline events from source."""
        events = []

        try:
            if os.path.isfile(source):
                # Extract file timeline events
                stat = os.stat(source)
                events.extend([
                    {
                        'timestamp': datetime.fromtimestamp(stat.st_ctime).isoformat(),
                        'event_type': 'file_created',
                        'description': f'File {source} created',
                        'source': source,
                        'evidence_id': str(uuid.uuid4())
                    },
                    {
                        'timestamp': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                        'event_type': 'file_modified',
                        'description': f'File {source} modified',
                        'source': source,
                        'evidence_id': str(uuid.uuid4())
                    }
                ])
        except Exception as e:
            self.logger.error(f"Timeline extraction failed for {source}: {e}")

        return events

    async def _collect_evidence_from_target(self, target: str, methods: List[str]) -> List[Dict[str, Any]]:
        """Collect evidence from target."""
        evidence_items = []

        for method in methods:
            try:
                if method == 'file_copy':
                    # Copy file to evidence store
                    evidence_path = await self._store_evidence_file(target)
                    if evidence_path:
                        evidence_items.append({
                            'method': method,
                            'source': target,
                            'evidence_path': evidence_path,
                            'collected_at': datetime.utcnow().isoformat()
                        })

                elif method == 'metadata':
                    # Collect metadata
                    metadata = self._analyze_file_metadata(target)
                    evidence_items.append({
                        'method': method,
                        'source': target,
                        'metadata': metadata,
                        'collected_at': datetime.utcnow().isoformat()
                    })

            except Exception as e:
                self.logger.error(f"Evidence collection failed for {target} with method {method}: {e}")

        return evidence_items

    async def _extract_artifacts_by_type(self, source: str, artifact_type: str) -> List[Dict[str, Any]]:
        """Extract artifacts by type."""
        artifacts = []

        if artifact_type == 'files':
            # Extract file artifacts
            if os.path.isdir(source):
                for root, dirs, files in os.walk(source):
                    for file in files:
                        file_path = os.path.join(root, file)
                        artifacts.append({
                            'type': 'file',
                            'path': file_path,
                            'metadata': self._analyze_file_metadata(file_path)
                        })

        elif artifact_type == 'logs':
            # Extract log files
            if os.path.isdir(source):
                for root, dirs, files in os.walk(source):
                    for file in files:
                        if file.endswith(('.log', '.txt')):
                            file_path = os.path.join(root, file)
                            artifacts.append({
                                'type': 'log_file',
                                'path': file_path,
                                'size': os.path.getsize(file_path)
                            })

        return artifacts

    async def _store_evidence(self, content: str, evidence_type: str, source: str,
                            metadata: Dict[str, Any]) -> str:
        """Store evidence item."""
        evidence_id = str(uuid.uuid4())
        hash_value = hashlib.sha256(content.encode()).hexdigest()

        evidence_item = EvidenceItem(
            id=evidence_id,
            type=evidence_type,
            source=source,
            hash_value=hash_value,
            collected_at=datetime.utcnow().isoformat(),
            metadata=metadata
        )

        self.evidence_store[evidence_id] = evidence_item

        # Save to file
        evidence_file = os.path.join(self.evidence_dir, f"{evidence_id}.json")
        with open(evidence_file, 'w') as f:
            json.dump({
                'evidence_item': evidence_item.__dict__,
                'content': content
            }, f, indent=2, default=str)

        # Update chain of custody
        self._update_chain_of_custody(evidence_id, 'collected', f"Evidence collected from {source}")

        return evidence_id

    async def _store_evidence_file(self, file_path: str) -> Optional[str]:
        """Store evidence file by copying it."""
        try:
            evidence_id = str(uuid.uuid4())
            evidence_file = os.path.join(self.evidence_dir, f"{evidence_id}_{os.path.basename(file_path)}")

            # Copy file
            import shutil
            shutil.copy2(file_path, evidence_file)

            # Calculate hash
            hash_value = self._calculate_file_hash(evidence_file)

            # Store metadata
            evidence_item = EvidenceItem(
                id=evidence_id,
                type='file_copy',
                source=file_path,
                hash_value=hash_value,
                collected_at=datetime.utcnow().isoformat(),
                metadata={'original_path': file_path}
            )

            self.evidence_store[evidence_id] = evidence_item

            # Update chain of custody
            self._update_chain_of_custody(evidence_id, 'copied', f"File copied from {file_path}")

            return evidence_file

        except Exception as e:
            self.logger.error(f"Evidence file storage failed: {e}")
            return None

    def _update_chain_of_custody(self, evidence_id: str, action: str, description: str) -> None:
        """Update chain of custody."""
        custody_entry = {
            'evidence_id': evidence_id,
            'timestamp': datetime.utcnow().isoformat(),
            'action': action,
            'description': description,
            'agent_id': self.id
        }
        self.chain_of_custody.append(custody_entry)

    def _has_memory_files(self, target: str) -> bool:
        """Check if target has memory files."""
        if os.path.isdir(target):
            for file in os.listdir(target):
                if file.endswith(('.mem', '.dmp', '.raw')):
                    return True
        return False

    def _find_memory_files(self, target: str) -> List[str]:
        """Find memory files in target."""
        memory_files = []
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                for file in files:
                    if file.endswith(('.mem', '.dmp', '.raw')):
                        memory_files.append(os.path.join(root, file))
        return memory_files

    # Summary methods

    def _summarize_memory_analysis(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize memory analysis results."""
        analysis_results = results.get('analysis_results', {})
        successful_plugins = sum(1 for r in analysis_results.values() if r.get('success'))

        return {
            'total_plugins': len(analysis_results),
            'successful_plugins': successful_plugins,
            'success_rate': successful_plugins / len(analysis_results) if analysis_results else 0
        }

    def _summarize_file_analysis(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize file analysis results."""
        analysis_results = results.get('analysis_results', {})

        return {
            'file_hash': results.get('file_hash'),
            'analysis_types_performed': list(analysis_results.keys()),
            'metadata_extracted': bool(analysis_results.get('metadata')),
            'signatures_found': len(analysis_results.get('signatures', {}).get('signatures', []))
        }

    def _summarize_timeline(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize timeline results."""
        events = results.get('timeline_events', [])

        return {
            'total_events': len(events),
            'event_types': list(set(e['event_type'] for e in events)),
            'time_range': {
                'earliest': min(events, key=lambda x: x['timestamp'])['timestamp'] if events else None,
                'latest': max(events, key=lambda x: x['timestamp'])['timestamp'] if events else None
            }
        }

    def _summarize_evidence_collection(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize evidence collection."""
        collected = results.get('collected_evidence', [])

        return {
            'total_evidence_items': len(collected),
            'collection_methods_used': list(set(item.get('method') for item in collected)),
            'targets_processed': len(results.get('targets', []))
        }

    def _summarize_artifact_extraction(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize artifact extraction."""
        extracted = results.get('extracted_artifacts', {})

        return {
            'artifact_types_extracted': list(extracted.keys()),
            'total_artifacts': sum(len(artifacts) for artifacts in extracted.values() if isinstance(artifacts, list))
        }

    def _summarize_hash_verification(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize hash verification."""
        verification_results = results.get('verification_results', {})
        matches = sum(1 for r in verification_results.values() if r.get('match') is True)
        mismatches = sum(1 for r in verification_results.values() if r.get('match') is False)

        return {
            'files_verified': len(verification_results),
            'matches': matches,
            'mismatches': mismatches,
            'verification_rate': matches / len(verification_results) if verification_results else 0
        }

    def _summarize_comprehensive_forensics(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Summarize comprehensive forensics."""
        phases = results.get('phases', {})

        return {
            'phases_completed': len(phases),
            'analysis_scope': results.get('analysis_scope'),
            'evidence_collected': len(self.evidence_store),
            'timeline_events': len(self.timeline_events)
        }

    # Report generation methods

    def _generate_forensic_executive_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate forensic executive summary."""
        return {
            'overview': f"Digital forensics analysis completed for {results.get('target', 'target')}",
            'key_findings': [
                f"Collected {len(self.evidence_store)} evidence items",
                f"Reconstructed timeline with {len(self.timeline_events)} events"
            ],
            'analysis_scope': results.get('analysis_scope', []),
            'conclusions': "Forensic analysis provides critical insights into security incidents"
        }

    def _generate_forensic_methodology(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate forensic methodology."""
        return {
            'approach': 'Systematic digital forensics following industry standards',
            'tools_used': ['Volatility', 'Binwalk', 'GDB', 'Custom analysis scripts'],
            'standards_followed': ['NIST Digital Forensics', 'Chain of custody maintained'],
            'scope': results.get('analysis_scope', [])
        }

    def _compile_forensic_findings(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Compile forensic findings."""
        return {
            'evidence_summary': self._generate_evidence_summary(),
            'timeline_analysis': self.timeline_events,
            'artifact_analysis': results.get('phases', {}).get('artifact_extraction', {}),
            'memory_analysis': results.get('phases', {}).get('memory_analysis', {})
        }

    def _generate_evidence_summary(self) -> Dict[str, Any]:
        """Generate evidence summary."""
        return {
            'total_evidence_items': len(self.evidence_store),
            'evidence_types': list(set(item.type for item in self.evidence_store.values())),
            'chain_of_custody_entries': len(self.chain_of_custody)
        }

    def _generate_forensic_conclusions(self, results: Dict[str, Any]) -> List[str]:
        """Generate forensic conclusions."""
        return [
            "Digital evidence has been properly collected and preserved",
            "Timeline reconstruction provides chronological understanding of events",
            "Analysis reveals potential security incidents and system compromise indicators"
        ]

    def _generate_forensic_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Generate forensic recommendations."""
        return [
            "Preserve all collected evidence in secure storage",
            "Document findings in detailed incident report",
            "Consider involving law enforcement if criminal activity is suspected",
            "Implement preventive measures to avoid similar incidents"
        ]