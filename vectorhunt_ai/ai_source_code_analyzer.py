"""
AI-Powered Source Code Security Analyzer for VectorHunt AI.
Comprehensive static application security testing (SAST) with GEMMA 27B integration.
"""

import asyncio
import json
import re
import subprocess
import tempfile
import os
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import hashlib

try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False

try:
    from transformers import pipeline, AutoTokenizer, AutoModel
    import torch
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False

from .utils.logging import get_logger
from .ai_vulnerability_detector import AIVulnerabilityDetector

logger = get_logger("ai_source_code_analyzer")


@dataclass
class CodeAnalysisResult:
    """Result of comprehensive code analysis"""
    file_path: str
    language: str
    vulnerabilities: List[Dict[str, Any]]
    dependencies: List[Dict[str, Any]]
    code_quality_score: float
    security_score: float
    complexity_metrics: Dict[str, Any]
    ai_insights: Dict[str, Any]
    recommendations: List[str]
    analysis_timestamp: datetime
    analysis_duration: float


@dataclass
class DependencyVulnerability:
    """Dependency vulnerability information"""
    package: str
    version: str
    vulnerability_id: str
    severity: str
    description: str
    cvss_score: float
    fix_available: bool
    fixed_version: Optional[str] = None


class AISourceCodeAnalyzer:
    """
    Advanced AI-powered source code security analyzer.
    Combines multiple SAST tools with GEMMA 27B analysis for comprehensive security assessment.
    """

    def __init__(self):
        self.ai_detector = AIVulnerabilityDetector()

        # SAST tool configurations
        self.sast_tools = {
            'bandit': {'python': 'bandit -f json -r {path}'},
            'eslint': {'javascript': 'eslint --format json {path}'},
            'semgrep': {'python': 'semgrep --config auto --json {path}',
                       'javascript': 'semgrep --config auto --json {path}',
                       'java': 'semgrep --config auto --json {path}'},
            'spotbugs': {'java': 'spotbugs -textui -output {output} {path}'},
            'brakeman': {'ruby': 'brakeman -f json {path}'},
            'golangci-lint': {'go': 'golangci-lint run --out-format json {path}'},
            'clippy': {'rust': 'cargo clippy --message-format json {path}'},
            'phpstan': {'php': 'phpstan analyse --error-format=json {path}'}
        }

        # Neural models for code analysis
        self.code_models = {}
        self._initialize_neural_models()

        logger.info("AI Source Code Analyzer initialized")

    def _initialize_neural_models(self) -> None:
        """Initialize neural models for code analysis"""
        if not TRANSFORMERS_AVAILABLE:
            logger.warning("Transformers not available, neural code analysis disabled")
            return

        try:
            # Code vulnerability detection model - using fine-tuned model for better accuracy
            self.code_models['vulnerability_detector'] = pipeline(
                "text-classification",
                model="mrm8488/codebert-base-finetuned-detect-insecure-code",
                tokenizer="microsoft/codebert-base",
                device=0 if torch.cuda.is_available() else -1
            )

            # Code similarity model for clone detection
            self.code_models['code_similarity'] = AutoModel.from_pretrained(
                "microsoft/codebert-base",
                device_map="auto" if torch.cuda.is_available() else None
            )
            self.code_models['similarity_tokenizer'] = AutoTokenizer.from_pretrained(
                "microsoft/codebert-base"
            )

            # Code embeddings for semantic analysis
            self.code_models['embeddings_model'] = AutoModel.from_pretrained(
                "microsoft/codebert-base",
                device_map="auto" if torch.cuda.is_available() else None
            )
            self.code_models['embeddings_tokenizer'] = AutoTokenizer.from_pretrained(
                "microsoft/codebert-base"
            )

            # Initialize embeddings storage
            self.code_embeddings = {}
            self.embedding_cache = {}

            logger.info("Neural models for code analysis loaded")

        except Exception as e:
            logger.error(f"Failed to load neural models: {e}")

    async def analyze_codebase(self, codebase_path: str, languages: Optional[List[str]] = None,
                             include_dependencies: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive analysis of an entire codebase.

        Args:
            codebase_path: Path to the codebase directory
            languages: List of languages to analyze (None for auto-detection)
            include_dependencies: Whether to include dependency analysis

        Returns:
            Comprehensive analysis results
        """
        start_time = datetime.now()

        try:
            logger.info(f"Starting comprehensive codebase analysis: {codebase_path}")

            # Discover source files
            source_files = self._discover_source_files(codebase_path, languages)

            # Analyze each file
            file_results = []
            for file_path in source_files:
                try:
                    result = await self.analyze_file(file_path)
                    file_results.append(result)
                except Exception as e:
                    logger.error(f"Failed to analyze {file_path}: {e}")

            # Aggregate results
            aggregated = self._aggregate_results(file_results)

            # Dependency analysis
            if include_dependencies:
                dependencies = await self.analyze_dependencies(codebase_path)
                aggregated['dependencies'] = dependencies

            # AI-powered insights
            ai_insights = await self._generate_ai_insights(file_results, aggregated)
            aggregated['ai_insights'] = ai_insights

            # Overall assessment
            aggregated['overall_assessment'] = self._generate_overall_assessment(aggregated)
            aggregated['analysis_duration'] = (datetime.now() - start_time).total_seconds()

            logger.info(f"Codebase analysis completed: {len(file_results)} files analyzed")
            return aggregated

        except Exception as e:
            logger.error(f"Codebase analysis failed: {e}")
            return {
                'error': str(e),
                'analysis_duration': (datetime.now() - start_time).total_seconds()
            }

    async def analyze_file(self, file_path: str) -> CodeAnalysisResult:
        """
        Analyze a single source code file with comprehensive security assessment.
        """
        start_time = datetime.now()

        try:
            # Read file content
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                code_content = f.read()

            # Detect language
            language = self._detect_language(file_path, code_content)

            # Multi-layered analysis
            vulnerabilities = []
            vulnerabilities.extend(self._pattern_based_analysis(code_content, language))
            vulnerabilities.extend(await self._ai_based_analysis(code_content, language))
            vulnerabilities.extend(await self._sast_tool_analysis(file_path, language))

            # Code quality metrics
            quality_score, complexity_metrics = self._calculate_code_quality(code_content, language)

            # Security score
            security_score = self._calculate_security_score(vulnerabilities, quality_score)

            # AI insights using GEMMA
            ai_insights = await self._analyze_with_gemma_27b(code_content, language, vulnerabilities)

            # Generate recommendations
            recommendations = self._generate_recommendations(vulnerabilities, quality_score, language)

            analysis_duration = (datetime.now() - start_time).total_seconds()

            return CodeAnalysisResult(
                file_path=file_path,
                language=language,
                vulnerabilities=vulnerabilities,
                dependencies=[],  # Will be filled at codebase level
                code_quality_score=quality_score,
                security_score=security_score,
                complexity_metrics=complexity_metrics,
                ai_insights=ai_insights,
                recommendations=recommendations,
                analysis_timestamp=datetime.now(),
                analysis_duration=analysis_duration
            )

        except Exception as e:
            logger.error(f"File analysis failed for {file_path}: {e}")
            return CodeAnalysisResult(
                file_path=file_path,
                language="unknown",
                vulnerabilities=[],
                dependencies=[],
                code_quality_score=0.0,
                security_score=0.0,
                complexity_metrics={},
                ai_insights={'error': str(e)},
                recommendations=["Manual review required"],
                analysis_timestamp=datetime.now(),
                analysis_duration=(datetime.now() - start_time).total_seconds()
            )

    def _detect_language(self, file_path: str, content: str) -> str:
        """Detect programming language from file path and content"""
        # File extension mapping
        ext_map = {
            '.py': 'python',
            '.js': 'javascript',
            '.ts': 'typescript',
            '.java': 'java',
            '.cs': 'csharp',
            '.php': 'php',
            '.rb': 'ruby',
            '.go': 'go',
            '.rs': 'rust'
        }

        ext = Path(file_path).suffix.lower()
        if ext in ext_map:
            return ext_map[ext]

        # Content-based detection
        if re.search(r'^\s*import\s+\w+', content, re.MULTILINE):
            return 'python'
        elif re.search(r'^\s*(function|const|let|var)\s+', content, re.MULTILINE):
            return 'javascript'
        elif re.search(r'^\s*public\s+class\s+', content, re.MULTILINE):
            return 'java'
        elif re.search(r'^\s*using\s+System', content, re.MULTILINE):
            return 'csharp'

        return 'unknown'

    def _pattern_based_analysis(self, code: str, language: str) -> List[Dict[str, Any]]:
        """Pattern-based vulnerability detection"""
        vulnerabilities = []

        # Language-specific patterns
        if language == 'python':
            vulnerabilities.extend(self._analyze_python_patterns(code))
        elif language == 'javascript':
            vulnerabilities.extend(self._analyze_javascript_patterns(code))
        elif language == 'java':
            vulnerabilities.extend(self._analyze_java_patterns(code))
        elif language == 'php':
            vulnerabilities.extend(self._analyze_php_patterns(code))

        # Common patterns for all languages
        vulnerabilities.extend(self._analyze_common_patterns(code))

        return vulnerabilities

    def _analyze_python_patterns(self, code: str) -> List[Dict[str, Any]]:
        """Python-specific security patterns"""
        vulnerabilities = []

        patterns = [
            (r"eval\s*\(", "code_execution", "Use of eval() can execute arbitrary code"),
            (r"exec\s*\(", "code_execution", "Use of exec() can execute arbitrary code"),
            (r"os\.system\s*\(", "command_injection", "Direct system command execution"),
            (r"subprocess\.(call|Popen|run)\s*\(", "command_injection", "Subprocess execution with potential injection"),
            (r"pickle\.(loads|load)\s*\(", "deserialization", "Pickle deserialization can lead to code execution"),
            (r"yaml\.(load|safe_load)\s*\(", "deserialization", "YAML loading without safe_load"),
            (r"input\s*\(", "input_validation", "Use of input() without validation"),
            (r"sqlalchemy\.text\s*\(", "sql_injection", "Raw SQL execution without parameterization"),
            (r"requests\.get\s*\([^)]*\+", "ssrf", "Potential Server-Side Request Forgery"),
            (r"flask\.request\.args\[.*\]\.decode\s*\(", "path_traversal", "Potential path traversal vulnerability")
        ]

        for pattern, vuln_type, description in patterns:
            if re.search(pattern, code, re.IGNORECASE):
                vulnerabilities.append({
                    'type': vuln_type,
                    'severity': 'high' if vuln_type in ['code_execution', 'command_injection'] else 'medium',
                    'description': description,
                    'line': self._find_line_number(code, pattern),
                    'method': 'pattern_matching',
                    'confidence': 0.8
                })

        return vulnerabilities

    def _analyze_javascript_patterns(self, code: str) -> List[Dict[str, Any]]:
        """JavaScript-specific security patterns"""
        vulnerabilities = []

        patterns = [
            (r"eval\s*\(", "code_execution", "Use of eval() can execute arbitrary code"),
            (r"document\.write\s*\(", "xss", "document.write can lead to XSS"),
            (r"innerHTML\s*=\s*.*\+", "xss", "Direct innerHTML assignment with concatenation"),
            (r"location\.href\s*=\s*.*\+", "open_redirect", "Potential open redirect vulnerability"),
            (r"localStorage\.setItem\s*\(", "data_exposure", "Sensitive data stored in localStorage"),
            (r"sessionStorage\.setItem\s*\(", "data_exposure", "Sensitive data stored in sessionStorage"),
            (r"XMLHttpRequest\s*\(", "cors", "Direct XMLHttpRequest usage may bypass CORS"),
            (r"fetch\s*\([^)]*\+", "ssrf", "Potential Server-Side Request Forgery with fetch"),
            (r"require\s*\(\s*.*\+", "path_traversal", "Dynamic require with user input")
        ]

        for pattern, vuln_type, description in patterns:
            if re.search(pattern, code, re.IGNORECASE):
                vulnerabilities.append({
                    'type': vuln_type,
                    'severity': 'high' if vuln_type in ['code_execution', 'xss'] else 'medium',
                    'description': description,
                    'line': self._find_line_number(code, pattern),
                    'method': 'pattern_matching',
                    'confidence': 0.8
                })

        return vulnerabilities

    def _analyze_java_patterns(self, code: str) -> List[Dict[str, Any]]:
        """Java-specific security patterns"""
        vulnerabilities = []

        patterns = [
            (r"Runtime\.getRuntime\(\)\.exec\s*\(", "command_injection", "Direct command execution"),
            (r"ProcessBuilder\s*\(", "command_injection", "ProcessBuilder with potential injection"),
            (r"ObjectInputStream\.readObject\s*\(", "deserialization", "Object deserialization vulnerability"),
            (r"XMLDecoder\s*\(", "xxe", "XMLDecoder can lead to XXE attacks"),
            (r"PreparedStatement.*\+\s*.*\?", "sql_injection", "String concatenation in SQL query"),
            (r"request\.getParameter\s*\([^)]*\)\s*;\s*$", "input_validation", "Direct parameter usage without validation"),
            (r"FileInputStream\s*\(\s*.*\+", "path_traversal", "File access with user input concatenation")
        ]

        for pattern, vuln_type, description in patterns:
            if re.search(pattern, code, re.IGNORECASE):
                vulnerabilities.append({
                    'type': vuln_type,
                    'severity': 'high' if vuln_type in ['command_injection', 'deserialization'] else 'medium',
                    'description': description,
                    'line': self._find_line_number(code, pattern),
                    'method': 'pattern_matching',
                    'confidence': 0.8
                })

        return vulnerabilities

    def _analyze_php_patterns(self, code: str) -> List[Dict[str, Any]]:
        """PHP-specific security patterns"""
        vulnerabilities = []

        patterns = [
            (r"\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\]\s*;.*mysql_query", "sql_injection", "Direct SQL query with user input"),
            (r"eval\s*\(", "code_execution", "Use of eval() can execute arbitrary code"),
            (r"system\s*\(|exec\s*\(|shell_exec\s*\(", "command_injection", "Direct system command execution"),
            (r"include\s*\(\$_", "file_inclusion", "Dynamic file inclusion with user input"),
            (r"require\s*\(\$_", "file_inclusion", "Dynamic file inclusion with user input"),
            (r"echo\s*\$_", "xss", "Direct output of user input without sanitization"),
            (r"unserialize\s*\(\$_", "deserialization", "User input deserialization"),
            (r"preg_replace\s*\([^,]+,\s*[^,]*e\s*,", "code_execution", "preg_replace with /e modifier")
        ]

        for pattern, vuln_type, description in patterns:
            if re.search(pattern, code, re.IGNORECASE):
                vulnerabilities.append({
                    'type': vuln_type,
                    'severity': 'high' if vuln_type in ['code_execution', 'command_injection'] else 'medium',
                    'description': description,
                    'line': self._find_line_number(code, pattern),
                    'method': 'pattern_matching',
                    'confidence': 0.8
                })

        return vulnerabilities

    def _analyze_common_patterns(self, code: str) -> List[Dict[str, Any]]:
        """Common security patterns across all languages"""
        vulnerabilities = []

        patterns = [
            (r"(password|passwd|pwd)\s*=\s*[\"'][^\"']*[\"']", "hardcoded_credentials", "Hardcoded credentials detected"),
            (r"(api_key|apikey|secret)\s*=\s*[\"'][^\"']*[\"']", "hardcoded_secrets", "Hardcoded API keys or secrets"),
            (r"(token|jwt)\s*=\s*[\"'][^\"']*[\"']", "hardcoded_tokens", "Hardcoded tokens detected"),
            (r"DEBUG\s*=\s*True", "debug_enabled", "Debug mode enabled in production"),
            (r"console\.log\s*\(", "information_disclosure", "Console logging in production code"),
            (r"print\s*\(", "information_disclosure", "Print statements in production code")
        ]

        for pattern, vuln_type, description in patterns:
            matches = re.findall(pattern, code, re.IGNORECASE)
            if matches:
                vulnerabilities.append({
                    'type': vuln_type,
                    'severity': 'medium',
                    'description': description,
                    'line': self._find_line_number(code, pattern),
                    'method': 'pattern_matching',
                    'confidence': 0.9
                })

        return vulnerabilities

    def _find_line_number(self, code: str, pattern: str) -> int:
        """Find the line number of a pattern match"""
        lines = code.split('\n')
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line, re.IGNORECASE):
                return i
        return 0

    async def _ai_based_analysis(self, code: str, language: str) -> List[Dict[str, Any]]:
        """AI-based vulnerability detection using neural models"""
        vulnerabilities = []

        if not TRANSFORMERS_AVAILABLE or 'vulnerability_detector' not in self.code_models:
            return vulnerabilities

        try:
            # Use CodeBERT for vulnerability detection
            model = self.code_models['vulnerability_detector']

            # Split code into manageable chunks
            chunks = self._split_code_into_chunks(code, 512)

            for chunk in chunks:
                if len(chunk.strip()) < 10:  # Skip very small chunks
                    continue

                result = model(chunk)

                # Check if vulnerable
                if result and len(result) > 0:
                    prediction = result[0]
                    if prediction['label'] == 'LABEL_1' and prediction['score'] > 0.7:  # Vulnerable
                        vulnerabilities.append({
                            'type': 'ai_detected_vulnerability',
                            'severity': 'medium',
                            'description': f'AI model detected potential vulnerability (confidence: {prediction["score"]:.2f})',
                            'line': 0,  # Can't determine exact line
                            'method': 'neural_network',
                            'confidence': float(prediction['score'])
                        })

        except Exception as e:
            logger.error(f"AI-based analysis failed: {e}")

        return vulnerabilities

    async def _sast_tool_analysis(self, file_path: str, language: str) -> List[Dict[str, Any]]:
        """Run SAST tools for comprehensive analysis"""
        vulnerabilities = []

        # Determine which tools to run for this language
        tools_to_run = []
        for tool_name, tool_config in self.sast_tools.items():
            if language in tool_config:
                tools_to_run.append((tool_name, tool_config[language]))

        for tool_name, command_template in tools_to_run:
            try:
                # Create temporary output file for tools that need it
                with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
                    temp_output = temp_file.name

                # Format command
                command = command_template.format(path=file_path, output=temp_output)

                # Run the tool
                result = await asyncio.create_subprocess_shell(
                    command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=os.path.dirname(file_path) if os.path.dirname(file_path) else None
                )

                stdout, stderr = await result.communicate()

                # Parse results
                if result.returncode == 0 or result.returncode == 1:  # Some tools return 1 for findings
                    tool_vulns = self._parse_sast_output(tool_name, stdout.decode(), stderr.decode(), temp_output)
                    vulnerabilities.extend(tool_vulns)

                # Clean up temp file
                if os.path.exists(temp_output):
                    os.unlink(temp_output)

            except Exception as e:
                logger.debug(f"SAST tool {tool_name} failed: {e}")

        return vulnerabilities

    def _parse_sast_output(self, tool_name: str, stdout: str, stderr: str, temp_file: str) -> List[Dict[str, Any]]:
        """Parse output from SAST tools"""
        vulnerabilities = []

        try:
            # Try to read from temp file first (for tools that write to file)
            if os.path.exists(temp_file):
                with open(temp_file, 'r') as f:
                    output = f.read()
            else:
                output = stdout + stderr

            if tool_name == 'bandit':
                vulnerabilities.extend(self._parse_bandit_output(output))
            elif tool_name == 'eslint':
                vulnerabilities.extend(self._parse_eslint_output(output))
            elif tool_name == 'semgrep':
                vulnerabilities.extend(self._parse_semgrep_output(output))
            elif tool_name == 'spotbugs':
                vulnerabilities.extend(self._parse_spotbugs_output(output))
            elif tool_name == 'brakeman':
                vulnerabilities.extend(self._parse_brakeman_output(output))

        except Exception as e:
            logger.debug(f"Failed to parse {tool_name} output: {e}")

        return vulnerabilities

    def _parse_bandit_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse Bandit (Python security) output"""
        vulnerabilities = []
        try:
            data = json.loads(output)
            for result in data.get('results', []):
                for issue in result.get('issues', []):
                    vulnerabilities.append({
                        'type': issue.get('test_id', 'bandit_finding'),
                        'severity': issue.get('severity', 'medium'),
                        'description': issue.get('text', ''),
                        'line': issue.get('line_number', 0),
                        'method': 'bandit',
                        'confidence': 0.9
                    })
        except:
            pass
        return vulnerabilities

    def _parse_eslint_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse ESLint output"""
        vulnerabilities = []
        try:
            data = json.loads(output)
            for file_data in data:
                for message in file_data.get('messages', []):
                    if message.get('ruleId', '').startswith('security'):
                        vulnerabilities.append({
                            'type': 'eslint_security',
                            'severity': 'medium',
                            'description': message.get('message', ''),
                            'line': message.get('line', 0),
                            'method': 'eslint',
                            'confidence': 0.8
                        })
        except:
            pass
        return vulnerabilities

    def _parse_semgrep_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse Semgrep output"""
        vulnerabilities = []
        try:
            data = json.loads(output)
            for result in data.get('results', []):
                vulnerabilities.append({
                    'type': result.get('check_id', 'semgrep_finding'),
                    'severity': result.get('severity', 'medium'),
                    'description': result.get('message', ''),
                    'line': result.get('start', {}).get('line', 0),
                    'method': 'semgrep',
                    'confidence': 0.85
                })
        except:
            pass
        return vulnerabilities

    def _parse_spotbugs_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse SpotBugs output"""
        vulnerabilities = []
        # SpotBugs parsing would be more complex - simplified version
        lines = output.split('\n')
        for line in lines:
            if 'SECURITY' in line or 'VULNERABILITY' in line:
                vulnerabilities.append({
                    'type': 'spotbugs_security',
                    'severity': 'medium',
                    'description': line.strip(),
                    'line': 0,
                    'method': 'spotbugs',
                    'confidence': 0.8
                })
        return vulnerabilities

    def _parse_brakeman_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse Brakeman (Ruby security) output"""
        vulnerabilities = []
        try:
            data = json.loads(output)
            for warning in data.get('warnings', []):
                vulnerabilities.append({
                    'type': warning.get('warning_type', 'brakeman_finding'),
                    'severity': warning.get('confidence', 'medium'),
                    'description': warning.get('message', ''),
                    'line': warning.get('line', 0),
                    'method': 'brakeman',
                    'confidence': 0.85
                })
        except:
            pass
        return vulnerabilities

    def _split_code_into_chunks(self, code: str, max_length: int) -> List[str]:
        """Split code into manageable chunks for AI analysis"""
        lines = code.split('\n')
        chunks = []
        current_chunk = ""

        for line in lines:
            if len(current_chunk) + len(line) > max_length:
                if current_chunk:
                    chunks.append(current_chunk)
                current_chunk = line
            else:
                current_chunk += "\n" + line

        if current_chunk:
            chunks.append(current_chunk)

        return chunks

    def _calculate_code_quality(self, code: str, language: str) -> Tuple[float, Dict[str, Any]]:
        """Calculate code quality metrics"""
        metrics = {
            'lines_of_code': len(code.split('\n')),
            'characters': len(code),
            'complexity': 0,
            'maintainability_index': 0
        }

        # Calculate cyclomatic complexity (simplified)
        complexity_keywords = ['if', 'for', 'while', 'case', 'catch', '&&', '||']
        complexity = sum(code.count(keyword) for keyword in complexity_keywords)
        metrics['complexity'] = complexity

        # Simple maintainability index calculation
        maintainability = max(0, 100 - (complexity * 2) - (metrics['lines_of_code'] / 10))
        metrics['maintainability_index'] = maintainability

        # Overall quality score (0-100)
        quality_score = maintainability

        return quality_score, metrics

    def _calculate_security_score(self, vulnerabilities: List[Dict[str, Any]], quality_score: float) -> float:
        """Calculate overall security score"""
        base_score = 100.0

        # Deduct points for vulnerabilities
        severity_weights = {'critical': 20, 'high': 10, 'medium': 5, 'low': 2, 'info': 1}
        for vuln in vulnerabilities:
            weight = severity_weights.get(vuln.get('severity', 'medium'), 5)
            confidence = vuln.get('confidence', 0.5)
            base_score -= weight * confidence

        # Factor in code quality
        base_score = (base_score * 0.8) + (quality_score * 0.2)

        return max(0, min(100, base_score))

    async def _analyze_with_gemma_27b(self, code: str, language: str, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze code with GEMMA 27B for intelligent insights"""
        try:
            # Prepare analysis prompt
            vuln_summary = "\n".join([
                f"- {v['type']}: {v['description']} (severity: {v['severity']})"
                for v in vulnerabilities[:5]  # Limit to top 5
            ])

            prompt = f"""
            Analyze this {language} code for security vulnerabilities and provide intelligent insights:

            Code Sample:
            ```{language}
            {code[:2000]}...  # Truncated for analysis
            ```

            Detected Vulnerabilities:
            {vuln_summary}

            Please provide:
            1. Overall security assessment
            2. Potential attack vectors not detected by automated tools
            3. Code quality and maintainability issues
            4. Specific recommendations for security improvements
            5. Risk level assessment (Critical/High/Medium/Low)
            6. Compliance considerations

            Focus on practical security advice and actionable insights.
            """

            analysis = await self.ai_detector.analyze_with_gemma_27b(prompt, "source_code_analysis")

            return {
                'gemma_insights': analysis.get('analysis', ''),
                'risk_assessment': analysis.get('risk_level', 'Medium'),
                'key_recommendations': analysis.get('recommendations', [])[:5],
                'attack_vectors': analysis.get('attack_vectors', []),
                'confidence': analysis.get('confidence', 0.8)
            }

        except Exception as e:
            logger.error(f"GEMMA analysis failed: {e}")
            return {
                'error': str(e),
                'risk_assessment': 'Unknown',
                'key_recommendations': []
            }

    def _generate_recommendations(self, vulnerabilities: List[Dict[str, Any]], quality_score: float, language: str) -> List[str]:
        """Generate comprehensive recommendations"""
        recommendations = []

        # Vulnerability-specific recommendations
        vuln_types = set(v['type'] for v in vulnerabilities)
        for vuln_type in vuln_types:
            recs = self._get_vulnerability_recommendations(vuln_type, language)
            recommendations.extend(recs)

        # Code quality recommendations
        if quality_score < 50:
            recommendations.append("Improve code quality and maintainability through refactoring")
        if quality_score < 30:
            recommendations.append("Consider complete code rewrite for better security and maintainability")

        # Language-specific recommendations
        if language == 'python':
            recommendations.extend([
                "Use virtual environments for dependency isolation",
                "Implement proper logging instead of print statements",
                "Use type hints for better code documentation"
            ])
        elif language == 'javascript':
            recommendations.extend([
                "Implement Content Security Policy (CSP)",
                "Use HTTPS for all communications",
                "Implement proper input validation and sanitization"
            ])

        return list(set(recommendations))  # Remove duplicates

    def _get_vulnerability_recommendations(self, vuln_type: str, language: str) -> List[str]:
        """Get specific recommendations for vulnerability types"""
        recommendations = {
            'sql_injection': [
                "Use parameterized queries or prepared statements",
                "Implement input validation and sanitization",
                "Use ORM with built-in SQL injection protection"
            ],
            'xss': [
                "Implement output encoding for user-generated content",
                "Use Content Security Policy (CSP)",
                "Validate and sanitize all user inputs"
            ],
            'command_injection': [
                "Avoid shell command execution with user input",
                "Use safe APIs for system operations",
                "Implement command whitelisting"
            ],
            'code_execution': [
                "Never use eval() or exec() with user input",
                "Implement code sandboxing if dynamic execution is needed",
                "Use safe alternatives for dynamic code execution"
            ],
            'deserialization': [
                "Avoid deserializing untrusted data",
                "Implement data validation before deserialization",
                "Use safe deserialization libraries"
            ]
        }

        return recommendations.get(vuln_type, ["Implement proper input validation and security controls"])

    async def analyze_dependencies(self, codebase_path: str) -> List[DependencyVulnerability]:
        """Analyze dependencies for known vulnerabilities using OWASP and other sources"""
        vulnerabilities = []

        try:
            # Check for dependency files
            dep_files = self._find_dependency_files(codebase_path)

            for dep_file in dep_files:
                language_deps = await self._analyze_dependency_file(dep_file)
                vulnerabilities.extend(language_deps)

        except Exception as e:
            logger.error(f"Dependency analysis failed: {e}")

        return vulnerabilities

    def _find_dependency_files(self, codebase_path: str) -> List[str]:
        """Find dependency configuration files"""
        dep_files = []

        # Common dependency files
        patterns = [
            'requirements.txt', 'Pipfile', 'pyproject.toml',  # Python
            'package.json', 'yarn.lock', 'package-lock.json',  # JavaScript
            'pom.xml', 'build.gradle',  # Java
            'Gemfile', 'Gemfile.lock',  # Ruby
            'go.mod', 'go.sum',  # Go
            'Cargo.toml', 'Cargo.lock'  # Rust
        ]

        for root, dirs, files in os.walk(codebase_path):
            for file in files:
                if file in patterns:
                    dep_files.append(os.path.join(root, file))

        return dep_files

    async def _analyze_dependency_file(self, dep_file: str) -> List[DependencyVulnerability]:
        """Analyze a specific dependency file"""
        vulnerabilities = []

        try:
            filename = os.path.basename(dep_file)

            if filename == 'requirements.txt':
                vulnerabilities.extend(await self._check_python_dependencies(dep_file))
            elif filename == 'package.json':
                vulnerabilities.extend(await self._check_javascript_dependencies(dep_file))
            elif filename == 'pom.xml':
                vulnerabilities.extend(await self._check_java_dependencies(dep_file))
            elif filename == 'Gemfile':
                vulnerabilities.extend(await self._check_ruby_dependencies(dep_file))

        except Exception as e:
            logger.error(f"Failed to analyze {dep_file}: {e}")

        return vulnerabilities

    async def _check_python_dependencies(self, req_file: str) -> List[DependencyVulnerability]:
        """Check Python dependencies using Safety"""
        vulnerabilities = []

        try:
            # Run safety check
            result = await asyncio.create_subprocess_shell(
                f"safety check --file {req_file} --json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await result.communicate()

            if result.returncode == 0:
                data = json.loads(stdout.decode())
                for vuln in data.get('vulnerabilities', []):
                    vulnerabilities.append(DependencyVulnerability(
                        package=vuln.get('package', ''),
                        version=vuln.get('version', ''),
                        vulnerability_id=vuln.get('vulnerability_id', ''),
                        severity=vuln.get('severity', 'medium'),
                        description=vuln.get('description', ''),
                        cvss_score=float(vuln.get('cvss_score', 0)),
                        fix_available=bool(vuln.get('fix_available', False)),
                        fixed_version=vuln.get('fixed_version')
                    ))

        except Exception as e:
            logger.debug(f"Safety check failed: {e}")

        return vulnerabilities

    async def _check_javascript_dependencies(self, package_file: str) -> List[DependencyVulnerability]:
        """Check JavaScript dependencies using npm audit"""
        vulnerabilities = []

        try:
            # Run npm audit
            result = await asyncio.create_subprocess_shell(
                "npm audit --json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=os.path.dirname(package_file)
            )

            stdout, stderr = await result.communicate()

            if result.returncode == 0:
                data = json.loads(stdout.decode())
                for vuln_id, vuln_data in data.get('vulnerabilities', {}).items():
                    vulnerabilities.append(DependencyVulnerability(
                        package=vuln_data.get('name', ''),
                        version=vuln_data.get('version', ''),
                        vulnerability_id=vuln_id,
                        severity=vuln_data.get('severity', 'medium'),
                        description=vuln_data.get('title', ''),
                        cvss_score=0.0,  # npm audit doesn't provide CVSS
                        fix_available=bool(vuln_data.get('fixAvailable', False)),
                        fixed_version=vuln_data.get('fixedIn', '')
                    ))

        except Exception as e:
            logger.debug(f"npm audit failed: {e}")

        return vulnerabilities

    async def _check_java_dependencies(self, pom_file: str) -> List[DependencyVulnerability]:
        """Check Java dependencies using OWASP Dependency Check"""
        vulnerabilities = []

        try:
            # Run OWASP Dependency Check
            result = await asyncio.create_subprocess_shell(
                f"dependency-check --project test --scan {pom_file} --format JSON --out dependency-check.json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await result.communicate()

            if result.returncode == 0 and os.path.exists('dependency-check.json'):
                with open('dependency-check.json', 'r') as f:
                    data = json.load(f)

                for vuln in data.get('dependencies', []):
                    for vuln_item in vuln.get('vulnerabilities', []):
                        vulnerabilities.append(DependencyVulnerability(
                            package=vuln.get('fileName', ''),
                            version='',
                            vulnerability_id=vuln_item.get('name', ''),
                            severity=vuln_item.get('severity', 'medium'),
                            description=vuln_item.get('description', ''),
                            cvss_score=float(vuln_item.get('cvssScore', 0)),
                            fix_available=False
                        ))

                # Clean up
                os.unlink('dependency-check.json')

        except Exception as e:
            logger.debug(f"OWASP Dependency Check failed: {e}")

        return vulnerabilities

    async def _check_ruby_dependencies(self, gemfile: str) -> List[DependencyVulnerability]:
        """Check Ruby dependencies using bundler-audit"""
        vulnerabilities = []

        try:
            # Run bundler-audit
            result = await asyncio.create_subprocess_shell(
                "bundler-audit check --format json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=os.path.dirname(gemfile)
            )

            stdout, stderr = await result.communicate()

            if result.returncode == 0:
                data = json.loads(stdout.decode())
                for vuln in data.get('vulnerabilities', []):
                    vulnerabilities.append(DependencyVulnerability(
                        package=vuln.get('name', ''),
                        version=vuln.get('version', ''),
                        vulnerability_id=vuln.get('cve', ''),
                        severity=vuln.get('severity', 'medium'),
                        description=vuln.get('description', ''),
                        cvss_score=0.0,  # bundler-audit doesn't provide CVSS
                        fix_available=bool(vuln.get('patched_versions', [])),
                        fixed_version=str(vuln.get('patched_versions', []))
                    ))

        except Exception as e:
            logger.debug(f"bundler-audit failed: {e}")

        return vulnerabilities

    def _discover_source_files(self, codebase_path: str, languages: Optional[List[str]] = None) -> List[str]:
        """Discover source code files in the codebase"""
        source_files = []

        # File extensions for each language
        extensions = {
            'python': ['.py'],
            'javascript': ['.js', '.jsx'],
            'typescript': ['.ts', '.tsx'],
            'java': ['.java'],
            'csharp': ['.cs'],
            'php': ['.php'],
            'ruby': ['.rb'],
            'go': ['.go'],
            'rust': ['.rs']
        }

        target_extensions = set()
        if languages:
            for lang in languages:
                target_extensions.update(extensions.get(lang, []))
        else:
            # Include all supported extensions
            for ext_list in extensions.values():
                target_extensions.update(ext_list)

        for root, dirs, files in os.walk(codebase_path):
            # Skip common directories
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['node_modules', '__pycache__', 'target', 'build']]

            for file in files:
                if any(file.endswith(ext) for ext in target_extensions):
                    source_files.append(os.path.join(root, file))

        return source_files

    def _aggregate_results(self, file_results: List[CodeAnalysisResult]) -> Dict[str, Any]:
        """Aggregate results from multiple files"""
        aggregated = {
            'total_files': len(file_results),
            'languages': {},
            'total_vulnerabilities': 0,
            'vulnerability_breakdown': {},
            'average_security_score': 0,
            'average_quality_score': 0,
            'high_severity_vulnerabilities': 0,
            'files_with_vulnerabilities': 0
        }

        total_security = 0
        total_quality = 0

        for result in file_results:
            # Language breakdown
            aggregated['languages'][result.language] = aggregated['languages'].get(result.language, 0) + 1

            # Vulnerability counts
            vuln_count = len(result.vulnerabilities)
            aggregated['total_vulnerabilities'] += vuln_count

            if vuln_count > 0:
                aggregated['files_with_vulnerabilities'] += 1

            # Severity breakdown
            for vuln in result.vulnerabilities:
                severity = vuln.get('severity', 'medium')
                aggregated['vulnerability_breakdown'][severity] = aggregated['vulnerability_breakdown'].get(severity, 0) + 1

                if severity in ['high', 'critical']:
                    aggregated['high_severity_vulnerabilities'] += 1

            # Score averages
            total_security += result.security_score
            total_quality += result.code_quality_score

        if file_results:
            aggregated['average_security_score'] = total_security / len(file_results)
            aggregated['average_quality_score'] = total_quality / len(file_results)

        return aggregated

    async def _generate_ai_insights(self, file_results: List[CodeAnalysisResult], aggregated: Dict[str, Any]) -> Dict[str, Any]:
        """Generate AI-powered insights across the entire codebase"""
        try:
            # Prepare summary for GEMMA analysis
            summary = f"""
            Codebase Analysis Summary:
            - Total files: {aggregated['total_files']}
            - Languages: {', '.join(f"{lang}: {count}" for lang, count in aggregated['languages'].items())}
            - Total vulnerabilities: {aggregated['total_vulnerabilities']}
            - High severity vulnerabilities: {aggregated['high_severity_vulnerabilities']}
            - Average security score: {aggregated['average_security_score']:.1f}
            - Files with vulnerabilities: {aggregated['files_with_vulnerabilities']}

            Top vulnerability types: {', '.join(f"{k}: {v}" for k, v in list(aggregated['vulnerability_breakdown'].items())[:5])}
            """

            prompt = f"""
            Analyze this comprehensive codebase security assessment and provide strategic insights:

            {summary}

            Please provide:
            1. Overall security posture assessment
            2. Most critical security concerns
            3. Recommended prioritization strategy
            4. Architectural security recommendations
            5. Compliance and regulatory considerations
            6. Development process improvements
            7. Long-term security roadmap

            Focus on actionable strategic advice for security leadership.
            """

            analysis = await self.ai_detector.analyze_with_gemma_27b(prompt, "codebase_insights")

            return {
                'strategic_insights': analysis.get('analysis', ''),
                'risk_level': analysis.get('risk_level', 'Medium'),
                'priority_actions': analysis.get('recommendations', [])[:10],
                'compliance_considerations': analysis.get('attack_vectors', []),
                'confidence': analysis.get('confidence', 0.8)
            }

        except Exception as e:
            logger.error(f"AI insights generation failed: {e}")
            return {
                'error': str(e),
                'strategic_insights': 'AI analysis unavailable'
            }

    def _generate_overall_assessment(self, aggregated: Dict[str, Any]) -> Dict[str, Any]:
        """Generate overall security assessment"""
        assessment = {
            'risk_level': 'Low',
            'maturity_level': 'Basic',
            'recommendations': [],
            'compliance_readiness': 'Unknown'
        }

        # Determine risk level
        security_score = aggregated.get('average_security_score', 50)
        vuln_count = aggregated.get('total_vulnerabilities', 0)
        high_severity = aggregated.get('high_severity_vulnerabilities', 0)

        if security_score < 30 or high_severity > 10:
            assessment['risk_level'] = 'Critical'
        elif security_score < 50 or high_severity > 5:
            assessment['risk_level'] = 'High'
        elif security_score < 70 or vuln_count > 20:
            assessment['risk_level'] = 'Medium'
        else:
            assessment['risk_level'] = 'Low'

        # Determine maturity level
        if aggregated['total_files'] > 100 and security_score > 80:
            assessment['maturity_level'] = 'Advanced'
        elif aggregated['total_files'] > 50 and security_score > 60:
            assessment['maturity_level'] = 'Intermediate'
        elif security_score > 40:
            assessment['maturity_level'] = 'Basic'
        else:
            assessment['maturity_level'] = 'Initial'

        # Generate recommendations based on assessment
        if assessment['risk_level'] == 'Critical':
            assessment['recommendations'].extend([
                "Immediate security audit required",
                "Implement critical security patches",
                "Consider security-focused code freeze",
                "Engage external security consultants"
            ])
        elif assessment['risk_level'] == 'High':
            assessment['recommendations'].extend([
                "Prioritize high-severity vulnerability remediation",
                "Implement automated security testing",
                "Conduct security training for developers",
                "Establish security review processes"
            ])

        return assessment

    async def analyze_code_similarity(self, code_samples: List[str]) -> Dict[str, Any]:
        """
        Analyze code similarity using neural embeddings for clone detection

        Args:
            code_samples: List of code snippets to compare

        Returns:
            Similarity analysis results
        """
        if not TRANSFORMERS_AVAILABLE or 'embeddings_model' not in self.code_models:
            return {'error': 'Neural embeddings not available'}

        try:
            model = self.code_models['embeddings_model']
            tokenizer = self.code_models['embeddings_tokenizer']

            # Generate embeddings for all code samples
            embeddings = []
            for code in code_samples:
                if code.strip():
                    inputs = tokenizer(code, return_tensors='pt', truncation=True,
                                     max_length=512, padding=True)

                    if torch.cuda.is_available():
                        inputs = {k: v.cuda() for k, v in inputs.items()}

                    with torch.no_grad():
                        outputs = model(**inputs)
                        embedding = outputs.last_hidden_state.mean(dim=1).squeeze().cpu().numpy()
                        embeddings.append(embedding)

            # Calculate similarity matrix
            if not NUMPY_AVAILABLE:
                return {'error': 'NumPy not available for similarity calculation'}
            embeddings = np.array(embeddings)
            similarity_matrix = np.dot(embeddings, embeddings.T)

            # Normalize similarities
            norms = np.linalg.norm(embeddings, axis=1)
            similarity_matrix = similarity_matrix / (norms[:, None] * norms[None, :])

            # Find similar code pairs
            similar_pairs = []
            n = len(code_samples)
            for i in range(n):
                for j in range(i + 1, n):
                    similarity = similarity_matrix[i, j]
                    if similarity > 0.8:  # High similarity threshold
                        similar_pairs.append({
                            'sample1_index': i,
                            'sample2_index': j,
                            'similarity_score': float(similarity),
                            'code1_preview': code_samples[i][:100],
                            'code2_preview': code_samples[j][:100]
                        })

            return {
                'total_samples': len(code_samples),
                'similar_pairs': sorted(similar_pairs, key=lambda x: x['similarity_score'], reverse=True),
                'similarity_matrix': similarity_matrix.tolist(),
                'clones_detected': len(similar_pairs)
            }

        except Exception as e:
            logger.error(f"Code similarity analysis failed: {e}")
            return {'error': str(e)}

    async def detect_code_clones(self, codebase_path: str, min_similarity: float = 0.85) -> Dict[str, Any]:
        """
        Detect code clones across the entire codebase using semantic analysis

        Args:
            codebase_path: Path to the codebase
            min_similarity: Minimum similarity threshold (0-1)

        Returns:
            Code clone detection results
        """
        try:
            # Get all source files
            source_files = self._discover_source_files(codebase_path)

            # Extract functions/methods from each file
            code_blocks = []
            file_mapping = []

            for file_path in source_files[:50]:  # Limit for performance
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                    # Extract code blocks (functions, classes, etc.)
                    blocks = self._extract_code_blocks(content, file_path)
                    code_blocks.extend(blocks)
                    file_mapping.extend([file_path] * len(blocks))

                except Exception as e:
                    logger.debug(f"Failed to process {file_path}: {e}")

            if len(code_blocks) < 2:
                return {'error': 'Insufficient code blocks for clone detection'}

            # Analyze similarity
            similarity_result = await self.analyze_code_similarity(code_blocks)

            # Map back to files and filter
            clones = []
            for pair in similarity_result.get('similar_pairs', []):
                if pair['similarity_score'] >= min_similarity:
                    clone = {
                        'file1': file_mapping[pair['sample1_index']],
                        'file2': file_mapping[pair['sample2_index']],
                        'similarity': pair['similarity_score'],
                        'code1': pair['code1_preview'],
                        'code2': pair['code2_preview'],
                        'block_type': 'function'  # Could be enhanced to detect actual type
                    }
                    clones.append(clone)

            return {
                'total_files_scanned': len(source_files),
                'total_code_blocks': len(code_blocks),
                'clones_detected': len(clones),
                'clones': sorted(clones, key=lambda x: x['similarity'], reverse=True)[:20],  # Top 20
                'risk_assessment': self._assess_clone_risk(clones)
            }

        except Exception as e:
            logger.error(f"Code clone detection failed: {e}")
            return {'error': str(e)}

    def _extract_code_blocks(self, content: str, file_path: str) -> List[str]:
        """Extract meaningful code blocks from source code"""
        blocks = []

        # Python functions and classes
        if file_path.endswith('.py'):
            # Function definitions
            import re
            functions = re.findall(r'def\s+\w+\s*\([^)]*\):.*?(?=\n\s*def|\n\s*class|\n\s*@|\Z)',
                                 content, re.DOTALL)
            blocks.extend(functions)

            # Class definitions
            classes = re.findall(r'class\s+\w+.*?(?=\n\s*class|\n\s*def|\Z)',
                               content, re.DOTALL)
            blocks.extend(classes)

        # JavaScript/TypeScript functions
        elif file_path.endswith(('.js', '.ts', '.jsx', '.tsx')):
            # Function declarations
            functions = re.findall(r'function\s+\w+\s*\([^)]*\)\s*\{.*?\}',
                                 content, re.DOTALL)
            blocks.extend(functions)

            # Arrow functions and methods
            methods = re.findall(r'\w+\s*\([^)]*\)\s*=>\s*\{.*?\}',
                               content, re.DOTALL)
            blocks.extend(methods)

        # Java methods
        elif file_path.endswith('.java'):
            methods = re.findall(r'(?:public|private|protected)?\s*\w+\s+\w+\s*\([^)]*\)\s*\{.*?\}',
                               content, re.DOTALL)
            blocks.extend(methods)

        # Fallback: split by blank lines and take substantial blocks
        if not blocks:
            lines = content.split('\n')
            current_block = []
            for line in lines:
                if line.strip():
                    current_block.append(line)
                elif current_block and len(current_block) > 3:
                    blocks.append('\n'.join(current_block))
                    current_block = []
                elif current_block:
                    current_block = []

            if current_block and len(current_block) > 3:
                blocks.append('\n'.join(current_block))

        # Filter out very small blocks
        blocks = [block for block in blocks if len(block.strip()) > 50]

        return blocks[:50]  # Limit blocks per file

    def _assess_clone_risk(self, clones: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Assess security risk of detected code clones"""
        if not clones:
            return {'risk_level': 'Low', 'assessment': 'No significant clones detected'}

        high_similarity_clones = [c for c in clones if c['similarity'] > 0.95]
        security_risks = []

        for clone in clones[:10]:  # Analyze top clones
            # Check for security-sensitive patterns in clones
            combined_code = clone['code1'] + clone['code2']

            if any(keyword in combined_code.lower() for keyword in
                   ['password', 'secret', 'key', 'token', 'auth', 'encrypt']):
                security_risks.append('Security-sensitive code duplication detected')

            if 'sql' in combined_code.lower() and ('select' in combined_code.lower() or 'insert' in combined_code.lower()):
                security_risks.append('Database operation duplication may indicate SQL injection patterns')

            if 'eval(' in combined_code or 'exec(' in combined_code:
                security_risks.append('Dangerous code execution patterns duplicated')

        risk_level = 'Low'
        if high_similarity_clones:
            risk_level = 'Medium'
        if security_risks:
            risk_level = 'High'

        return {
            'risk_level': risk_level,
            'security_concerns': list(set(security_risks)),
            'recommendations': [
                'Review duplicated security-sensitive code for consistency',
                'Consider extracting common functionality to shared modules',
                'Ensure security fixes are applied to all code clones'
            ] if security_risks else []
        }

    async def semantic_code_analysis(self, code: str, language: str) -> Dict[str, Any]:
        """
        Perform semantic analysis of code using neural embeddings

        Args:
            code: Source code to analyze
            language: Programming language

        Returns:
            Semantic analysis results
        """
        if not TRANSFORMERS_AVAILABLE or 'embeddings_model' not in self.code_models:
            return {'error': 'Semantic analysis not available'}

        if not NUMPY_AVAILABLE:
            return {'error': 'NumPy not available for semantic analysis'}

        try:
            model = self.code_models['embeddings_model']
            tokenizer = self.code_models['embeddings_tokenizer']

            # Generate embedding for the code
            inputs = tokenizer(code, return_tensors='pt', truncation=True,
                             max_length=512, padding=True)

            if torch.cuda.is_available():
                inputs = {k: v.cuda() for k, v in inputs.items()}

            with torch.no_grad():
                outputs = model(**inputs)
                embedding = outputs.last_hidden_state.mean(dim=1).squeeze().cpu().numpy()

            # Analyze embedding characteristics
            embedding_stats = {
                'embedding_dimension': len(embedding),
                'embedding_magnitude': float(np.linalg.norm(embedding)),
                'embedding_sparsity': float(np.count_nonzero(embedding) / len(embedding)),
                'embedding_entropy': self._calculate_embedding_entropy(embedding)
            }

            # Compare with known vulnerable code patterns
            vulnerability_similarity = await self._compare_with_vulnerable_patterns(embedding, language)

            # Semantic complexity assessment
            complexity_score = self._assess_semantic_complexity(embedding)

            return {
                'embedding_stats': embedding_stats,
                'vulnerability_similarity': vulnerability_similarity,
                'semantic_complexity': complexity_score,
                'semantic_insights': self._generate_semantic_insights(
                    embedding_stats, vulnerability_similarity, complexity_score, language
                )
            }

        except Exception as e:
            logger.error(f"Semantic analysis failed: {e}")
            return {'error': str(e)}

    def _calculate_embedding_entropy(self, embedding) -> float:
        """Calculate entropy of the embedding vector"""
        if not NUMPY_AVAILABLE:
            return 0.0

        # Normalize to probability distribution
        embedding = np.abs(embedding)
        if embedding.sum() == 0:
            return 0.0

        embedding = embedding / embedding.sum()

        # Calculate entropy
        entropy = -np.sum(embedding * np.log2(embedding + 1e-10))
        return float(entropy)

    async def _compare_with_vulnerable_patterns(self, embedding: np.ndarray, language: str) -> Dict[str, Any]:
        """Compare code embedding with known vulnerable patterns"""
        # This would ideally compare against a database of known vulnerable code embeddings
        # For now, return placeholder results
        return {
            'similar_vulnerabilities': [],
            'max_similarity_score': 0.0,
            'risk_indicators': [],
            'recommendation': 'Semantic comparison database not yet populated'
        }

    def _assess_semantic_complexity(self, embedding: np.ndarray) -> Dict[str, Any]:
        """Assess semantic complexity from embedding"""
        if not NUMPY_AVAILABLE:
            return {
                'complexity_score': 0.0,
                'complexity_level': 'Unknown',
                'magnitude': 0.0,
                'sparsity': 0.0,
                'entropy': 0.0
            }

        magnitude = np.linalg.norm(embedding)
        sparsity = np.count_nonzero(embedding) / len(embedding)
        entropy = self._calculate_embedding_entropy(embedding)

        # Complexity scoring based on embedding characteristics
        complexity_score = (magnitude * 0.4 + entropy * 0.4 + (1 - sparsity) * 0.2)

        complexity_level = 'Low'
        if complexity_score > 0.7:
            complexity_level = 'High'
        elif complexity_score > 0.4:
            complexity_level = 'Medium'

        return {
            'complexity_score': float(complexity_score),
            'complexity_level': complexity_level,
            'magnitude': float(magnitude),
            'sparsity': float(sparsity),
            'entropy': float(entropy)
        }

    def _generate_semantic_insights(self, stats: Dict, vuln_similarity: Dict,
                                  complexity: Dict, language: str) -> List[str]:
        """Generate insights from semantic analysis"""
        insights = []

        # Complexity insights
        if complexity['complexity_level'] == 'High':
            insights.append(f"High semantic complexity detected ({complexity['complexity_score']:.2f}) - consider refactoring")
        elif complexity['complexity_level'] == 'Low':
            insights.append("Code has low semantic complexity - good for maintainability")

        # Embedding insights
        if stats['embedding_sparsity'] < 0.3:
            insights.append("Sparse embedding suggests focused functionality - good for security")
        elif stats['embedding_sparsity'] > 0.8:
            insights.append("Dense embedding suggests complex functionality - review for security")

        # Language-specific insights
        if language == 'python':
            if complexity['complexity_score'] > 0.6:
                insights.append("Consider breaking down complex Python functions into smaller, testable units")
        elif language == 'javascript':
            if stats['embedding_entropy'] > 6.0:
                insights.append("High entropy suggests complex JavaScript logic - ensure proper error handling")

        return insights


# Global AI source code analyzer instance
ai_source_code_analyzer = AISourceCodeAnalyzer()
