"""
API endpoints for VectorHunt AI platform.
Provides REST API for all security testing functionality.
"""

from flask import Flask, Blueprint, request, jsonify, Response
from datetime import datetime
import asyncio
import uuid

from vectorhunt_ai.utils.logging import get_logger
from vectorhunt_ai.decision_engine import decision_engine
from vectorhunt_ai.tools.core_tools import (
    NmapScanner, NucleiScanner, GobusterScanner, MetasploitInterface,
    HydraScanner, JohnTheRipperScanner, HashcatScanner, NetExecScanner, SMBMapScanner,
    RustScanScanner, MasscanScanner, VolatilityAnalyzer, MSFVenomGenerator,
    GDBAnalyzer, Radare2Analyzer, BinwalkAnalyzer, ROPGadgetFinder,
    FileOperations, PayloadGenerator, PythonEnvironmentManager, CommandExecutor
)
from vectorhunt_ai.tools.mobile_tools import (
    MobSFScanner, APKAnalyzer, IOSSecurityTester, FridaInstrumentation
)
from vectorhunt_ai.tools.http_tools import HTTPAnalyzer, WebCrawler, BrowserAgent
from vectorhunt_ai.tools.cloud_tools import ProwlerScanner, TrivyScanner
from vectorhunt_ai.tools.web_app_tools import DirbScanner, NiktoScanner
from vectorhunt_ai.tools.core_tools import FFUFScanner, AmassScanner
from vectorhunt_ai.tools.web_app_tools import SQLMapScanner, DirbScanner as WebDirbScanner, NiktoScanner as WebNiktoScanner
from vectorhunt_ai.tools.core_tools import WPScanAnalyzer, Enum4LinuxScanner
from vectorhunt_ai.database import database_manager
from vectorhunt_ai.knowledge_base import knowledge_base
from vectorhunt_ai.benchmarking import portswigger_tester
from vectorhunt_ai.agents import agent_manager
from vectorhunt_ai.advanced_ai import (
    ReinforcementLearningEngine,
    PredictiveVulnerabilityDiscovery,
    NeuralNetworkOptimizer,
    AIPoweredThreatIntelligence
)
from vectorhunt_ai.red_team_workflow import red_team_manager, AttackPhase, AttackTechnique

logger = get_logger("api")

# Create Blueprint
api_bp = Blueprint('api', __name__, url_prefix='/api')


@api_bp.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "service": "VectorHunt AI",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "database": "connected",
            "knowledge_base": "initialized",
            "agents": "active",
            "streaming": "enabled"
        }
    })


@api_bp.route('/targets/analyze', methods=['POST'])
async def analyze_target():
    """Analyze target using AI decision engine"""
    try:
        data = request.get_json()
        target = data.get('target')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Analyze target
        profile = await decision_engine.analyze_target(target)

        return jsonify({
            "success": True,
            "target": target,
            "target_profile": profile.to_dict(),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Target analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/targets/attack-chain', methods=['POST'])
def create_attack_chain():
    """Create intelligent attack chain"""
    try:
        data = request.get_json()
        target = data.get('target')
        objective = data.get('objective', 'comprehensive')
        
        if not target:
            return jsonify({"error": "Target required"}), 400
        
        # Analyze target first
        profile = decision_engine.analyze_target(target)
        
        # Create attack chain
        attack_chain = decision_engine.create_attack_chain(profile, objective)
        
        return jsonify({
            "success": True,
            "target": target,
            "objective": objective,
            "attack_chain": attack_chain.to_dict(),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Attack chain creation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/nmap', methods=['POST'])
def nmap_scan():
    """Execute Nmap scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        scan_type = data.get('scan_type', '-sV')
        ports = data.get('ports', '')
        stream_output = data.get('stream', False)  # New parameter for streaming

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Clean target URL to get hostname
        if target.startswith(('http://', 'https://')):
            from urllib.parse import urlparse
            parsed = urlparse(target)
            target = parsed.hostname or parsed.netloc

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="nmap",
            tool_name="nmap",
            parameters={"scan_type": scan_type, "ports": ports, "stream": stream_output}
        )

        if stream_output:
            # Return streaming response for real-time output
            def generate():
                import subprocess
                import time

                # Build command
                cmd = ["nmap"]
                if scan_type:
                    cmd.extend(scan_type.split())
                if ports:
                    cmd.extend(["-p", ports])
                cmd.extend(["-v", "-oN", "-"])  # Verbose output to stdout
                cmd.append(target)

                try:
                    logger.info(f"Starting streaming Nmap scan: {' '.join(cmd)}")

                    # Start process
                    process = subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        bufsize=1,
                        universal_newlines=True
                    )

                    # Stream output in real-time
                    while True:
                        # Check if process is still running
                        if process.poll() is not None:
                            break

                        # Read line by line
                        line = process.stdout.readline()
                        if line:
                            yield f"data: {line.strip()}\n\n"

                        # Also check stderr
                        error_line = process.stderr.readline()
                        if error_line:
                            yield f"data: ERROR: {error_line.strip()}\n\n"

                        # Small delay to prevent busy waiting
                        time.sleep(0.01)

                    # Get final results
                    stdout, stderr = process.communicate()

                    # Parse final results for database
                    scanner = NmapScanner()
                    result = scanner._parse_nmap_xml(stdout.encode() if stdout else b"")

                    # Update scan record
                    database_manager.update_scan_result(
                        scan_id=scan_id,
                        status="completed" if process.returncode == 0 else "failed",
                        stdout=stdout,
                        stderr=stderr,
                        return_code=process.returncode,
                        vulnerabilities_found=len(result.get("vulnerabilities", [])),
                        results=result
                    )

                    yield f"data: SCAN_COMPLETED:{'SUCCESS' if process.returncode == 0 else 'FAILED'}\n\n"

                except Exception as e:
                    logger.error(f"Streaming Nmap scan failed: {e}")
                    database_manager.update_scan_result(
                        scan_id=scan_id,
                        status="failed",
                        stderr=str(e),
                        return_code=1
                    )
                    yield f"data: ERROR:{str(e)}\n\n"

            return Response(generate(), mimetype='text/event-stream')

        else:
            # Execute scan in background (original behavior)
            def run_scan():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                try:
                    scanner = NmapScanner()
                    result = loop.run_until_complete(
                        scanner.scan_target(target, ports, scan_type, timeout=300)
                    )

                    # Update scan record
                    database_manager.update_scan_result(
                        scan_id=scan_id,
                        status="completed" if result.get("success") else "failed",
                        stdout=result.get("stdout", ""),
                        stderr=result.get("stderr", ""),
                        return_code=result.get("return_code", 0),
                        vulnerabilities_found=len(result.get("vulnerabilities", [])),
                        results=result
                    )

                    return result
                finally:
                    loop.close()

            import threading
            thread = threading.Thread(target=run_scan)
            thread.start()

            return jsonify({
                "success": True,
                "scan_id": scan_id,
                "target": target,
                "message": "Nmap scan started",
                "timestamp": datetime.now().isoformat()
            })

    except Exception as e:
        logger.error(f"Nmap scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/nuclei', methods=['POST'])
def nuclei_scan():
    """Execute Nuclei vulnerability scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        severity = data.get('severity', 'critical,high')
        tags = data.get('tags', '')
        
        if not target:
            return jsonify({"error": "Target required"}), 400
        
        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="nuclei",
            tool_name="nuclei",
            parameters={"severity": severity, "tags": tags}
        )
        
        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = NucleiScanner()
                result = loop.run_until_complete(
                    scanner.scan_target(target, severity, tags, timeout=600)
                )
                
                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("vulnerabilities", [])),
                    stderr=result.get("stderr", ""),
                    vulnerabilities_found=result.get("total_found", 0),
                    results=result
                )
                
                return result
            finally:
                loop.close()
        
        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()
        
        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "Nuclei scan started",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Nuclei scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/gobuster', methods=['POST'])
def gobuster_scan():
    """Execute Gobuster directory scan"""
    try:
        data = request.get_json()
        url = data.get('url')
        mode = data.get('mode', 'dir')
        wordlist = data.get('wordlist', '/usr/share/wordlists/dirb/common.txt')

        if not url:
            return jsonify({"error": "URL required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=url,
            scan_type="gobuster",
            tool_name="gobuster",
            parameters={"mode": mode, "wordlist": wordlist}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = GobusterScanner()
                result = loop.run_until_complete(
                    scanner.scan_directories(url, wordlist, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("found_paths", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": url,
            "message": "Gobuster scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Gobuster scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/dirb', methods=['POST'])
def dirb_scan():
    """Execute Dirb directory scan"""
    try:
        data = request.get_json()
        url = data.get('url')
        wordlist = data.get('wordlist', '/usr/share/wordlists/dirb/common.txt')

        if not url:
            return jsonify({"error": "URL required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=url,
            scan_type="dirb",
            tool_name="dirb",
            parameters={"wordlist": wordlist}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = WebDirbScanner()
                result = loop.run_until_complete(
                    scanner.scan(url, wordlist, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("output", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": url,
            "message": "Dirb scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Dirb scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/nikto', methods=['POST'])
def nikto_scan():
    """Execute Nikto web vulnerability scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        additional_args = data.get('additional_args', '')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="nikto",
            tool_name="nikto",
            parameters={"additional_args": additional_args}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = WebNiktoScanner()
                result = loop.run_until_complete(
                    scanner.scan(target, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("report", {})),
                    stderr=result.get("stderr", ""),
                    vulnerabilities_found=len(result.get("report", {}).get("vulnerabilities", [])),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "Nikto scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Nikto scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/ffuf', methods=['POST'])
def ffuf_scan():
    """Execute FFuf fuzzing scan"""
    try:
        data = request.get_json()
        url = data.get('url')
        wordlist = data.get('wordlist', '/usr/share/wordlists/dirb/common.txt')
        mode = data.get('mode', 'directory')
        match_codes = data.get('match_codes', '200,204,301,302,307,401,403')
        additional_args = data.get('additional_args', '')

        if not url:
            return jsonify({"error": "URL required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=url,
            scan_type="ffuf",
            tool_name="ffuf",
            parameters={"wordlist": wordlist, "mode": mode, "match_codes": match_codes}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = WebFFUFScanner()
                result = loop.run_until_complete(
                    scanner.scan(url, wordlist, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("report", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": url,
            "message": "FFuf scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"FFuf scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/amass', methods=['POST'])
def amass_scan():
    """Execute Amass subdomain enumeration"""
    try:
        data = request.get_json()
        domain = data.get('domain')
        mode = data.get('mode', 'enum')
        additional_args = data.get('additional_args', '')

        if not domain:
            return jsonify({"error": "Domain required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=domain,
            scan_type="amass",
            tool_name="amass",
            parameters={"mode": mode, "additional_args": additional_args}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = AmassScanner()
                result = loop.run_until_complete(
                    scanner.scan(domain, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("subdomains", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": domain,
            "message": "Amass scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Amass scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/sqlmap', methods=['POST'])
def sqlmap_scan():
    """Execute SQLMap SQL injection scan"""
    try:
        data = request.get_json()
        url = data.get('url')
        data_param = data.get('data', '')
        additional_args = data.get('additional_args', '')

        if not url:
            return jsonify({"error": "URL required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=url,
            scan_type="sqlmap",
            tool_name="sqlmap",
            parameters={"data": data_param, "additional_args": additional_args}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = SQLMapScanner()
                result = loop.run_until_complete(
                    scanner.scan(url, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("output", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": url,
            "message": "SQLMap scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"SQLMap scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/wpscan', methods=['POST'])
def wpscan_scan():
    """Execute WPScan WordPress vulnerability scan"""
    try:
        data = request.get_json()
        url = data.get('url')
        additional_args = data.get('additional_args', '')

        if not url:
            return jsonify({"error": "URL required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=url,
            scan_type="wpscan",
            tool_name="wpscan",
            parameters={"additional_args": additional_args}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = WPScanAnalyzer()
                result = loop.run_until_complete(
                    scanner.scan(url, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("report", {})),
                    stderr=result.get("stderr", ""),
                    vulnerabilities_found=len(result.get("report", {}).get("vulnerabilities", [])),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": url,
            "message": "WPScan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"WPScan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/enum4linux', methods=['POST'])
def enum4linux_scan():
    """Execute Enum4Linux SMB enumeration"""
    try:
        data = request.get_json()
        target = data.get('target')
        additional_args = data.get('additional_args', '-a')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="enum4linux",
            tool_name="enum4linux",
            parameters={"additional_args": additional_args}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = Enum4LinuxScanner()
                result = loop.run_until_complete(
                    scanner.scan(target, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("output", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "Enum4Linux scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Enum4Linux scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/hydra', methods=['POST'])
def hydra_scan():
    """Execute Hydra password cracking"""
    try:
        data = request.get_json()
        target = data.get('target')
        service = data.get('service')
        username = data.get('username', '')
        username_file = data.get('username_file', '')
        password = data.get('password', '')
        password_file = data.get('password_file', '')
        additional_args = data.get('additional_args', '')

        if not target or not service:
            return jsonify({"error": "Target and service required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="hydra",
            tool_name="hydra",
            parameters={"service": service, "username": username, "username_file": username_file}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = HydraScanner()
                result = loop.run_until_complete(
                    scanner.crack_passwords(target, service, username, username_file,
                                          password, password_file, additional_args, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("credentials_found", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "service": service,
            "message": "Hydra attack started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Hydra scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/john', methods=['POST'])
def john_scan():
    """Execute John the Ripper hash cracking"""
    try:
        data = request.get_json()
        hash_file = data.get('hash_file')
        wordlist = data.get('wordlist', '/usr/share/wordlists/rockyou.txt')
        format_type = data.get('format_type', '')
        additional_args = data.get('additional_args', '')

        if not hash_file:
            return jsonify({"error": "Hash file required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=hash_file,
            scan_type="john",
            tool_name="john",
            parameters={"wordlist": wordlist, "format_type": format_type}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = JohnTheRipperScanner()
                result = loop.run_until_complete(
                    scanner.crack_hashes(hash_file, wordlist, format_type, additional_args, timeout=1800)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("cracked_passwords", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": hash_file,
            "message": "John the Ripper cracking started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"John the Ripper failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/hashcat', methods=['POST'])
def hashcat_scan():
    """Execute Hashcat hash cracking"""
    try:
        data = request.get_json()
        hash_file = data.get('hash_file')
        hash_type = data.get('hash_type')
        attack_mode = data.get('attack_mode', '0')
        wordlist = data.get('wordlist', '/usr/share/wordlists/rockyou.txt')
        mask = data.get('mask', '')
        additional_args = data.get('additional_args', '')

        if not hash_file or not hash_type:
            return jsonify({"error": "Hash file and hash type required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=hash_file,
            scan_type="hashcat",
            tool_name="hashcat",
            parameters={"hash_type": hash_type, "attack_mode": attack_mode, "wordlist": wordlist}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = HashcatScanner()
                result = loop.run_until_complete(
                    scanner.crack_hashes(hash_file, hash_type, attack_mode, wordlist, mask, additional_args, timeout=3600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("cracked_hashes", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": hash_file,
            "message": "Hashcat cracking started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Hashcat failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/netexec', methods=['POST'])
def netexec_scan():
    """Execute NetExec network enumeration"""
    try:
        data = request.get_json()
        target = data.get('target')
        protocol = data.get('protocol', 'smb')
        username = data.get('username', '')
        password = data.get('password', '')
        hash_value = data.get('hash', '')
        module = data.get('module', '')
        additional_args = data.get('additional_args', '')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="netexec",
            tool_name="netexec",
            parameters={"protocol": protocol, "module": module}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = NetExecScanner()
                result = loop.run_until_complete(
                    scanner.enumerate_smb(target, username, password, "", module, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("enumeration_results", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "protocol": protocol,
            "message": "NetExec enumeration started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"NetExec scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/smbmap', methods=['POST'])
def smbmap_scan():
    """Execute SMBMap SMB share enumeration"""
    try:
        data = request.get_json()
        target = data.get('target')
        username = data.get('username', '')
        password = data.get('password', '')
        domain = data.get('domain', '')
        additional_args = data.get('additional_args', '')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="smbmap",
            tool_name="smbmap",
            parameters={"username": username, "domain": domain}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = SMBMapScanner()
                result = loop.run_until_complete(
                    scanner.enumerate_shares(target, username, password, domain, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("shares", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "SMBMap enumeration started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"SMBMap scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/rustscan', methods=['POST'])
def rustscan_scan():
    """Execute RustScan fast port scanning"""
    try:
        data = request.get_json()
        target = data.get('target')
        ports = data.get('ports', '')
        ulimit = data.get('ulimit', 5000)
        batch_size = data.get('batch_size', 4500)
        timeout_ms = data.get('timeout_ms', 1500)
        scripts = data.get('scripts', False)
        additional_args = data.get('additional_args', '')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="rustscan",
            tool_name="rustscan",
            parameters={"ports": ports, "ulimit": ulimit, "scripts": scripts}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = RustScanScanner()
                result = loop.run_until_complete(
                    scanner.fast_scan(target, ports, ulimit, batch_size, timeout_ms, scripts, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("open_ports", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "RustScan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"RustScan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/masscan', methods=['POST'])
def masscan_scan():
    """Execute Masscan high-speed scanning"""
    try:
        data = request.get_json()
        target = data.get('target')
        ports = data.get('ports', '1-65535')
        rate = data.get('rate', 1000)
        interface = data.get('interface', '')
        router_mac = data.get('router_mac', '')
        source_ip = data.get('source_ip', '')
        banners = data.get('banners', False)
        additional_args = data.get('additional_args', '')

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target,
            scan_type="masscan",
            tool_name="masscan",
            parameters={"ports": ports, "rate": rate, "banners": banners}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = MasscanScanner()
                result = loop.run_until_complete(
                    scanner.high_speed_scan(target, ports, rate, interface, router_mac, source_ip, banners, additional_args, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("open_ports", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "message": "Masscan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Masscan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/volatility', methods=['POST'])
def volatility_analyze():
    """Execute Volatility memory analysis"""
    try:
        data = request.get_json()
        memory_file = data.get('memory_file')
        plugin = data.get('plugin')
        profile = data.get('profile', '')
        additional_args = data.get('additional_args', '')

        if not memory_file or not plugin:
            return jsonify({"error": "Memory file and plugin required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=memory_file,
            scan_type="volatility",
            tool_name="volatility",
            parameters={"plugin": plugin, "profile": profile}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = VolatilityAnalyzer()
                result = loop.run_until_complete(
                    analyzer.analyze_memory(memory_file, plugin, profile, additional_args, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("analysis_results", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": memory_file,
            "message": "Volatility analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Volatility analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/msfvenom', methods=['POST'])
def msfvenom_generate():
    """Generate payload using MSFVenom"""
    try:
        data = request.get_json()
        payload = data.get('payload')
        format_type = data.get('format', 'raw')
        output_file = data.get('output_file', '')
        encoder = data.get('encoder', '')
        iterations = data.get('iterations', '')
        lhost = data.get('lhost', '127.0.0.1')
        lport = data.get('lport', 4444)
        additional_args = data.get('additional_args', '')

        if not payload:
            return jsonify({"error": "Payload type required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=payload,
            scan_type="msfvenom",
            tool_name="msfvenom",
            parameters={"format": format_type, "lhost": lhost, "lport": lport}
        )

        # Execute generation
        def run_generation():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                generator = MSFVenomGenerator()
                result = loop.run_until_complete(
                    generator.generate_payload(payload, format_type, output_file, encoder, iterations, lhost, lport, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("payload_data", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_generation)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": payload,
            "message": "MSFVenom payload generation started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"MSFVenom generation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/gdb', methods=['POST'])
def gdb_analyze():
    """Execute GDB binary analysis"""
    try:
        data = request.get_json()
        binary = data.get('binary')
        commands = data.get('commands', '')
        script_file = data.get('script_file', '')
        additional_args = data.get('additional_args', '')

        if not binary:
            return jsonify({"error": "Binary file required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=binary,
            scan_type="gdb",
            tool_name="gdb",
            parameters={"commands": commands, "script_file": script_file}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = GDBAnalyzer()
                result = loop.run_until_complete(
                    analyzer.analyze_binary(binary, commands, script_file, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("analysis_output", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": binary,
            "message": "GDB analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"GDB analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/radare2', methods=['POST'])
def radare2_analyze():
    """Execute Radare2 binary analysis"""
    try:
        data = request.get_json()
        binary = data.get('binary')
        commands = data.get('commands', '')
        additional_args = data.get('additional_args', '')

        if not binary:
            return jsonify({"error": "Binary file required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=binary,
            scan_type="radare2",
            tool_name="radare2",
            parameters={"commands": commands}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = Radare2Analyzer()
                result = loop.run_until_complete(
                    analyzer.analyze_binary(binary, commands, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("analysis_output", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": binary,
            "message": "Radare2 analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Radare2 analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/binwalk', methods=['POST'])
def binwalk_analyze():
    """Execute Binwalk file analysis"""
    try:
        data = request.get_json()
        file_path = data.get('file_path')
        extract = data.get('extract', False)
        additional_args = data.get('additional_args', '')

        if not file_path:
            return jsonify({"error": "File path required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=file_path,
            scan_type="binwalk",
            tool_name="binwalk",
            parameters={"extract": extract}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = BinwalkAnalyzer()
                result = loop.run_until_complete(
                    analyzer.analyze_file(file_path, extract, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("signatures", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": file_path,
            "message": "Binwalk analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Binwalk analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/tools/ropgadget', methods=['POST'])
def ropgadget_search():
    """Search for ROP gadgets"""
    try:
        data = request.get_json()
        binary = data.get('binary')
        gadget_type = data.get('gadget_type', '')
        additional_args = data.get('additional_args', '')

        if not binary:
            return jsonify({"error": "Binary file required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=binary,
            scan_type="ropgadget",
            tool_name="ropgadget",
            parameters={"gadget_type": gadget_type}
        )

        # Execute search
        def run_search():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                finder = ROPGadgetFinder()
                result = loop.run_until_complete(
                    finder.find_gadgets(binary, gadget_type, additional_args, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("gadgets", [])),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_search)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target": binary,
            "message": "ROPgadget search started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"ROPgadget search failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/files/create', methods=['POST'])
def create_file():
    """Create a file with specified content"""
    try:
        data = request.get_json()
        filename = data.get('filename')
        content = data.get('content', '')
        binary = data.get('binary', False)

        if not filename:
            return jsonify({"error": "Filename required"}), 400

        # Execute file creation
        def run_create():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                file_ops = FileOperations()
                result = loop.run_until_complete(
                    file_ops.create_file(filename, content, binary)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_create)
        thread.start()

        return jsonify({
            "success": True,
            "filename": filename,
            "message": "File creation started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"File creation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/files/modify', methods=['POST'])
def modify_file():
    """Modify an existing file"""
    try:
        data = request.get_json()
        filename = data.get('filename')
        content = data.get('content', '')
        append = data.get('append', False)

        if not filename:
            return jsonify({"error": "Filename required"}), 400

        # Execute file modification
        def run_modify():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                file_ops = FileOperations()
                result = loop.run_until_complete(
                    file_ops.modify_file(filename, content, append)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_modify)
        thread.start()

        return jsonify({
            "success": True,
            "filename": filename,
            "message": "File modification started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"File modification failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/files/delete', methods=['POST'])
def delete_file():
    """Delete a file or directory"""
    try:
        data = request.get_json()
        filename = data.get('filename')

        if not filename:
            return jsonify({"error": "Filename required"}), 400

        # Execute file deletion
        def run_delete():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                file_ops = FileOperations()
                result = loop.run_until_complete(
                    file_ops.delete_file(filename)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_delete)
        thread.start()

        return jsonify({
            "success": True,
            "filename": filename,
            "message": "File deletion started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"File deletion failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/files/list', methods=['GET'])
def list_files():
    """List files in a directory"""
    try:
        directory = request.args.get('directory', '.')

        # Execute file listing
        def run_list():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                file_ops = FileOperations()
                result = loop.run_until_complete(
                    file_ops.list_files(directory)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_list)
        thread.start()

        return jsonify({
            "success": True,
            "directory": directory,
            "message": "File listing started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"File listing failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/payloads/generate', methods=['POST'])
def generate_payload():
    """Generate payloads for testing"""
    try:
        data = request.get_json()
        payload_type = data.get('type', 'buffer')
        size = data.get('size', 1024)
        pattern = data.get('pattern', 'A')
        filename = data.get('filename', '')

        # Execute payload generation
        def run_generate():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                generator = PayloadGenerator()
                result = loop.run_until_complete(
                    generator.generate_payload(payload_type, size, pattern, filename)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_generate)
        thread.start()

        return jsonify({
            "success": True,
            "type": payload_type,
            "size": size,
            "message": "Payload generation started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Payload generation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/python/install', methods=['POST'])
def install_python_package():
    """Install a Python package"""
    try:
        data = request.get_json()
        package = data.get('package')
        env_name = data.get('env_name', 'default')

        if not package:
            return jsonify({"error": "Package name required"}), 400

        # Execute package installation
        def run_install():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                manager = PythonEnvironmentManager()
                result = loop.run_until_complete(
                    manager.install_package(package, env_name)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_install)
        thread.start()

        return jsonify({
            "success": True,
            "package": package,
            "env_name": env_name,
            "message": "Package installation started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Package installation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/python/execute', methods=['POST'])
def execute_python_script():
    """Execute a Python script"""
    try:
        data = request.get_json()
        script = data.get('script')
        env_name = data.get('env_name', 'default')
        filename = data.get('filename', '')

        if not script:
            return jsonify({"error": "Script content required"}), 400

        # Execute script
        def run_execute():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                manager = PythonEnvironmentManager()
                result = loop.run_until_complete(
                    manager.execute_script(script, env_name, filename)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_execute)
        thread.start()

        return jsonify({
            "success": True,
            "env_name": env_name,
            "message": "Python script execution started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Script execution failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/command', methods=['POST'])
def execute_command():
    """Execute an arbitrary command"""
    try:
        data = request.get_json()
        command = data.get('command')
        use_cache = data.get('use_cache', True)

        if not command:
            return jsonify({"error": "Command required"}), 400

        # Execute command
        def run_command():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                executor = CommandExecutor()
                result = loop.run_until_complete(
                    executor.execute_command(command, use_cache, timeout=300)
                )
                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_command)
        thread.start()

        return jsonify({
            "success": True,
            "command": command,
            "message": "Command execution started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Command execution failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/http/analyze', methods=['POST'])
def http_analyze():
    """HTTP security analysis"""
    try:
        data = request.get_json()
        url = data.get('url')
        comprehensive = data.get('comprehensive', True)
        
        if not url:
            return jsonify({"error": "URL required"}), 400
        
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = HTTPAnalyzer()
                result = loop.run_until_complete(analyzer.analyze_target(url))
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_analysis()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=30)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "url": url,
            "analysis": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"HTTP analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/http/crawl', methods=['POST'])
def web_crawl():
    """Web crawling endpoint"""
    try:
        data = request.get_json()
        url = data.get('url')
        max_depth = data.get('max_depth', 2)
        max_pages = data.get('max_pages', 50)
        
        if not url:
            return jsonify({"error": "URL required"}), 400
        
        def run_crawl():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                crawler = WebCrawler()
                result = loop.run_until_complete(
                    crawler.crawl_site(url, max_depth, max_pages)
                )
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_crawl()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=60)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "url": url,
            "crawl_results": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Web crawling failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/http/browser-analyze', methods=['POST'])
def browser_analyze():
    """Browser-based security analysis"""
    try:
        data = request.get_json()
        url = data.get('url')
        headless = data.get('headless', True)
        
        if not url:
            return jsonify({"error": "URL required"}), 400
        
        def run_browser_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                browser = BrowserAgent()
                setup_success = loop.run_until_complete(browser.setup_browser(headless))
                
                if not setup_success:
                    return {"success": False, "error": "Browser setup failed"}
                
                result = loop.run_until_complete(browser.navigate_and_analyze(url))
                browser.close_browser()
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_browser_analysis()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=60)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "url": url,
            "browser_analysis": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Browser analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/cloud/prowler/scan', methods=['POST'])
def prowler_scan():
    """Execute Prowler cloud security scan"""
    try:
        data = request.get_json()
        provider = data.get('provider', 'aws')
        profile = data.get('profile', 'default')
        region = data.get('region', '')
        
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = ProwlerScanner()
                result = loop.run_until_complete(
                    scanner.scan_aws(profile, region)
                )
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_scan()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=300)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "provider": provider,
            "profile": profile,
            "scan_results": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Prowler scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/cloud/trivy/scan', methods=['POST'])
def trivy_scan():
    """Execute Trivy container scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        scan_type = data.get('scan_type', 'image')
        severity = data.get('severity', 'HIGH,CRITICAL')
        
        if not target:
            return jsonify({"error": "Target required"}), 400
        
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = TrivyScanner()
                if scan_type == 'image':
                    result = loop.run_until_complete(
                        scanner.scan_image(target, severity)
                    )
                else:
                    result = loop.run_until_complete(
                        scanner.scan_filesystem(target, severity)
                    )
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_scan()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=300)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "target": target,
            "scan_type": scan_type,
            "scan_results": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Trivy scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/knowledge-base/vulnerabilities/search', methods=['POST'])
def search_vulnerabilities():
    """Search vulnerabilities in knowledge base"""
    try:
        data = request.get_json()
        query = data.get('query')
        limit = data.get('limit', 10)
        
        if not query:
            return jsonify({"error": "Query required"}), 400
        
        # Search knowledge base
        vulnerabilities = knowledge_base.search_vulnerabilities(query, limit)
        
        return jsonify({
            "success": True,
            "query": query,
            "vulnerabilities": [vuln.to_dict() for vuln in vulnerabilities],
            "total_found": len(vulnerabilities),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Vulnerability search failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/reports/generate', methods=['POST'])
def generate_report():
    """Generate security report"""
    try:
        data = request.get_json()
        target = data.get('target')
        report_type = data.get('report_type', 'comprehensive')
        format_type = data.get('format', 'html')
        
        if not target:
            return jsonify({"error": "Target required"}), 400
        
        # Get vulnerabilities for target
        vulnerabilities = database_manager.get_vulnerabilities_by_target(target)
        scan_results = database_manager.get_scan_results(target=target)
        
        # Generate report
        report_id = database_manager.create_report(
            name=f"Security Report - {target}",
            description=f"{report_type} security assessment report",
            report_type=report_type,
            target=target,
            vulnerability_ids=[v['id'] for v in vulnerabilities],
            scan_ids=[s['id'] for s in scan_results],
            total_vulnerabilities=len(vulnerabilities),
            critical_count=len([v for v in vulnerabilities if v.get('severity') == 'critical']),
            high_count=len([v for v in vulnerabilities if v.get('severity') == 'high']),
            medium_count=len([v for v in vulnerabilities if v.get('severity') == 'medium']),
            low_count=len([v for v in vulnerabilities if v.get('severity') == 'low'])
        )
        
        return jsonify({
            "success": True,
            "report_id": report_id,
            "target": target,
            "report_type": report_type,
            "format": format_type,
            "vulnerabilities_included": len(vulnerabilities),
            "scans_included": len(scan_results),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Report generation failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/benchmarks/portswigger/test/<lab_id>', methods=['POST'])
def run_portswigger_test(lab_id):
    """Run PortSwigger lab test"""
    try:
        data = request.get_json() or {}
        automated = data.get('automated', True)
        
        def run_test():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                result = loop.run_until_complete(
                    portswigger_tester.run_lab_test(lab_id, automated)
                )
                return result
            finally:
                loop.close()
        
        import threading
        result_container = {}
        
        def thread_target():
            result_container['result'] = run_test()
        
        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=120)
        
        result = result_container.get('result', {"success": False, "error": "Timeout"})
        
        return jsonify({
            "success": result.get("success", False),
            "lab_id": lab_id,
            "test_results": result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"PortSwigger test failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/scans/<scan_id>/status', methods=['GET'])
def get_scan_status(scan_id):
    """Get scan status"""
    try:
        scan_results = database_manager.get_scan_results()
        scan = next((s for s in scan_results if s['id'] == scan_id), None)
        
        if not scan:
            return jsonify({"error": "Scan not found"}), 404
        
        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "status": scan['status'],
            "scan_details": scan,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Get scan status failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/system/capabilities', methods=['GET'])
def get_system_capabilities():
    """Get comprehensive list of all tools and agents available in VectorHunt"""
    try:
        # Get all tools from core_tools.py
        tools = {
            "network_scanners": [
                {"name": "NmapScanner", "description": "Network port scanner and service enumerator", "category": "Network Scanning"},
                {"name": "RustScanScanner", "description": "Ultra-fast port scanner", "category": "Network Scanning"},
                {"name": "MasscanScanner", "description": "High-speed Internet-scale port scanner", "category": "Network Scanning"},
                {"name": "NetExecScanner", "description": "Network exploitation tool (CrackMapExec)", "category": "Network Scanning"}
            ],
            "vulnerability_scanners": [
                {"name": "NucleiScanner", "description": "Fast vulnerability scanner", "category": "Vulnerability Scanning"},
                {"name": "NiktoScanner", "description": "Web server scanner", "category": "Vulnerability Scanning"},
                {"name": "WPScanAnalyzer", "description": "WordPress vulnerability scanner", "category": "Vulnerability Scanning"},
                {"name": "SQLMapScanner", "description": "SQL injection scanner", "category": "Vulnerability Scanning"}
            ],
            "web_application_tools": [
                {"name": "GobusterScanner", "description": "Directory/file enumeration tool", "category": "Web Application"},
                {"name": "DirbScanner", "description": "Web content scanner", "category": "Web Application"},
                {"name": "FFUFScanner", "description": "Web fuzzing tool", "category": "Web Application"},
                {"name": "HTTPAnalyzer", "description": "HTTP security analysis", "category": "Web Application"},
                {"name": "WebCrawler", "description": "Web crawling and analysis", "category": "Web Application"},
                {"name": "BrowserAgent", "description": "Browser-based security analysis", "category": "Web Application"}
            ],
            "dns_enumeration": [
                {"name": "DNSEnumerator", "description": "DNS enumeration and zone transfer", "category": "DNS Enumeration"},
                {"name": "SubdomainFinder", "description": "Subdomain discovery tool", "category": "DNS Enumeration"},
                {"name": "SubfinderScanner", "description": "Passive subdomain enumeration", "category": "DNS Enumeration"},
                {"name": "AmassScanner", "description": "Advanced subdomain enumeration", "category": "DNS Enumeration"}
            ],
            "password_crackers": [
                {"name": "HydraScanner", "description": "Online password cracking", "category": "Password Cracking"},
                {"name": "JohnTheRipperScanner", "description": "Offline password cracking", "category": "Password Cracking"},
                {"name": "HashcatScanner", "description": "Advanced hash cracking", "category": "Password Cracking"}
            ],
            "binary_analysis": [
                {"name": "GDBAnalyzer", "description": "GNU Debugger binary analysis", "category": "Binary Analysis"},
                {"name": "Radare2Analyzer", "description": "Reverse engineering framework", "category": "Binary Analysis"},
                {"name": "BinwalkAnalyzer", "description": "Firmware analysis tool", "category": "Binary Analysis"},
                {"name": "ROPGadgetFinder", "description": "ROP gadget finder", "category": "Binary Analysis"}
            ],
            "forensic_tools": [
                {"name": "VolatilityAnalyzer", "description": "Memory forensics", "category": "Digital Forensics"},
                {"name": "SMBMapScanner", "description": "SMB share enumeration", "category": "Digital Forensics"},
                {"name": "Enum4LinuxScanner", "description": "Linux/Samba enumeration", "category": "Digital Forensics"}
            ],
            "exploit_frameworks": [
                {"name": "MetasploitInterface", "description": "Metasploit framework integration", "category": "Exploitation"},
                {"name": "CustomExploitEngine", "description": "Custom exploit execution", "category": "Exploitation"},
                {"name": "MSFVenomGenerator", "description": "Payload generator", "category": "Exploitation"}
            ],
            "cloud_security": [
                {"name": "ProwlerScanner", "description": "AWS security assessment", "category": "Cloud Security"},
                {"name": "TrivyScanner", "description": "Container vulnerability scanner", "category": "Cloud Security"}
            ],
            "external_api_scanners": [
                {"name": "ShodanScanner", "description": "Internet-wide device search", "category": "External APIs"},
                {"name": "SecurityTrailsScanner", "description": "Domain intelligence", "category": "External APIs"},
                {"name": "LeakIXScanner", "description": "Data leak identification", "category": "External APIs"}
            ],
            "utility_tools": [
                {"name": "FileOperations", "description": "File manipulation utilities", "category": "Utilities"},
                {"name": "PayloadGenerator", "description": "Payload generation for testing", "category": "Utilities"},
                {"name": "PythonEnvironmentManager", "description": "Python package management", "category": "Utilities"},
                {"name": "CommandExecutor", "description": "Arbitrary command execution", "category": "Utilities"}
            ],
            "mobile_security": [
                {"name": "MobSFScanner", "description": "Mobile Security Framework scanner", "category": "Mobile Security"},
                {"name": "APKAnalyzer", "description": "Android APK security analysis", "category": "Mobile Security"},
                {"name": "IOSSecurityTester", "description": "iOS security testing framework", "category": "Mobile Security"},
                {"name": "FridaInstrumentation", "description": "Runtime instrumentation with Frida", "category": "Mobile Security"}
            ]
        }

        # Get all agents
        system_status = agent_manager.get_system_status()
        agents = system_status.get('agent_details', [])

        # Calculate totals
        total_tools = sum(len(category_tools) for category_tools in tools.values())
        total_agents = len(agents)

        # Get agent capabilities
        from vectorhunt_ai.agents.base_agent import AgentCapability
        capabilities = {}
        for agent in agent_manager.agents.values():
            agent_caps = agent.get_capabilities()
            for cap in agent_caps:
                if cap.value not in capabilities:
                    capabilities[cap.value] = []
                capabilities[cap.value].append({
                    "agent_id": agent.id,
                    "agent_name": agent.name,
                    "agent_type": agent.__class__.__name__
                })

        return jsonify({
            "success": True,
            "system_info": {
                "name": "VectorHunt AI",
                "version": "1.0.0",
                "description": "Enterprise Security Testing Platform",
                "total_tools": total_tools,
                "total_agents": total_agents,
                "total_capabilities": len(capabilities)
            },
            "tools": tools,
            "agents": agents,
            "capabilities": capabilities,
            "categories": {
                "Network Scanning": len(tools["network_scanners"]),
                "Vulnerability Scanning": len(tools["vulnerability_scanners"]),
                "Web Application": len(tools["web_application_tools"]),
                "DNS Enumeration": len(tools["dns_enumeration"]),
                "Password Cracking": len(tools["password_crackers"]),
                "Binary Analysis": len(tools["binary_analysis"]),
                "Digital Forensics": len(tools["forensic_tools"]),
                "Exploitation": len(tools["exploit_frameworks"]),
                "Cloud Security": len(tools["cloud_security"]),
                "External APIs": len(tools["external_api_scanners"]),
                "Utilities": len(tools["utility_tools"]),
                "Mobile Security": len(tools["mobile_security"])
            },
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get system capabilities failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/docs', methods=['GET'])
def api_docs():
    """API documentation"""
    docs = {
        "title": "VectorHunt AI API Documentation",
        "version": "1.0.0",
        "description": "Enterprise Security Testing Platform API",
        "endpoints": {
            "/api/health": "Health check",
            "/api/system/capabilities": "Get all tools and agents",
            "/api/targets/analyze": "Analyze target with AI",
            "/api/targets/attack-chain": "Create attack chain",
            "/api/scans/nmap": "Execute Nmap scan",
            "/api/scans/nuclei": "Execute Nuclei scan",
            "/api/scans/gobuster": "Execute Gobuster scan",
            "/api/scans/dirb": "Execute Dirb scan",
            "/api/scans/nikto": "Execute Nikto scan",
            "/api/scans/ffuf": "Execute FFuf fuzzing scan",
            "/api/scans/amass": "Execute Amass subdomain enumeration",
            "/api/scans/sqlmap": "Execute SQLMap SQL injection scan",
            "/api/scans/wpscan": "Execute WPScan WordPress scan",
            "/api/scans/enum4linux": "Execute Enum4Linux SMB enumeration",
            "/api/scans/hydra": "Execute Hydra password cracking",
            "/api/scans/john": "Execute John the Ripper hash cracking",
            "/api/scans/hashcat": "Execute Hashcat hash cracking",
            "/api/scans/netexec": "Execute NetExec network enumeration",
            "/api/scans/smbmap": "Execute SMBMap SMB share enumeration",
            "/api/scans/rustscan": "Execute RustScan fast port scanning",
            "/api/scans/masscan": "Execute Masscan high-speed scanning",
            "/api/tools/volatility": "Execute Volatility memory analysis",
            "/api/tools/msfvenom": "Generate MSFVenom payloads",
            "/api/tools/gdb": "Execute GDB binary analysis",
            "/api/tools/radare2": "Execute Radare2 binary analysis",
            "/api/tools/binwalk": "Execute Binwalk file analysis",
            "/api/tools/ropgadget": "Search for ROP gadgets",
            "/api/files/create": "Create files",
            "/api/files/modify": "Modify files",
            "/api/files/delete": "Delete files",
            "/api/files/list": "List files",
            "/api/payloads/generate": "Generate payloads",
            "/api/python/install": "Install Python packages",
            "/api/python/execute": "Execute Python scripts",
            "/api/command": "Execute arbitrary commands",
            "/api/http/analyze": "HTTP security analysis",
            "/api/http/crawl": "Web crawling",
            "/api/http/browser-analyze": "Browser analysis",
            "/api/cloud/prowler/scan": "Prowler cloud scan",
            "/api/cloud/trivy/scan": "Trivy container scan",
            "/api/knowledge-base/vulnerabilities/search": "Search vulnerabilities",
            "/api/reports/generate": "Generate reports",
            "/api/benchmarks/portswigger/test/<lab_id>": "PortSwigger lab tests",
            "/api/agents": "List all registered agents",
            "/api/agents/<agent_id>": "Get specific agent status",
            "/api/agents/<agent_id>/tasks": "Create task for specific agent",
            "/api/agents/tasks/<task_id>": "Get task status",
            "/api/agents/capabilities": "Get all agent capabilities",
            "/api/agents/distribute": "Distribute task to appropriate agent",
            "/api/redteam/campaigns": "Create/List red team campaigns",
            "/api/redteam/campaigns/<campaign_id>": "Get campaign details",
            "/api/redteam/campaigns/<campaign_id>/execute": "Execute red team campaign",
            "/api/redteam/campaigns/<campaign_id>/report": "Generate campaign report",
            "/api/redteam/dashboard": "Get red team dashboard data",
            "/api/ai/learning/stats": "Get AI learning statistics",
            "/api/ai/learning/train": "Train AI models with new data",
            "/api/bugbounty/prioritize": "AI-powered vulnerability prioritization"
        }
    }

    return jsonify(docs)


def create_app(visual_engine=None):
    """Create Flask application"""
    # Get the project root directory (parent of vectorhunt_ai)
    import os
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    app = Flask(__name__, template_folder=os.path.join(project_root, 'templates'))
    app.register_blueprint(api_bp)
    
    @app.route('/')
    def index():
        if visual_engine:
            # Render a dashboard as the home page if the visual engine is available
            # This is a placeholder context
            context = {
                "stats": [
                    {'label': 'Active Scans', 'value': '0', 'icon': 'activity'},
                    {'label': 'Vulnerabilities Found', 'value': '0', 'icon': 'shield-alert'},
                    {'label': 'Critical Issues', 'value': '0', 'icon': 'alert-triangle'},
                    {'label': 'Scan Coverage', 'value': '0%', 'icon': 'target'}
                ]
            }
            return visual_engine.render_template('dashboard.html', **context)
        else:
            return jsonify({
                "service": "VectorHunt AI",
                "version": "1.0.0",
                "status": "running",
                "api_docs": "/api/docs",
                "health_check": "/api/health"
            })

    if visual_engine:
        @app.route('/dashboard')
        def dashboard():
            # This is a placeholder context
            context = {
                "stats": [
                    {'label': 'Active Scans', 'value': '0', 'icon': 'activity'},
                    {'label': 'Vulnerabilities Found', 'value': '0', 'icon': 'shield-alert'},
                    {'label': 'Critical Issues', 'value': '0', 'icon': 'alert-triangle'},
                    {'label': 'Scan Coverage', 'value': '0%', 'icon': 'target'}
                ]
            }
            return visual_engine.render_template('dashboard.html', **context)

        @app.route('/report')
        def report():
            # This is a placeholder context
            context = {
                "report": {
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "executive_summary": "This is a sample report generated by the Visual Engine.",
                    "sections": [
                        {"title": "Finding 1", "content": "Details about finding 1."},
                        {"title": "Finding 2", "content": "Details about finding 2."}
                    ]
                }
            }
            return visual_engine.render_template('report.html', **context)

# ============================================================================
# AGENT ENDPOINTS
# ============================================================================

@api_bp.route('/agents', methods=['GET'])
def list_agents():
    """List all registered agents"""
    try:
        system_status = agent_manager.get_system_status()
        agents = system_status.get('agent_details', [])

        return jsonify({
            "success": True,
            "agents": agents,
            "total_agents": len(agents),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"List agents failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/agents/<agent_id>', methods=['GET'])
def get_agent_status(agent_id):
    """Get specific agent status"""
    try:
        agent = agent_manager.get_agent(agent_id)
        if not agent:
            return jsonify({"error": "Agent not found"}), 404

        return jsonify({
            "success": True,
            "agent": agent.get_status(),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get agent status failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/agents/<agent_id>/tasks', methods=['POST'])
async def create_agent_task(agent_id):
    """Create a task for a specific agent"""
    try:
        data = request.get_json()
        task_name = data.get('name')
        task_description = data.get('description', '')
        parameters = data.get('parameters', {})
        priority = data.get('priority', 1)
        timeout = data.get('timeout', 3600)

        if not task_name:
            return jsonify({"error": "Task name required"}), 400

        agent = agent_manager.get_agent(agent_id)
        if not agent:
            return jsonify({"error": "Agent not found"}), 404

        # Create task
        from vectorhunt_ai.agents.base_agent import AgentTask
        task = AgentTask(
            id=str(uuid.uuid4()),
            name=task_name,
            description=task_description,
            priority=priority,
            parameters=parameters,
            timeout=timeout
        )

        # Add task to agent
        success = await agent.add_task(task)

        if success:
            return jsonify({
                "success": True,
                "task_id": task.id,
                "agent_id": agent_id,
                "message": "Task created successfully",
                "timestamp": datetime.now().isoformat()
            })
        else:
            return jsonify({"error": "Failed to create task"}), 500

    except Exception as e:
        logger.error(f"Create agent task failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/agents/tasks/<task_id>', methods=['GET'])
def get_task_status(task_id):
    """Get task status"""
    try:
        # Find task across all agents
        for agent in agent_manager.agents.values():
            # Check current task
            if agent.current_task and agent.current_task.id == task_id:
                return jsonify({
                    "success": True,
                    "task_id": task_id,
                    "agent_id": agent.id,
                    "status": agent.current_task.status.value,
                    "result": agent.current_task.result,
                    "error": agent.current_task.error,
                    "progress": {
                        "started_at": agent.current_task.started_at,
                        "completed_at": agent.current_task.completed_at
                    },
                    "timestamp": datetime.now().isoformat()
                })

            # Check completed tasks
            for task in agent.completed_tasks:
                if task.id == task_id:
                    return jsonify({
                        "success": True,
                        "task_id": task_id,
                        "agent_id": agent.id,
                        "status": task.status.value,
                        "result": task.result,
                        "error": task.error,
                        "progress": {
                            "started_at": task.started_at,
                            "completed_at": task.completed_at
                        },
                        "timestamp": datetime.now().isoformat()
                    })

        return jsonify({"error": "Task not found"}), 404

    except Exception as e:
        logger.error(f"Get task status failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/agents/capabilities', methods=['GET'])
def get_agent_capabilities():
    """Get all available agent capabilities"""
    try:
        from vectorhunt_ai.agents.base_agent import AgentCapability

        capabilities = {}
        for agent in agent_manager.agents.values():
            agent_caps = agent.get_capabilities()
            for cap in agent_caps:
                if cap.value not in capabilities:
                    capabilities[cap.value] = []
                capabilities[cap.value].append({
                    "agent_id": agent.id,
                    "agent_name": agent.name
                })

        return jsonify({
            "success": True,
            "capabilities": capabilities,
            "total_capabilities": len(capabilities),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get agent capabilities failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/agents/distribute', methods=['POST'])
async def distribute_task():
    """Distribute task to appropriate agent based on capability"""
    try:
        data = request.get_json()
        task_name = data.get('name')
        task_description = data.get('description', '')
        parameters = data.get('parameters', {})
        required_capability = data.get('capability')
        priority = data.get('priority', 1)
        timeout = data.get('timeout', 3600)

        if not task_name or not required_capability:
            return jsonify({"error": "Task name and capability required"}), 400

        # Create task
        from vectorhunt_ai.agents.base_agent import AgentTask
        task = AgentTask(
            id=str(uuid.uuid4()),
            name=task_name,
            description=task_description,
            priority=priority,
            parameters=parameters,
            timeout=timeout
        )

        # Distribute to appropriate agent
        from vectorhunt_ai.agents.base_agent import AgentCapability
        capability_enum = AgentCapability(required_capability.upper())
        agent_id = await agent_manager.distribute_task(task, capability_enum)

        if agent_id:
            return jsonify({
                "success": True,
                "task_id": task.id,
                "agent_id": agent_id,
                "capability": required_capability,
                "message": "Task distributed successfully",
                "timestamp": datetime.now().isoformat()
            })
        else:
            return jsonify({"error": "No suitable agent found for capability"}), 404

    except Exception as e:
        logger.error(f"Distribute task failed: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# ADVANCED AI ENDPOINTS
# ============================================================================

@api_bp.route('/ai/reinforcement/learn', methods=['POST'])
def reinforcement_learn():
    """Learn from scan results using reinforcement learning"""
    try:
        data = request.get_json()
        scan_result = data.get('scan_result')

        if not scan_result:
            return jsonify({"error": "Scan result required"}), 400

        # Initialize RL engine
        rl_engine = ReinforcementLearningEngine()

        # Convert to ScanResult object
        from vectorhunt_ai.advanced_ai.reinforcement_learning import ScanResult
        result_obj = ScanResult(**scan_result)

        # Learn from result
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(rl_engine.learn_from_scan(result_obj))
        finally:
            loop.close()

        return jsonify({
            "success": True,
            "message": "Learning completed",
            "reward": result_obj.reward,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Reinforcement learning failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/reinforcement/optimize', methods=['POST'])
def reinforcement_optimize():
    """Get optimal tool selection using reinforcement learning"""
    try:
        data = request.get_json()
        available_tools = data.get('available_tools', [])
        context = data.get('context', {})

        if not available_tools:
            return jsonify({"error": "Available tools required"}), 400

        # Initialize RL engine
        rl_engine = ReinforcementLearningEngine()

        # Get optimal tool
        tool, params = rl_engine.select_optimal_tool(available_tools, context)

        return jsonify({
            "success": True,
            "optimal_tool": tool,
            "optimized_parameters": params,
            "method": "reinforcement_learning",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Reinforcement optimization failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/predictive/analyze', methods=['POST'])
def predictive_analyze():
    """Predict potential vulnerabilities using AI"""
    try:
        data = request.get_json()
        target = data.get('target')
        target_info = data.get('target_info', {})

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Initialize predictive discovery
        predictor = PredictiveVulnerabilityDiscovery()

        # Analyze target
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            analysis = loop.run_until_complete(predictor.analyze_target(target, target_info))
        finally:
            loop.close()

        return jsonify({
            "success": True,
            "target": target,
            "threat_score": analysis.threat_score,
            "confidence": analysis.confidence,
            "predicted_vulnerabilities": [
                {
                    "type": vuln.get("vulnerability_type"),
                    "severity": vuln.get("severity"),
                    "confidence": vuln.get("confidence"),
                    "description": vuln.get("description")
                } for vuln in analysis.predicted_vulnerabilities
            ],
            "recommendations": analysis.recommended_actions,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Predictive analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/neural/optimize', methods=['POST'])
def neural_optimize():
    """Optimize tool parameters using neural networks"""
    try:
        data = request.get_json()
        tool_name = data.get('tool_name')
        target_info = data.get('target_info', {})
        current_params = data.get('current_parameters', {})

        if not tool_name:
            return jsonify({"error": "Tool name required"}), 400

        # Initialize neural optimizer
        optimizer = NeuralNetworkOptimizer()

        # Optimize parameters
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(
                optimizer.optimize_parameters(tool_name, target_info, current_params)
            )
        finally:
            loop.close()

        return jsonify({
            "success": True,
            "tool_name": tool_name,
            "original_parameters": result.original_parameters,
            "optimized_parameters": result.optimized_parameters,
            "expected_improvement": result.expected_improvement,
            "confidence": result.confidence,
            "method": result.method_used,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Neural optimization failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/threat-intelligence/analyze', methods=['POST'])
def threat_intelligence_analyze():
    """Analyze threats using AI-powered intelligence"""
    try:
        data = request.get_json()
        target = data.get('target')
        indicators = data.get('indicators', [])

        if not target:
            return jsonify({"error": "Target required"}), 400

        # Initialize threat intelligence
        threat_ai = AIPoweredThreatIntelligence()

        # Analyze threats
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            analysis = loop.run_until_complete(
                threat_ai.analyze_target_threats(target, indicators)
            )
        finally:
            loop.close()

        return jsonify({
            "success": True,
            "target": target,
            "threat_score": analysis.threat_score,
            "confidence": analysis.confidence,
            "associated_campaigns": analysis.associated_campaigns,
            "high_confidence_indicators": len(analysis.high_confidence_indicators),
            "suspicious_patterns": len(analysis.suspicious_patterns),
            "recommendations": analysis.recommended_actions,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Threat intelligence analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/train', methods=['POST'])
def train_ai_models():
    """Train AI models with historical data"""
    try:
        data = request.get_json()
        model_type = data.get('model_type')
        training_data = data.get('training_data', [])

        if not model_type or not training_data:
            return jsonify({"error": "Model type and training data required"}), 400

        results = {}

        if model_type in ['predictive', 'all']:
            # Train predictive discovery model
            predictor = PredictiveVulnerabilityDiscovery()
            import asyncio
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                pred_result = loop.run_until_complete(predictor.train_models(training_data))
                results['predictive_discovery'] = pred_result
            finally:
                loop.close()

        if model_type in ['neural', 'all']:
            # Train neural optimizer models
            optimizer = NeuralNetworkOptimizer()
            # This would require tool-specific training data
            results['neural_optimizer'] = {"status": "Training data format needs to be specified per tool"}

        return jsonify({
            "success": True,
            "model_type": model_type,
            "training_results": results,
            "samples_used": len(training_data),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"AI model training failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/stats', methods=['GET'])
def get_ai_stats():
    """Get AI system statistics"""
    try:
        stats = {
            "reinforcement_learning": {},
            "predictive_discovery": {},
            "neural_optimizer": {},
            "threat_intelligence": {}
        }

        # Get RL stats
        try:
            rl_engine = ReinforcementLearningEngine()
            stats["reinforcement_learning"] = rl_engine.get_learning_insights()
        except:
            stats["reinforcement_learning"] = {"status": "not_initialized"}

        # Get predictive stats
        try:
            predictor = PredictiveVulnerabilityDiscovery()
            stats["predictive_discovery"] = predictor.get_prediction_statistics()
        except:
            stats["predictive_discovery"] = {"status": "not_initialized"}

        # Get neural optimizer stats
        try:
            optimizer = NeuralNetworkOptimizer()
            stats["neural_optimizer"] = optimizer.get_optimization_statistics()
        except:
            stats["neural_optimizer"] = {"status": "not_initialized"}

        # Get threat intelligence stats
        try:
            threat_ai = AIPoweredThreatIntelligence()
            stats["threat_intelligence"] = threat_ai.get_threat_statistics()
        except:
            stats["threat_intelligence"] = {"status": "not_initialized"}

        return jsonify({
            "success": True,
            "ai_statistics": stats,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get AI stats failed: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# MOBILE SECURITY ENDPOINTS
# ============================================================================

@api_bp.route('/mobile/mobsf/scan', methods=['POST'])
def mobsf_scan():
    """Execute MobSF mobile application scan"""
    try:
        data = request.get_json()
        file_path = data.get('file_path')
        scan_type = data.get('scan_type', 'apk')
        server_url = data.get('server_url', 'http://localhost:8000')

        if not file_path:
            return jsonify({"error": "File path required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=file_path,
            scan_type="mobsf",
            tool_name="mobsf",
            parameters={"scan_type": scan_type, "server_url": server_url}
        )

        # Execute scan
        def run_scan():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                scanner = MobSFScanner(server_url)
                result = loop.run_until_complete(
                    scanner.upload_and_scan(file_path, scan_type, timeout=600)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("report", {})),
                    stderr=result.get("error", ""),
                    vulnerabilities_found=result.get("vulnerabilities_found", 0),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_scan)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "file_path": file_path,
            "scan_type": scan_type,
            "message": "MobSF scan started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"MobSF scan failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/apk/analyze', methods=['POST'])
def apk_analyze():
    """Analyze Android APK file"""
    try:
        data = request.get_json()
        apk_path = data.get('apk_path')
        analysis_type = data.get('analysis_type', 'static')

        if not apk_path:
            return jsonify({"error": "APK path required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=apk_path,
            scan_type="apk_analysis",
            tool_name="apk_analyzer",
            parameters={"analysis_type": analysis_type}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = APKAnalyzer()
                result = loop.run_until_complete(
                    analyzer.analyze_apk(apk_path, analysis_type, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("vulnerabilities", [])),
                    stderr=result.get("error", ""),
                    vulnerabilities_found=len(result.get("vulnerabilities", [])),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "apk_path": apk_path,
            "analysis_type": analysis_type,
            "message": "APK analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"APK analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/ios/analyze', methods=['POST'])
def ios_analyze():
    """Analyze iOS IPA file"""
    try:
        data = request.get_json()
        ipa_path = data.get('ipa_path')
        analysis_type = data.get('analysis_type', 'static')

        if not ipa_path:
            return jsonify({"error": "IPA path required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=ipa_path,
            scan_type="ios_analysis",
            tool_name="ios_analyzer",
            parameters={"analysis_type": analysis_type}
        )

        # Execute analysis
        def run_analysis():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                analyzer = IOSSecurityTester()
                result = loop.run_until_complete(
                    analyzer.analyze_ipa(ipa_path, analysis_type, timeout=300)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=str(result.get("vulnerabilities", [])),
                    stderr=result.get("error", ""),
                    vulnerabilities_found=len(result.get("vulnerabilities", [])),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_analysis)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "ipa_path": ipa_path,
            "analysis_type": analysis_type,
            "message": "iOS analysis started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"iOS analysis failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/frida/attach', methods=['POST'])
def frida_attach():
    """Attach Frida to a process"""
    try:
        data = request.get_json()
        process_name = data.get('process_name')
        script_path = data.get('script_path')
        script_content = data.get('script_content')
        device_id = data.get('device_id')

        if not process_name:
            return jsonify({"error": "Process name required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=process_name,
            scan_type="frida_attach",
            tool_name="frida",
            parameters={"script_path": script_path, "device_id": device_id}
        )

        # Execute attachment
        def run_attach():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                frida = FridaInstrumentation(device_id)
                result = loop.run_until_complete(
                    frida.attach_to_process(process_name, script_path, script_content, timeout=60)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("stdout", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_attach)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "process_name": process_name,
            "message": "Frida attachment started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Frida attachment failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/frida/inject', methods=['POST'])
def frida_inject():
    """Inject Frida script into app"""
    try:
        data = request.get_json()
        target_app = data.get('target_app')
        script = data.get('script')
        method = data.get('method', 'spawn')
        device_id = data.get('device_id')

        if not target_app or not script:
            return jsonify({"error": "Target app and script required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target_app,
            scan_type="frida_inject",
            tool_name="frida",
            parameters={"method": method, "device_id": device_id}
        )

        # Execute injection
        def run_inject():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                frida = FridaInstrumentation(device_id)
                result = loop.run_until_complete(
                    frida.inject_script(target_app, script, method, timeout=120)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("stdout", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_inject)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target_app": target_app,
            "method": method,
            "message": "Frida script injection started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Frida injection failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/frida/processes', methods=['GET'])
def frida_processes():
    """List running processes on device"""
    try:
        device_id = request.args.get('device_id')

        # Execute process enumeration
        def run_enum():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                frida = FridaInstrumentation(device_id)
                result = loop.run_until_complete(frida.enumerate_processes())
                return result
            finally:
                loop.close()

        import threading
        result_container = {}

        def thread_target():
            result_container['result'] = run_enum()

        thread = threading.Thread(target=thread_target)
        thread.start()
        thread.join(timeout=30)

        result = result_container.get('result', {"success": False, "error": "Timeout"})

        return jsonify({
            "success": result.get("success", False),
            "processes": result.get("processes", []),
            "total_processes": result.get("total_processes", 0),
            "device_id": device_id,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Process enumeration failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/mobile/frida/hook', methods=['POST'])
def frida_hook():
    """Hook API calls in target app"""
    try:
        data = request.get_json()
        target_app = data.get('target_app')
        api_calls = data.get('api_calls', [])
        device_id = data.get('device_id')

        if not target_app or not api_calls:
            return jsonify({"error": "Target app and API calls required"}), 400

        # Create scan record
        scan_id = database_manager.create_scan_result(
            target=target_app,
            scan_type="frida_hook",
            tool_name="frida",
            parameters={"api_calls": api_calls, "device_id": device_id}
        )

        # Execute hooking
        def run_hook():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                frida = FridaInstrumentation(device_id)
                result = loop.run_until_complete(
                    frida.hook_api_calls(target_app, api_calls, timeout=120)
                )

                # Update scan record
                database_manager.update_scan_result(
                    scan_id=scan_id,
                    status="completed" if result.get("success") else "failed",
                    stdout=result.get("stdout", ""),
                    stderr=result.get("stderr", ""),
                    results=result
                )

                return result
            finally:
                loop.close()

        import threading
        thread = threading.Thread(target=run_hook)
        thread.start()

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target_app": target_app,
            "api_calls": api_calls,
            "message": "Frida API hooking started",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Frida API hooking failed: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# RED TEAM ENDPOINTS
# ============================================================================

@api_bp.route('/redteam/campaigns', methods=['POST'])
async def create_red_team_campaign():
    """Create a new red team campaign"""
    try:
        data = request.get_json()
        target = data.get('target')
        objective = data.get('objective', 'comprehensive')
        risk_level = data.get('risk_level', 'medium')

        if not target:
            return jsonify({"error": "Target required"}), 400

        campaign = await red_team_manager.create_attack_chain(target, objective, risk_level)

        return jsonify({
            "success": True,
            "campaign": campaign.to_dict(),
            "message": "Red team campaign created successfully",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Create red team campaign failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/redteam/campaigns', methods=['GET'])
def list_red_team_campaigns():
    """List all red team campaigns"""
    try:
        campaigns = asyncio.run(red_team_manager.list_active_campaigns())

        return jsonify({
            "success": True,
            "campaigns": campaigns,
            "total_campaigns": len(campaigns),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"List red team campaigns failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/redteam/campaigns/<campaign_id>', methods=['GET'])
def get_red_team_campaign(campaign_id):
    """Get specific red team campaign details"""
    try:
        campaign = asyncio.run(red_team_manager.get_campaign_status(campaign_id))

        if "error" in campaign:
            return jsonify(campaign), 404

        return jsonify({
            "success": True,
            "campaign": campaign,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get red team campaign failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/redteam/campaigns/<campaign_id>/execute', methods=['POST'])
async def execute_red_team_campaign(campaign_id):
    """Execute a red team campaign"""
    try:
        result = await red_team_manager.execute_attack_chain(campaign_id)

        return jsonify({
            "success": True,
            "campaign_result": result,
            "message": "Red team campaign executed successfully",
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Execute red team campaign failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/redteam/campaigns/<campaign_id>/report', methods=['GET'])
def get_red_team_campaign_report(campaign_id):
    """Generate comprehensive campaign report"""
    try:
        report = asyncio.run(red_team_manager.generate_campaign_report(campaign_id))

        if "error" in report:
            return jsonify(report), 404

        return jsonify({
            "success": True,
            "report": report,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Generate red team campaign report failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/redteam/dashboard', methods=['GET'])
def get_red_team_dashboard():
    """Get red team dashboard data"""
    try:
        campaigns = asyncio.run(red_team_manager.list_active_campaigns())

        # Calculate dashboard metrics
        total_campaigns = len(campaigns)
        active_campaigns = len([c for c in campaigns if c.get('status') == 'executing'])
        completed_campaigns = len([c for c in campaigns if c.get('status') == 'completed'])
        success_rate = 0

        if completed_campaigns > 0:
            successful_campaigns = len([
                c for c in campaigns
                if c.get('status') == 'completed' and
                c.get('results', {}).get('success_rate', 0) > 50
            ])
            success_rate = (successful_campaigns / completed_campaigns) * 100

        # Recent activity
        recent_campaigns = sorted(
            campaigns,
            key=lambda x: x.get('created_at', ''),
            reverse=True
        )[:5]

        dashboard_data = {
            "metrics": {
                "total_campaigns": total_campaigns,
                "active_campaigns": active_campaigns,
                "completed_campaigns": completed_campaigns,
                "success_rate": round(success_rate, 1)
            },
            "recent_activity": recent_campaigns,
            "attack_phases": {
                "reconnaissance": len([c for c in campaigns if any(
                    s.get('phase') == 'reconnaissance' and s.get('status') == 'completed'
                    for s in c.get('steps', [])
                )]),
                "initial_access": len([c for c in campaigns if any(
                    s.get('phase') == 'initial_access' and s.get('status') == 'completed'
                    for s in c.get('steps', [])
                )]),
                "privilege_escalation": len([c for c in campaigns if any(
                    s.get('phase') == 'privilege_escalation' and s.get('status') == 'completed'
                    for s in c.get('steps', [])
                )])
            },
            "tools_used": {},
            "targets_scanned": list(set(c.get('target') for c in campaigns))
        }

        # Count tools used
        for campaign in campaigns:
            for step in campaign.get('steps', []):
                tool = step.get('tool')
                if tool:
                    dashboard_data["tools_used"][tool] = dashboard_data["tools_used"].get(tool, 0) + 1

        return jsonify({
            "success": True,
            "dashboard": dashboard_data,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get red team dashboard failed: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# SELF-LEARNING ENDPOINTS
# ============================================================================

@api_bp.route('/ai/learning/stats', methods=['GET'])
def get_learning_stats():
    """Get AI learning statistics and insights"""
    try:
        # Get RL engine stats
        rl_stats = {}
        try:
            rl_engine = ReinforcementLearningEngine()
            rl_stats = rl_engine.get_learning_insights()
        except:
            rl_stats = {"status": "not_initialized"}

        # Get predictive AI stats
        predictive_stats = {}
        try:
            predictor = PredictiveVulnerabilityDiscovery()
            predictive_stats = predictor.get_prediction_statistics()
        except:
            predictive_stats = {"status": "not_initialized"}

        # Get neural optimizer stats
        neural_stats = {}
        try:
            optimizer = NeuralNetworkOptimizer()
            neural_stats = optimizer.get_optimization_statistics()
        except:
            neural_stats = {"status": "not_initialized"}

        learning_stats = {
            "reinforcement_learning": rl_stats,
            "predictive_discovery": predictive_stats,
            "neural_optimization": neural_stats,
            "overall_metrics": {
                "total_learning_sessions": (
                    rl_stats.get('total_sessions', 0) +
                    predictive_stats.get('total_predictions', 0) +
                    neural_stats.get('total_optimizations', 0)
                ),
                "learning_effectiveness": "high" if (
                    rl_stats.get('average_reward', 0) > 0.7 or
                    predictive_stats.get('accuracy', 0) > 0.8 or
                    neural_stats.get('improvement_rate', 0) > 0.6
                ) else "medium" if (
                    rl_stats.get('average_reward', 0) > 0.4 or
                    predictive_stats.get('accuracy', 0) > 0.6 or
                    neural_stats.get('improvement_rate', 0) > 0.3
                ) else "low"
            }
        }

        return jsonify({
            "success": True,
            "learning_stats": learning_stats,
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Get learning stats failed: {e}")
        return jsonify({"error": str(e)}), 500


@api_bp.route('/ai/learning/train', methods=['POST'])
async def train_learning_models():
    """Train AI models with new data"""
    try:
        data = request.get_json()
        model_type = data.get('model_type', 'all')
        training_data = data.get('training_data', [])

        if not training_data:
            return jsonify({"error": "Training data required"}), 400

        results = {}

        # Train reinforcement learning
        if model_type in ['reinforcement', 'all']:
            rl_engine = ReinforcementLearningEngine()
            rl_results = []
            for scan_result in training_data:
                result = await rl_engine.learn_from_scan(scan_result)
                rl_results.append(result)
            results['reinforcement_learning'] = {
                "sessions_trained": len(rl_results),
                "average_reward": sum(r.get('reward', 0) for r in rl_results) / len(rl_results) if rl_results else 0
            }

        # Train predictive models
        if model_type in ['predictive', 'all']:
            predictor = PredictiveVulnerabilityDiscovery()
            pred_result = await predictor.train_models(training_data)
            results['predictive_discovery'] = pred_result

        # Train neural optimizer
        if model_type in ['neural', 'all']:
            optimizer = NeuralNetworkOptimizer()
            neural_result = await optimizer.train_models(training_data)
            results['neural_optimizer'] = neural_result

        return jsonify({
            "success": True,
            "model_type": model_type,
            "training_results": results,
            "samples_processed": len(training_data),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Train AI models failed: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# ENHANCED BUG BOUNTY ENDPOINTS
# ============================================================================

@api_bp.route('/bugbounty/prioritize', methods=['POST'])
async def prioritize_vulnerabilities():
    """AI-powered vulnerability prioritization for bug bounty"""
    try:
        data = request.get_json()
        vulnerabilities = data.get('vulnerabilities', [])
        program_criteria = data.get('program_criteria', {})

        if not vulnerabilities:
            return jsonify({"error": "Vulnerabilities required"}), 400

        # Use AI to prioritize vulnerabilities
        predictor = PredictiveVulnerabilityDiscovery()

        prioritized_vulns = []
        for vuln in vulnerabilities:
            # Analyze vulnerability with AI
            analysis = await predictor.analyze_target(
                vuln.get('target', ''),
                {
                    'vulnerability_type': vuln.get('type', ''),
                    'severity': vuln.get('severity', ''),
                    'cvss_score': vuln.get('cvss_score', 0),
                    'exploitability': vuln.get('exploitability', 'unknown')
                }
            )

            # Calculate priority score
            base_score = vuln.get('cvss_score', 0)
            ai_confidence = analysis.confidence if hasattr(analysis, 'confidence') else 0.5
            program_multiplier = _get_program_multiplier(vuln, program_criteria)

            priority_score = (base_score * 0.6) + (ai_confidence * 40) + (program_multiplier * 10)

            prioritized_vulns.append({
                **vuln,
                'ai_priority_score': round(priority_score, 2),
                'ai_confidence': ai_confidence,
                'ai_insights': analysis.predicted_vulnerabilities if hasattr(analysis, 'predicted_vulnerabilities') else [],
                'recommended_actions': analysis.recommended_actions if hasattr(analysis, 'recommended_actions') else []
            })

        # Sort by priority score
        prioritized_vulns.sort(key=lambda x: x['ai_priority_score'], reverse=True)

        return jsonify({
            "success": True,
            "prioritized_vulnerabilities": prioritized_vulns,
            "total_vulnerabilities": len(prioritized_vulns),
            "high_priority_count": len([v for v in prioritized_vulns if v['ai_priority_score'] > 70]),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        logger.error(f"Prioritize vulnerabilities failed: {e}")
        return jsonify({"error": str(e)}), 500


def _get_program_multiplier(vuln, criteria):
    """Calculate program-specific priority multiplier"""
    multiplier = 1.0

    # Bounty value multiplier
    bounty_range = criteria.get('bounty_range', 'medium')
    if bounty_range == 'high':
        multiplier *= 1.5
    elif bounty_range == 'critical':
        multiplier *= 2.0

    # Scope relevance
    in_scope = criteria.get('in_scope_targets', [])
    if vuln.get('target') in in_scope:
        multiplier *= 1.3

    # Vulnerability type preferences
    preferred_types = criteria.get('preferred_vuln_types', [])
    if vuln.get('type') in preferred_types:
        multiplier *= 1.2

    return multiplier


# ============================================================================
# AGENT ENDPOINTS
# ============================================================================
def create_app(visual_engine=None):
    """Create Flask application"""
    # Get the project root directory (parent of vectorhunt_ai)
    import os
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    app = Flask(__name__, template_folder=os.path.join(project_root, 'templates'))
    app.register_blueprint(api_bp)

    @app.route('/')
    def index():
        if visual_engine:
            # Render a dashboard as the home page if the visual engine is available
            # This is a placeholder context
            context = {
                "stats": [
                    {'label': 'Active Scans', 'value': '0', 'icon': 'activity'},
                    {'label': 'Vulnerabilities Found', 'value': '0', 'icon': 'shield-alert'},
                    {'label': 'Critical Issues', 'value': '0', 'icon': 'alert-triangle'},
                    {'label': 'Scan Coverage', 'value': '0%', 'icon': 'target'}
                ]
            }
            return visual_engine.render_template('dashboard.html', **context)
        else:
            return jsonify({
                "service": "VectorHunt AI",
                "version": "1.0.0",
                "status": "running",
                "api_docs": "/api/docs",
                "health_check": "/api/health"
            })

    if visual_engine:
        @app.route('/dashboard')
        def dashboard():
            # This is a placeholder context
            context = {
                "stats": [
                    {'label': 'Active Scans', 'value': '0', 'icon': 'activity'},
                    {'label': 'Vulnerabilities Found', 'value': '0', 'icon': 'shield-alert'},
                    {'label': 'Critical Issues', 'value': '0', 'icon': 'alert-triangle'},
                    {'label': 'Scan Coverage', 'value': '0%', 'icon': 'target'}
                ]
            }
            return visual_engine.render_template('dashboard.html', **context)

        @app.route('/report')
        def report():
            # This is a placeholder context
            context = {
                "report": {
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "executive_summary": "This is a sample report generated by the Visual Engine.",
                    "sections": [
                        {"title": "Finding 1", "content": "Details about finding 1."},
                        {"title": "Finding 2", "content": "Details about finding 2."}
                    ]
                }
            }
            return visual_engine.render_template('report.html', **context)

    return app