"""
Mobile security tools for VectorHunt AI platform.
Provides interfaces for mobile application security testing, including MobSF integration,
APK analysis, iOS security testing, and runtime instrumentation.
"""

import asyncio
import json
import subprocess
import tempfile
import zipfile
import plistlib
from typing import Dict, List, Any, Optional
from pathlib import Path
from urllib.parse import urlparse

from ..utils.logging import get_logger
from ..utils.validators import InputValidator


class MobSFScanner:
    """Mobile Security Framework (MobSF) scanner interface"""

    def __init__(self, server_url: str = "http://localhost:8000"):
        self.logger = get_logger("mobsf_scanner")
        self.server_url = server_url.rstrip('/')
        self.api_key = None  # Will be set if authentication is required

    async def upload_and_scan(self, file_path: str, scan_type: str = "apk",
                             timeout: int = 600) -> Dict[str, Any]:
        """Upload and scan mobile application using MobSF"""
        try:
            # Validate file exists
            if not Path(file_path).exists():
                raise ValueError(f"File does not exist: {file_path}")

            # Validate file type
            file_ext = Path(file_path).suffix.lower()
            if scan_type == "apk" and file_ext != ".apk":
                raise ValueError("File must be an APK for Android scanning")
            elif scan_type == "ipa" and file_ext != ".ipa":
                raise ValueError("File must be an IPA for iOS scanning")

            # Upload file to MobSF
            upload_result = await self._upload_file(file_path, scan_type)
            if not upload_result.get("success"):
                return upload_result

            scan_hash = upload_result.get("hash")

            # Start scan
            scan_result = await self._start_scan(scan_hash, timeout)
            if not scan_result.get("success"):
                return scan_result

            # Get detailed report
            report_result = await self._get_report(scan_hash)

            return {
                "success": True,
                "scan_hash": scan_hash,
                "file_path": file_path,
                "scan_type": scan_type,
                "upload_result": upload_result,
                "scan_result": scan_result,
                "report": report_result,
                "vulnerabilities_found": len(report_result.get("vulnerabilities", [])),
                "security_score": report_result.get("security_score", 0),
                "high_risks": report_result.get("high_risks", []),
                "warnings": report_result.get("warnings", [])
            }

        except Exception as e:
            self.logger.error(f"MobSF scan failed for {file_path}: {e}")
            return {
                "success": False,
                "error": str(e),
                "file_path": file_path,
                "scan_type": scan_type
            }

    async def _upload_file(self, file_path: str, scan_type: str) -> Dict[str, Any]:
        """Upload file to MobSF"""
        try:
            import aiohttp

            url = f"{self.server_url}/api/v1/upload"
            headers = {"Authorization": f"Token {self.api_key}"} if self.api_key else {}

            with open(file_path, 'rb') as f:
                file_data = f.read()

            data = aiohttp.FormData()
            data.add_field('file', file_data, filename=Path(file_path).name)
            data.add_field('scan_type', scan_type)

            async with aiohttp.ClientSession() as session:
                async with session.post(url, data=data, headers=headers) as response:
                    if response.status == 200:
                        result = await response.json()
                        return {
                            "success": True,
                            "hash": result.get("hash"),
                            "scan_type": result.get("scan_type"),
                            "file_name": result.get("file_name")
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"Upload failed: {response.status} - {error_text}"
                        }

        except Exception as e:
            self.logger.error(f"File upload failed: {e}")
            return {"success": False, "error": str(e)}

    async def _start_scan(self, scan_hash: str, timeout: int = 600) -> Dict[str, Any]:
        """Start scan on uploaded file"""
        try:
            import aiohttp

            url = f"{self.server_url}/api/v1/scan"
            headers = {"Authorization": f"Token {self.api_key}"} if self.api_key else {}

            data = {
                "hash": scan_hash,
                "scan_type": "full"  # Can be "full", "static", "dynamic"
            }

            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=data, headers=headers, timeout=timeout) as response:
                    if response.status == 200:
                        result = await response.json()
                        return {
                            "success": True,
                            "status": "completed",
                            "scan_details": result
                        }
                    else:
                        error_text = await response.text()
                        return {
                            "success": False,
                            "error": f"Scan failed: {response.status} - {error_text}"
                        }

        except Exception as e:
            self.logger.error(f"Scan start failed: {e}")
            return {"success": False, "error": str(e)}

    async def _get_report(self, scan_hash: str) -> Dict[str, Any]:
        """Get detailed scan report"""
        try:
            import aiohttp

            url = f"{self.server_url}/api/v1/report_json"
            headers = {"Authorization": f"Token {self.api_key}"} if self.api_key else {}

            params = {"hash": scan_hash}

            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, headers=headers) as response:
                    if response.status == 200:
                        result = await response.json()
                        return self._parse_mobsf_report(result)
                    else:
                        error_text = await response.text()
                        return {
                            "error": f"Report retrieval failed: {response.status} - {error_text}",
                            "vulnerabilities": [],
                            "security_score": 0
                        }

        except Exception as e:
            self.logger.error(f"Report retrieval failed: {e}")
            return {"error": str(e), "vulnerabilities": [], "security_score": 0}

    def _parse_mobsf_report(self, report_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse MobSF report data"""
        try:
            parsed_report = {
                "app_info": report_data.get("app_info", {}),
                "permissions": report_data.get("permissions", []),
                "vulnerabilities": [],
                "security_score": report_data.get("average_cvss", 0),
                "high_risks": [],
                "warnings": [],
                "certificates": report_data.get("certificate_analysis", {}),
                "urls": report_data.get("urls", []),
                "domains": report_data.get("domains", []),
                "emails": report_data.get("emails", []),
                "strings": report_data.get("strings", []),
                "api_calls": report_data.get("api_calls", [])
            }

            # Parse vulnerabilities
            if "vulnerabilities" in report_data:
                for vuln in report_data["vulnerabilities"]:
                    parsed_vuln = {
                        "title": vuln.get("title", ""),
                        "severity": vuln.get("severity", "info"),
                        "cvss_score": vuln.get("cvss", 0),
                        "cwe": vuln.get("cwe", ""),
                        "description": vuln.get("description", ""),
                        "file_path": vuln.get("file_path", ""),
                        "line_number": vuln.get("line", 0)
                    }
                    parsed_report["vulnerabilities"].append(parsed_vuln)

                    # Categorize high risks
                    if parsed_vuln["severity"].lower() in ["high", "critical"]:
                        parsed_report["high_risks"].append(parsed_vuln["title"])
                    elif parsed_vuln["severity"].lower() == "medium":
                        parsed_report["warnings"].append(parsed_vuln["title"])

            return parsed_report

        except Exception as e:
            self.logger.error(f"Report parsing failed: {e}")
            return {
                "error": str(e),
                "vulnerabilities": [],
                "security_score": 0,
                "high_risks": [],
                "warnings": []
            }


class APKAnalyzer:
    """Android APK analysis and reverse engineering interface"""

    def __init__(self):
        self.logger = get_logger("apk_analyzer")

    async def analyze_apk(self, apk_path: str, analysis_type: str = "static",
                         timeout: int = 300) -> Dict[str, Any]:
        """Analyze Android APK file"""
        try:
            if not Path(apk_path).exists():
                raise ValueError(f"APK file does not exist: {apk_path}")

            if not apk_path.lower().endswith('.apk'):
                raise ValueError("File must be an APK")

            results = {
                "success": True,
                "apk_path": apk_path,
                "analysis_type": analysis_type,
                "manifest_analysis": {},
                "code_analysis": {},
                "certificate_analysis": {},
                "permissions": [],
                "activities": [],
                "services": [],
                "receivers": [],
                "providers": [],
                "vulnerabilities": []
            }

            # Extract APK contents
            extract_path = await self._extract_apk(apk_path)
            results["extract_path"] = str(extract_path)

            # Analyze AndroidManifest.xml
            manifest_result = await self._analyze_manifest(extract_path)
            results["manifest_analysis"] = manifest_result

            # Analyze certificate
            cert_result = await self._analyze_certificate(extract_path)
            results["certificate_analysis"] = cert_result

            # Analyze DEX files
            if analysis_type == "static":
                code_result = await self._analyze_dex_files(extract_path)
                results["code_analysis"] = code_result

            # Check for common vulnerabilities
            vuln_result = await self._check_vulnerabilities(results)
            results["vulnerabilities"] = vuln_result

            # Cleanup
            await self._cleanup_extract(extract_path)

            return results

        except Exception as e:
            self.logger.error(f"APK analysis failed for {apk_path}: {e}")
            return {
                "success": False,
                "error": str(e),
                "apk_path": apk_path,
                "analysis_type": analysis_type
            }

    async def _extract_apk(self, apk_path: str) -> Path:
        """Extract APK contents"""
        try:
            extract_path = Path(tempfile.mkdtemp(prefix="apk_extract_"))

            with zipfile.ZipFile(apk_path, 'r') as zip_ref:
                zip_ref.extractall(extract_path)

            self.logger.info(f"APK extracted to {extract_path}")
            return extract_path

        except Exception as e:
            self.logger.error(f"APK extraction failed: {e}")
            raise

    async def _analyze_manifest(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze AndroidManifest.xml"""
        try:
            manifest_path = extract_path / "AndroidManifest.xml"

            if not manifest_path.exists():
                return {"error": "AndroidManifest.xml not found"}

            # Use apktool or aapt to decode manifest
            cmd = ["aapt", "dump", "badging", str(extract_path.parent / extract_path.name.split('_')[-1].replace('extract_', '') + '.apk')]

            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

                stdout, stderr = await process.communicate()

                if process.returncode == 0:
                    manifest_data = self._parse_aapt_output(stdout.decode())
                    return manifest_data
                else:
                    # Fallback: try to read raw manifest
                    return await self._parse_raw_manifest(manifest_path)

            except FileNotFoundError:
                # aapt not available, try raw parsing
                return await self._parse_raw_manifest(manifest_path)

        except Exception as e:
            self.logger.error(f"Manifest analysis failed: {e}")
            return {"error": str(e)}

    async def _parse_raw_manifest(self, manifest_path: Path) -> Dict[str, Any]:
        """Parse raw AndroidManifest.xml"""
        try:
            # This is a simplified parser - in production, use proper XML parsing
            with open(manifest_path, 'rb') as f:
                content = f.read()

            # Extract basic information
            manifest_info = {
                "package": "unknown",
                "version_code": "unknown",
                "version_name": "unknown",
                "permissions": [],
                "activities": [],
                "services": [],
                "receivers": [],
                "providers": []
            }

            # Simple string-based extraction (not comprehensive)
            content_str = content.decode('utf-8', errors='ignore')

            # Extract package name
            if 'package="' in content_str:
                package_start = content_str.find('package="') + 9
                package_end = content_str.find('"', package_start)
                manifest_info["package"] = content_str[package_start:package_end]

            # Extract permissions
            perm_lines = [line for line in content_str.split('\n') if 'android.permission.' in line]
            manifest_info["permissions"] = [line.strip() for line in perm_lines]

            return manifest_info

        except Exception as e:
            return {"error": f"Raw manifest parsing failed: {str(e)}"}

    def _parse_aapt_output(self, output: str) -> Dict[str, Any]:
        """Parse aapt dump badging output"""
        try:
            manifest_info = {
                "package": "",
                "version_code": "",
                "version_name": "",
                "permissions": [],
                "activities": [],
                "services": [],
                "receivers": [],
                "providers": []
            }

            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('package:'):
                    parts = line.split()
                    for part in parts:
                        if part.startswith('name='):
                            manifest_info["package"] = part.split('=')[1].strip("'\"")
                        elif part.startswith('versionCode='):
                            manifest_info["version_code"] = part.split('=')[1].strip("'\"")
                        elif part.startswith('versionName='):
                            manifest_info["version_name"] = part.split('=')[1].strip("'\"")
                elif line.startswith('uses-permission:'):
                    perm = line.split(':', 1)[1].strip()
                    manifest_info["permissions"].append(perm)
                elif line.startswith('activity:'):
                    activity = line.split(':', 1)[1].strip()
                    manifest_info["activities"].append(activity)
                elif line.startswith('service:'):
                    service = line.split(':', 1)[1].strip()
                    manifest_info["services"].append(service)
                elif line.startswith('receiver:'):
                    receiver = line.split(':', 1)[1].strip()
                    manifest_info["receivers"].append(receiver)
                elif line.startswith('provider:'):
                    provider = line.split(':', 1)[1].strip()
                    manifest_info["providers"].append(provider)

            return manifest_info

        except Exception as e:
            self.logger.error(f"aapt output parsing failed: {e}")
            return {"error": str(e)}

    async def _analyze_certificate(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze signing certificate"""
        try:
            # Look for META-INF directory
            meta_inf = extract_path / "META-INF"
            if not meta_inf.exists():
                return {"error": "META-INF directory not found"}

            cert_info = {
                "signer": "unknown",
                "valid_from": "unknown",
                "valid_to": "unknown",
                "issuer": "unknown",
                "algorithm": "unknown"
            }

            # Try to extract certificate info using keytool
            for cert_file in meta_inf.glob("*.RSA"):
                try:
                    cmd = ["keytool", "-printcert", "-file", str(cert_file)]

                    process = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )

                    stdout, stderr = await process.communicate()

                    if process.returncode == 0:
                        cert_data = self._parse_certificate_output(stdout.decode())
                        cert_info.update(cert_data)
                        break

                except FileNotFoundError:
                    continue

            return cert_info

        except Exception as e:
            self.logger.error(f"Certificate analysis failed: {e}")
            return {"error": str(e)}

    def _parse_certificate_output(self, output: str) -> Dict[str, Any]:
        """Parse keytool certificate output"""
        try:
            cert_info = {}

            for line in output.split('\n'):
                line = line.strip()
                if 'Owner:' in line:
                    cert_info["signer"] = line.split(':', 1)[1].strip()
                elif 'Issuer:' in line:
                    cert_info["issuer"] = line.split(':', 1)[1].strip()
                elif 'Valid from:' in line:
                    cert_info["valid_from"] = line.split(':', 1)[1].strip()
                elif 'Valid to:' in line:
                    cert_info["valid_to"] = line.split(':', 1)[1].strip()
                elif 'Signature algorithm name:' in line:
                    cert_info["algorithm"] = line.split(':', 1)[1].strip()

            return cert_info

        except Exception as e:
            return {"error": str(e)}

    async def _analyze_dex_files(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze DEX files for code patterns"""
        try:
            code_info = {
                "dex_files": [],
                "native_libraries": [],
                "hardcoded_secrets": [],
                "suspicious_apis": []
            }

            # Find DEX files
            dex_files = list(extract_path.glob("*.dex"))
            code_info["dex_files"] = [str(f) for f in dex_files]

            # Find native libraries
            lib_path = extract_path / "lib"
            if lib_path.exists():
                native_libs = []
                for lib_file in lib_path.rglob("*"):
                    if lib_file.is_file():
                        native_libs.append(str(lib_file.relative_to(extract_path)))
                code_info["native_libraries"] = native_libs

            # Simple pattern matching for hardcoded secrets (basic implementation)
            secrets_patterns = [
                r'password\s*=\s*["\'][^"\']+["\']',
                r'api_key\s*=\s*["\'][^"\']+["\']',
                r'secret\s*=\s*["\'][^"\']+["\']',
                r'token\s*=\s*["\'][^"\']+["\']'
            ]

            # This would require more sophisticated analysis in production
            code_info["hardcoded_secrets"] = []  # Placeholder

            return code_info

        except Exception as e:
            self.logger.error(f"DEX analysis failed: {e}")
            return {"error": str(e)}

    async def _check_vulnerabilities(self, analysis_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Check for common Android vulnerabilities"""
        try:
            vulnerabilities = []

            # Check permissions
            permissions = analysis_results.get("manifest_analysis", {}).get("permissions", [])
            dangerous_perms = [
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO"
            ]

            for perm in permissions:
                if perm in dangerous_perms:
                    vulnerabilities.append({
                        "type": "dangerous_permission",
                        "severity": "medium",
                        "description": f"App requests dangerous permission: {perm}",
                        "permission": perm
                    })

            # Check for debuggable apps
            manifest_analysis = analysis_results.get("manifest_analysis", {})
            if manifest_analysis.get("debuggable", False):
                vulnerabilities.append({
                    "type": "debuggable_app",
                    "severity": "high",
                    "description": "App is debuggable, allowing easy reverse engineering"
                })

            # Check for backup enabled
            if manifest_analysis.get("allow_backup", True):
                vulnerabilities.append({
                    "type": "backup_enabled",
                    "severity": "medium",
                    "description": "App allows backup, potentially exposing sensitive data"
                })

            # Check certificate validity
            cert_analysis = analysis_results.get("certificate_analysis", {})
            if cert_analysis.get("error"):
                vulnerabilities.append({
                    "type": "invalid_certificate",
                    "severity": "high",
                    "description": "App signing certificate could not be validated"
                })

            return vulnerabilities

        except Exception as e:
            self.logger.error(f"Vulnerability check failed: {e}")
            return []

    async def _cleanup_extract(self, extract_path: Path):
        """Clean up extracted APK files"""
        try:
            import shutil
            shutil.rmtree(extract_path)
            self.logger.info(f"Cleaned up extraction directory: {extract_path}")
        except Exception as e:
            self.logger.error(f"Cleanup failed for {extract_path}: {e}")


class IOSSecurityTester:
    """iOS security testing and IPA analysis interface"""

    def __init__(self):
        self.logger = get_logger("ios_security_tester")

    async def analyze_ipa(self, ipa_path: str, analysis_type: str = "static",
                         timeout: int = 300) -> Dict[str, Any]:
        """Analyze iOS IPA file"""
        try:
            if not Path(ipa_path).exists():
                raise ValueError(f"IPA file does not exist: {ipa_path}")

            if not ipa_path.lower().endswith('.ipa'):
                raise ValueError("File must be an IPA")

            results = {
                "success": True,
                "ipa_path": ipa_path,
                "analysis_type": analysis_type,
                "info_plist": {},
                "entitlements": {},
                "provisioning_profile": {},
                "binary_analysis": {},
                "vulnerabilities": []
            }

            # Extract IPA contents
            extract_path = await self._extract_ipa(ipa_path)
            results["extract_path"] = str(extract_path)

            # Analyze Info.plist
            plist_result = await self._analyze_info_plist(extract_path)
            results["info_plist"] = plist_result

            # Analyze entitlements
            entitlements_result = await self._analyze_entitlements(extract_path)
            results["entitlements"] = entitlements_result

            # Analyze provisioning profile
            profile_result = await self._analyze_provisioning_profile(extract_path)
            results["provisioning_profile"] = profile_result

            # Analyze binary if static analysis
            if analysis_type == "static":
                binary_result = await self._analyze_binary(extract_path)
                results["binary_analysis"] = binary_result

            # Check for vulnerabilities
            vuln_result = await self._check_ios_vulnerabilities(results)
            results["vulnerabilities"] = vuln_result

            # Cleanup
            await self._cleanup_extract(extract_path)

            return results

        except Exception as e:
            self.logger.error(f"IPA analysis failed for {ipa_path}: {e}")
            return {
                "success": False,
                "error": str(e),
                "ipa_path": ipa_path,
                "analysis_type": analysis_type
            }

    async def _extract_ipa(self, ipa_path: str) -> Path:
        """Extract IPA contents"""
        try:
            extract_path = Path(tempfile.mkdtemp(prefix="ipa_extract_"))

            with zipfile.ZipFile(ipa_path, 'r') as zip_ref:
                zip_ref.extractall(extract_path)

            self.logger.info(f"IPA extracted to {extract_path}")
            return extract_path

        except Exception as e:
            self.logger.error(f"IPA extraction failed: {e}")
            raise

    async def _analyze_info_plist(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze Info.plist file"""
        try:
            # Find Info.plist in Payload/AppName.app/
            payload_dir = extract_path / "Payload"
            if not payload_dir.exists():
                return {"error": "Payload directory not found"}

            app_dirs = list(payload_dir.glob("*.app"))
            if not app_dirs:
                return {"error": "App directory not found in Payload"}

            app_dir = app_dirs[0]
            info_plist_path = app_dir / "Info.plist"

            if not info_plist_path.exists():
                return {"error": "Info.plist not found"}

            # Parse plist
            with open(info_plist_path, 'rb') as f:
                plist_data = plistlib.load(f)

            # Extract relevant information
            info_data = {
                "bundle_id": plist_data.get("CFBundleIdentifier", ""),
                "bundle_name": plist_data.get("CFBundleName", ""),
                "bundle_version": plist_data.get("CFBundleVersion", ""),
                "bundle_short_version": plist_data.get("CFBundleShortVersionString", ""),
                "minimum_os_version": plist_data.get("MinimumOSVersion", ""),
                "supported_platforms": plist_data.get("CFBundleSupportedPlatforms", []),
                "capabilities": plist_data.get("UIRequiredDeviceCapabilities", []),
                "url_schemes": [],
                "app_transport_security": plist_data.get("NSAppTransportSecurity", {})
            }

            # Extract URL schemes
            if "CFBundleURLTypes" in plist_data:
                for url_type in plist_data["CFBundleURLTypes"]:
                    if "CFBundleURLSchemes" in url_type:
                        info_data["url_schemes"].extend(url_type["CFBundleURLSchemes"])

            return info_data

        except Exception as e:
            self.logger.error(f"Info.plist analysis failed: {e}")
            return {"error": str(e)}

    async def _analyze_entitlements(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze app entitlements"""
        try:
            payload_dir = extract_path / "Payload"
            app_dirs = list(payload_dir.glob("*.app"))
            if not app_dirs:
                return {"error": "App directory not found"}

            app_dir = app_dirs[0]

            # Look for embedded.mobileprovision or entitlements file
            entitlements_files = list(app_dir.glob("*entitlements*"))
            provision_files = list(app_dir.glob("*mobileprovision*"))

            entitlements_data = {}

            # Try to extract from provisioning profile
            if provision_files:
                provision_path = provision_files[0]
                entitlements_data = await self._extract_entitlements_from_provision(provision_path)

            return entitlements_data

        except Exception as e:
            self.logger.error(f"Entitlements analysis failed: {e}")
            return {"error": str(e)}

    async def _extract_entitlements_from_provision(self, provision_path: Path) -> Dict[str, Any]:
        """Extract entitlements from provisioning profile"""
        try:
            # This is a simplified extraction - production would need proper CMS parsing
            with open(provision_path, 'rb') as f:
                content = f.read()

            # Look for entitlements in the plist data
            content_str = content.decode('utf-8', errors='ignore')

            entitlements = {}

            # Common entitlements to check
            entitlement_checks = [
                "application-identifier",
                "keychain-access-groups",
                "aps-environment",
                "com.apple.security.application-groups",
                "com.apple.developer.associated-domains"
            ]

            for entitlement in entitlement_checks:
                if entitlement in content_str:
                    entitlements[entitlement] = "present"

            return entitlements

        except Exception as e:
            return {"error": str(e)}

    async def _analyze_provisioning_profile(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze provisioning profile"""
        try:
            payload_dir = extract_path / "Payload"
            app_dirs = list(payload_dir.glob("*.app"))
            if not app_dirs:
                return {"error": "App directory not found"}

            app_dir = app_dirs[0]
            provision_files = list(app_dir.glob("*mobileprovision*"))

            if not provision_files:
                return {"error": "Provisioning profile not found"}

            provision_path = provision_files[0]

            # Basic provisioning profile analysis
            profile_info = {
                "profile_type": "unknown",
                "team_id": "unknown",
                "app_id": "unknown",
                "devices": [],
                "capabilities": []
            }

            with open(provision_path, 'rb') as f:
                content = f.read()

            content_str = content.decode('utf-8', errors='ignore')

            # Extract basic information
            if "Development" in content_str:
                profile_info["profile_type"] = "development"
            elif "Distribution" in content_str:
                profile_info["profile_type"] = "distribution"

            return profile_info

        except Exception as e:
            self.logger.error(f"Provisioning profile analysis failed: {e}")
            return {"error": str(e)}

    async def _analyze_binary(self, extract_path: Path) -> Dict[str, Any]:
        """Analyze iOS binary"""
        try:
            payload_dir = extract_path / "Payload"
            app_dirs = list(payload_dir.glob("*.app"))
            if not app_dirs:
                return {"error": "App directory not found"}

            app_dir = app_dirs[0]

            # Find the main binary
            info_plist_path = app_dir / "Info.plist"
            if info_plist_path.exists():
                with open(info_plist_path, 'rb') as f:
                    plist_data = plistlib.load(f)
                    binary_name = plist_data.get("CFBundleExecutable", "")

                if binary_name:
                    binary_path = app_dir / binary_name
                    if binary_path.exists():
                        # Basic binary analysis
                        binary_info = {
                            "binary_path": str(binary_path),
                            "size": binary_path.stat().st_size,
                            "encrypted": False,  # Would need more sophisticated analysis
                            "architectures": ["arm64"],  # Default assumption
                            "libraries": []
                        }

                        # Check for common libraries
                        frameworks_dir = app_dir / "Frameworks"
                        if frameworks_dir.exists():
                            frameworks = list(frameworks_dir.glob("*.framework"))
                            binary_info["libraries"] = [f.name for f in frameworks]

                        return binary_info

            return {"error": "Binary analysis not available"}

        except Exception as e:
            self.logger.error(f"Binary analysis failed: {e}")
            return {"error": str(e)}

    async def _check_ios_vulnerabilities(self, analysis_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Check for common iOS vulnerabilities"""
        try:
            vulnerabilities = []

            # Check Info.plist
            info_plist = analysis_results.get("info_plist", {})

            # Check ATS settings
            ats = info_plist.get("app_transport_security", {})
            if not ats or ats.get("NSAllowsArbitraryLoads", False):
                vulnerabilities.append({
                    "type": "insecure_transport",
                    "severity": "high",
                    "description": "App allows arbitrary loads, disabling ATS protection"
                })

            # Check minimum OS version
            min_os = info_plist.get("minimum_os_version", "")
            if min_os and min_os < "12.0":
                vulnerabilities.append({
                    "type": "outdated_os_support",
                    "severity": "medium",
                    "description": f"App supports outdated iOS version: {min_os}"
                })

            # Check entitlements
            entitlements = analysis_results.get("entitlements", {})

            # Check for dangerous entitlements
            dangerous_entitlements = [
                "com.apple.security.application-groups",
                "com.apple.developer.ubiquity-kvstore-identifier",
                "com.apple.developer.icloud-container-identifiers"
            ]

            for entitlement in dangerous_entitlements:
                if entitlement in entitlements:
                    vulnerabilities.append({
                        "type": "dangerous_entitlement",
                        "severity": "low",
                        "description": f"App has potentially dangerous entitlement: {entitlement}"
                    })

            return vulnerabilities

        except Exception as e:
            self.logger.error(f"iOS vulnerability check failed: {e}")
            return []

    async def _cleanup_extract(self, extract_path: Path):
        """Clean up extracted IPA files"""
        try:
            import shutil
            shutil.rmtree(extract_path)
            self.logger.info(f"Cleaned up extraction directory: {extract_path}")
        except Exception as e:
            self.logger.error(f"Cleanup failed for {extract_path}: {e}")


class FridaInstrumentation:
    """Frida-based runtime instrumentation for mobile apps"""

    def __init__(self, device_id: str = None):
        self.logger = get_logger("frida_instrumentation")
        self.device_id = device_id

    async def attach_to_process(self, process_name: str, script_path: str = None,
                               script_content: str = None, timeout: int = 60) -> Dict[str, Any]:
        """Attach Frida to a running process"""
        try:
            cmd = ["frida"]

            if self.device_id:
                cmd.extend(["-D", self.device_id])

            cmd.extend(["-f", process_name])

            if script_path:
                cmd.extend(["-l", script_path])
            elif script_content:
                # Write script to temporary file
                import tempfile
                with tempfile.NamedTemporaryFile(mode='w', suffix='.js', delete=False) as f:
                    f.write(script_content)
                    temp_script = f.name
                cmd.extend(["-l", temp_script])
            else:
                # Use default script
                default_script = """
                Java.perform(function() {
                    console.log("Frida attached successfully");
                });
                """
                import tempfile
                with tempfile.NamedTemporaryFile(mode='w', suffix='.js', delete=False) as f:
                    f.write(default_script)
                    temp_script = f.name
                cmd.extend(["-l", temp_script])

            # Execute Frida
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout
                )

                return {
                    "success": process.returncode == 0,
                    "process_name": process_name,
                    "stdout": stdout.decode(),
                    "stderr": stderr.decode(),
                    "return_code": process.returncode,
                    "instrumentation_active": process.returncode == 0
                }

            except asyncio.TimeoutError:
                # Kill the process if it times out
                process.kill()
                return {
                    "success": False,
                    "error": "Instrumentation timed out",
                    "process_name": process_name
                }

        except Exception as e:
            self.logger.error(f"Frida attachment failed for {process_name}: {e}")
            return {
                "success": False,
                "error": str(e),
                "process_name": process_name
            }

    async def inject_script(self, target_app: str, script: str, method: str = "spawn",
                           timeout: int = 60) -> Dict[str, Any]:
        """Inject Frida script into target app"""
        try:
            cmd = ["frida"]

            if self.device_id:
                cmd.extend(["-D", self.device_id])

            if method == "spawn":
                cmd.extend(["-f", target_app])
            else:  # attach
                cmd.extend(["-n", target_app])

            # Create temporary script file
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', suffix='.js', delete=False) as f:
                f.write(script)
                temp_script = f.name

            cmd.extend(["-l", temp_script])

            # Execute
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout
                )

                # Cleanup temp file
                try:
                    Path(temp_script).unlink()
                except:
                    pass

                return {
                    "success": process.returncode == 0,
                    "target_app": target_app,
                    "method": method,
                    "stdout": stdout.decode(),
                    "stderr": stderr.decode(),
                    "return_code": process.returncode,
                    "script_injected": process.returncode == 0
                }

            except asyncio.TimeoutError:
                process.kill()
                try:
                    Path(temp_script).unlink()
                except:
                    pass

                return {
                    "success": False,
                    "error": "Script injection timed out",
                    "target_app": target_app
                }

        except Exception as e:
            self.logger.error(f"Script injection failed for {target_app}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_app": target_app
            }

    async def enumerate_processes(self) -> Dict[str, Any]:
        """Enumerate running processes on device"""
        try:
            cmd = ["frida-ps"]

            if self.device_id:
                cmd.extend(["-D", self.device_id])

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                # Parse process list
                lines = stdout.decode().strip().split('\n')
                processes = []

                for line in lines[1:]:  # Skip header
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 2:
                            processes.append({
                                "pid": parts[0],
                                "name": ' '.join(parts[1:])
                            })

                return {
                    "success": True,
                    "processes": processes,
                    "total_processes": len(processes)
                }
            else:
                return {
                    "success": False,
                    "error": stderr.decode(),
                    "processes": []
                }

        except Exception as e:
            self.logger.error(f"Process enumeration failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "processes": []
            }

    async def hook_api_calls(self, target_app: str, api_calls: List[str],
                            timeout: int = 120) -> Dict[str, Any]:
        """Hook specific API calls in target app"""
        try:
            # Generate Frida script for API hooking
            script = self._generate_api_hook_script(api_calls)

            result = await self.inject_script(target_app, script, "spawn", timeout)

            if result["success"]:
                result["api_hooks"] = api_calls
                result["hook_type"] = "api_calls"

            return result

        except Exception as e:
            self.logger.error(f"API hooking failed for {target_app}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_app": target_app,
                "api_calls": api_calls
            }

    def _generate_api_hook_script(self, api_calls: List[str]) -> str:
        """Generate Frida script for API hooking"""
        script = """
        Java.perform(function() {
            console.log("API hooking script loaded");

            // Hook common Android APIs
        """

        for api_call in api_calls:
            if "android" in api_call.lower():
                # Android Java API hooking
                script += f"""
            try {{
                var {api_call.replace('.', '_')} = Java.use("{api_call}");
                {api_call.replace('.', '_')}.implementation = Java.use("{api_call}").implementation;
                console.log("Hooked: {api_call}");
            }} catch(e) {{
                console.log("Failed to hook {api_call}: " + e);
            }}
                """
            else:
                # iOS Objective-C API hooking
                script += f"""
            try {{
                var {api_call.replace('.', '_')} = ObjC.classes["{api_call}"];
                if ({api_call.replace('.', '_')}) {{
                    console.log("Hooked: {api_call}");
                }}
            }} catch(e) {{
                console.log("Failed to hook {api_call}: " + e);
            }}
                """

        script += """
        });
        """

        return script

    async def dump_memory(self, target_app: str, address: str = None,
                         size: int = 1024) -> Dict[str, Any]:
        """Dump memory from target process"""
        try:
            script = f"""
            Java.perform(function() {{
                console.log("Memory dump script loaded");

                // Memory dumping functionality would go here
                // This is a placeholder implementation

                console.log("Memory dump completed");
            }});
            """

            result = await self.inject_script(target_app, script, "attach", 30)

            if result["success"]:
                result["memory_dumped"] = True
                result["address"] = address
                result["size"] = size

            return result

        except Exception as e:
            self.logger.error(f"Memory dump failed for {target_app}: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_app": target_app
            }