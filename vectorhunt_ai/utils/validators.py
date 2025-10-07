"""
Enhanced input validation utilities for VectorHunt AI.
Provides comprehensive validation for security operations with enterprise-grade checks.
"""

import re
import ipaddress
import json
from typing import List, Union, Optional, Dict, Any
from urllib.parse import urlparse
import dns.resolver
import socket

from .logging import get_logger

logger = get_logger("validators")


class InputValidator:
    """Comprehensive input validation for security operations"""
    
    @staticmethod
    def validate_ip_address(ip: str) -> bool:
        """Validate IP address format (IPv4 and IPv6)"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_ip_range(ip_range: str) -> bool:
        """Validate IP range/CIDR notation"""
        try:
            ipaddress.ip_network(ip_range, strict=False)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_domain(domain: str) -> bool:
        """Validate domain name format with comprehensive checks"""
        if not domain or len(domain) > 253:
            return False
        
        # Basic format check
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
        if not re.match(pattern, domain):
            return False
        
        # Check for valid TLD
        parts = domain.split('.')
        if len(parts) < 2:
            return False
        
        tld = parts[-1].lower()
        # Basic TLD validation (not exhaustive)
        if len(tld) < 2 or not tld.isalpha():
            return False
        
        return True
    
    @staticmethod
    def validate_url(url: str) -> bool:
        """Validate URL format with security checks"""
        try:
            result = urlparse(url)
            
            # Check required components
            if not all([result.scheme, result.netloc]):
                return False
            
            # Check allowed schemes
            allowed_schemes = ['http', 'https', 'ftp', 'ftps']
            if result.scheme.lower() not in allowed_schemes:
                return False
            
            # Validate hostname part
            hostname = result.hostname
            if hostname:
                # Check if it's an IP address or domain
                if not (InputValidator.validate_ip_address(hostname) or 
                       InputValidator.validate_domain(hostname)):
                    return False
            
            return True
            
        except Exception:
            return False
    
    @staticmethod
    def validate_port(port: Union[str, int]) -> bool:
        """Validate port number"""
        try:
            port_num = int(port)
            return 1 <= port_num <= 65535
        except (ValueError, TypeError):
            return False
    
    @staticmethod
    def validate_email(email: str) -> bool:
        """Validate email address format"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))
    
    @staticmethod
    def validate_cve_id(cve_id: str) -> bool:
        """Validate CVE identifier format"""
        pattern = r'^CVE-\d{4}-\d{4,}$'
        return bool(re.match(pattern, cve_id))
    
    @staticmethod
    def validate_json(json_string: str) -> bool:
        """Validate JSON format"""
        try:
            json.loads(json_string)
            return True
        except (json.JSONDecodeError, TypeError):
            return False
    
    @staticmethod
    def sanitize_input(input_str: str) -> str:
        """Sanitize input string to prevent injection attacks"""
        if not isinstance(input_str, str):
            return ""
        
        # Remove potentially dangerous characters
        dangerous_chars = ['<', '>', '"', "'", '&', ';', '|', '`', '$', '\n', '\r']
        sanitized = input_str
        
        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '')
        
        # Limit length
        sanitized = sanitized[:1000]
        
        return sanitized.strip()
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitize filename for safe file operations"""
        if not isinstance(filename, str):
            return "unknown"
        
        # Remove path traversal attempts
        filename = filename.replace('..', '').replace('/', '').replace('\\', '')
        
        # Remove dangerous characters
        dangerous_chars = ['<', '>', ':', '"', '|', '?', '*', '\n', '\r', '\t']
        for char in dangerous_chars:
            filename = filename.replace(char, '_')
        
        # Ensure reasonable length
        filename = filename[:255]
        
        # Ensure not empty
        if not filename.strip():
            filename = "sanitized_file"
        
        return filename.strip()
    
    @staticmethod
    def is_internal_ip(ip: str) -> bool:
        """Check if IP address is internal/private"""
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False
    
    @staticmethod
    def is_internal_ip(ip: str) -> bool:
        """Check if IP address is internal/private"""
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False
    
    @staticmethod
    def validate_scan_targets(targets: List[str]) -> List[str]:
        """Validate and filter scan targets"""
        valid_targets = []
        
        for target in targets:
            target = target.strip()
            
            # Check if it's an IP address
            if InputValidator.validate_ip_address(target):
                valid_targets.append(target)
            # Check if it's an IP range
            elif InputValidator.validate_ip_range(target):
                valid_targets.append(target)
            # Check if it's a domain
            elif InputValidator.validate_domain(target):
                valid_targets.append(target)
            # Check if it's a URL
            elif InputValidator.validate_url(target):
                valid_targets.append(target)
            else:
                logger.warning(f"Invalid target format: {target}")
        
        return valid_targets
    
    @staticmethod
    def validate_command_injection(command: str) -> bool:
        """Check for potential command injection attempts"""
        if not isinstance(command, str):
            return False
        
        dangerous_patterns = [
            r'[;&|`$]',  # Command separators and substitution
            r'\$\(',     # Command substitution
            r'\.\./',    # Directory traversal
            r'rm\s+',    # Delete commands
            r'sudo\s+',  # Privilege escalation
            r'chmod\s+', # Permission changes
            r'>/dev/',   # Device access
            r'<\s*\(',   # Process substitution
            r'>\s*\(',   # Process substitution
            r'\|\s*\(',  # Pipe to process substitution
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                logger.warning(f"Dangerous pattern detected in command: {pattern}")
                return False
        
        return True
    
    @staticmethod
    def validate_sql_query(query: str) -> bool:
        """Validate SQL query for safety"""
        if not isinstance(query, str):
            return False
        
        query_lower = query.lower().strip()
        
        # Check for dangerous SQL operations
        dangerous_operations = [
            'drop table', 'drop database', 'delete from', 'truncate',
            'alter table', 'create table', 'insert into', 'update set',
            'grant', 'revoke', 'exec', 'execute', 'xp_cmdshell'
        ]
        
        for operation in dangerous_operations:
            if operation in query_lower:
                logger.warning(f"Dangerous SQL operation detected: {operation}")
                return False
        
        return True
    
    @staticmethod
    def validate_regex_pattern(pattern: str) -> bool:
        """Validate regex pattern for safety"""
        try:
            # Check for catastrophic backtracking patterns
            dangerous_patterns = [
                r'\(\?\=.*\)\+',  # Positive lookahead with quantifier
                r'\(\?\!.*\)\+',  # Negative lookahead with quantifier
                r'\(\?\<\=.*\)\+', # Positive lookbehind with quantifier
                r'\(\?\<\!.*\)\+', # Negative lookbehind with quantifier
                r'\(\.\*\)\+',    # Greedy quantifier on .*
                r'\(\.\+\)\+',    # Greedy quantifier on .+
            ]
            
            for dangerous in dangerous_patterns:
                if re.search(dangerous, pattern):
                    logger.warning(f"Potentially dangerous regex pattern: {pattern}")
                    return False
            
            # Try to compile the pattern
            re.compile(pattern)
            return True
            
        except re.error:
            return False


class SecurityValidator:
    """Advanced security validation for enterprise environments"""
    
    @staticmethod
    def validate_api_key(api_key: str) -> Dict[str, Any]:
        """Validate API key format and strength"""
        validation_result = {
            "valid": False,
            "strength": "weak",
            "issues": []
        }
        
        if not api_key or not isinstance(api_key, str):
            validation_result["issues"].append("API key is empty or invalid type")
            return validation_result
        
        # Check minimum length
        if len(api_key) < 32:
            validation_result["issues"].append("API key too short (minimum 32 characters)")
        
        # Check for sufficient entropy
        unique_chars = len(set(api_key))
        if unique_chars < 16:
            validation_result["issues"].append("API key has insufficient entropy")
        
        # Check for common patterns
        if api_key.lower() in ['test', 'demo', 'example', 'default']:
            validation_result["issues"].append("API key appears to be a default/test key")
        
        # Check character composition
        has_upper = any(c.isupper() for c in api_key)
        has_lower = any(c.islower() for c in api_key)
        has_digit = any(c.isdigit() for c in api_key)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in api_key)
        
        char_types = sum([has_upper, has_lower, has_digit, has_special])
        
        if char_types < 3:
            validation_result["issues"].append("API key should contain multiple character types")
        
        # Determine strength
        if len(validation_result["issues"]) == 0:
            validation_result["strength"] = "strong"
            validation_result["valid"] = True
        elif len(validation_result["issues"]) <= 2:
            validation_result["strength"] = "medium"
            validation_result["valid"] = True
        else:
            validation_result["strength"] = "weak"
            validation_result["valid"] = False
        
        return validation_result
    
    @staticmethod
    def validate_password_strength(password: str) -> Dict[str, Any]:
        """Validate password strength with detailed feedback"""
        checks = {
            'length': len(password) >= 12,
            'uppercase': bool(re.search(r'[A-Z]', password)),
            'lowercase': bool(re.search(r'[a-z]', password)),
            'digits': bool(re.search(r'\d', password)),
            'special': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password)),
            'no_common': password.lower() not in [
                'password', '123456', 'admin', 'root', 'user', 'test',
                'password123', 'admin123', 'qwerty', 'letmein'
            ],
            'no_sequential': not bool(re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde)', password.lower())),
            'no_repeated': not bool(re.search(r'(.)\1{2,}', password))
        }
        
        # Calculate strength score
        score = sum(checks.values()) / len(checks) * 100
        
        if score >= 87.5:  # 7/8 checks passed
            strength = "very_strong"
        elif score >= 75:   # 6/8 checks passed
            strength = "strong"
        elif score >= 62.5: # 5/8 checks passed
            strength = "medium"
        elif score >= 50:   # 4/8 checks passed
            strength = "weak"
        else:
            strength = "very_weak"
        
        return {
            "strength": strength,
            "score": score,
            "checks": checks,
            "recommendations": SecurityValidator._get_password_recommendations(checks)
        }
    
    @staticmethod
    def _get_password_recommendations(checks: Dict[str, bool]) -> List[str]:
        """Get password improvement recommendations"""
        recommendations = []
        
        if not checks['length']:
            recommendations.append("Use at least 12 characters")
        if not checks['uppercase']:
            recommendations.append("Include uppercase letters")
        if not checks['lowercase']:
            recommendations.append("Include lowercase letters")
        if not checks['digits']:
            recommendations.append("Include numbers")
        if not checks['special']:
            recommendations.append("Include special characters")
        if not checks['no_common']:
            recommendations.append("Avoid common passwords")
        if not checks['no_sequential']:
            recommendations.append("Avoid sequential characters")
        if not checks['no_repeated']:
            recommendations.append("Avoid repeated characters")
        
        return recommendations
    
    @staticmethod
    def is_internal_ip(ip: str) -> bool:
        """Check if IP address is internal/private"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except ValueError:
            return False
    
    @staticmethod
    def is_localhost(target: str) -> bool:
        """Check if target is localhost"""
        localhost_indicators = [
            '127.0.0.1', '::1', 'localhost', '0.0.0.0'
        ]
        
        return target.lower() in localhost_indicators
    
    @staticmethod
    def validate_scan_scope(targets: List[str], allowed_ranges: List[str]) -> Dict[str, Any]:
        """Validate that scan targets are within allowed scope"""
        validation_result = {
            "valid": True,
            "allowed_targets": [],
            "denied_targets": [],
            "warnings": []
        }
        
        for target in targets:
            target_allowed = False
            
            # Check against allowed ranges
            for allowed_range in allowed_ranges:
                try:
                    if InputValidator.validate_ip_address(target):
                        target_ip = ipaddress.ip_address(target)
                        allowed_network = ipaddress.ip_network(allowed_range, strict=False)
                        if target_ip in allowed_network:
                            target_allowed = True
                            break
                    elif InputValidator.validate_domain(target):
                        # For domains, check if they resolve to allowed ranges
                        try:
                            resolved_ip = socket.gethostbyname(target)
                            target_ip = ipaddress.ip_address(resolved_ip)
                            allowed_network = ipaddress.ip_network(allowed_range, strict=False)
                            if target_ip in allowed_network:
                                target_allowed = True
                                break
                        except socket.gaierror:
                            validation_result["warnings"].append(f"Could not resolve domain: {target}")
                except ValueError:
                    continue
            
            if target_allowed:
                validation_result["allowed_targets"].append(target)
            else:
                validation_result["denied_targets"].append(target)
                validation_result["valid"] = False
        
        return validation_result
    
    @staticmethod
    def validate_file_path(file_path: str, allowed_directories: List[str] = None) -> bool:
        """Validate file path for security"""
        if not isinstance(file_path, str):
            return False
        
        # Check for path traversal attempts
        if '..' in file_path or file_path.startswith('/'):
            return False
        
        # Check for dangerous file extensions
        dangerous_extensions = [
            '.exe', '.bat', '.cmd', '.com', '.scr', '.pif',
            '.sh', '.bash', '.zsh', '.fish',
            '.php', '.asp', '.aspx', '.jsp', '.py', '.rb', '.pl'
        ]
        
        file_extension = file_path.lower().split('.')[-1] if '.' in file_path else ''
        if f'.{file_extension}' in dangerous_extensions:
            logger.warning(f"Potentially dangerous file extension: {file_extension}")
            return False
        
        # Check against allowed directories
        if allowed_directories:
            path_allowed = any(
                file_path.startswith(allowed_dir) 
                for allowed_dir in allowed_directories
            )
            if not path_allowed:
                return False
        
        return True
    
    @staticmethod
    def validate_user_agent(user_agent: str) -> bool:
        """Validate User-Agent string"""
        if not isinstance(user_agent, str):
            return False
        
        # Check length
        if len(user_agent) > 500:
            return False
        
        # Check for suspicious patterns
        suspicious_patterns = [
            r'<script',
            r'javascript:',
            r'vbscript:',
            r'onload=',
            r'onerror=',
            r'eval\(',
            r'exec\('
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, user_agent, re.IGNORECASE):
                logger.warning(f"Suspicious pattern in User-Agent: {pattern}")
                return False
        
        return True
    
    @staticmethod
    def validate_http_header(header_name: str, header_value: str) -> bool:
        """Validate HTTP header name and value"""
        if not isinstance(header_name, str) or not isinstance(header_value, str):
            return False
        
        # Validate header name
        if not re.match(r'^[a-zA-Z0-9\-_]+$', header_name):
            return False
        
        # Check header value length
        if len(header_value) > 8192:  # 8KB limit
            return False
        
        # Check for header injection attempts
        if any(char in header_value for char in ['\r', '\n', '\0']):
            logger.warning("Header injection attempt detected")
            return False
        
        return True


class NetworkValidator:
    """Network-specific validation utilities"""
    
    @staticmethod
    def validate_network_range(network: str) -> Dict[str, Any]:
        """Validate and analyze network range"""
        try:
            net = ipaddress.ip_network(network, strict=False)
            
            return {
                "valid": True,
                "network": str(net),
                "network_address": str(net.network_address),
                "broadcast_address": str(net.broadcast_address),
                "netmask": str(net.netmask),
                "num_addresses": net.num_addresses,
                "is_private": net.is_private,
                "is_multicast": net.is_multicast,
                "is_reserved": net.is_reserved,
                "version": net.version
            }
            
        except ValueError as e:
            return {
                "valid": False,
                "error": str(e)
            }
    
    @staticmethod
    def validate_port_range(port_range: str) -> Dict[str, Any]:
        """Validate port range specification"""
        try:
            # Handle single port
            if port_range.isdigit():
                port = int(port_range)
                if 1 <= port <= 65535:
                    return {
                        "valid": True,
                        "ports": [port],
                        "count": 1,
                        "range_type": "single"
                    }
                else:
                    return {"valid": False, "error": "Port out of range"}
            
            # Handle port range (e.g., "80-443")
            if '-' in port_range:
                start_str, end_str = port_range.split('-', 1)
                start_port = int(start_str)
                end_port = int(end_str)
                
                if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                    return {"valid": False, "error": "Ports out of range"}
                
                if start_port > end_port:
                    return {"valid": False, "error": "Invalid range: start > end"}
                
                ports = list(range(start_port, end_port + 1))
                return {
                    "valid": True,
                    "ports": ports,
                    "count": len(ports),
                    "range_type": "range",
                    "start": start_port,
                    "end": end_port
                }
            
            # Handle comma-separated ports
            if ',' in port_range:
                port_list = []
                for port_str in port_range.split(','):
                    port_str = port_str.strip()
                    if port_str.isdigit():
                        port = int(port_str)
                        if 1 <= port <= 65535:
                            port_list.append(port)
                        else:
                            return {"valid": False, "error": f"Port out of range: {port}"}
                    else:
                        return {"valid": False, "error": f"Invalid port: {port_str}"}
                
                return {
                    "valid": True,
                    "ports": sorted(list(set(port_list))),  # Remove duplicates and sort
                    "count": len(set(port_list)),
                    "range_type": "list"
                }
            
            return {"valid": False, "error": "Invalid port range format"}
            
        except ValueError:
            return {"valid": False, "error": "Invalid port range format"}
    
    @staticmethod
    def is_routable_ip(ip: str) -> bool:
        """Check if IP address is routable (not private/reserved)"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return not (ip_obj.is_private or ip_obj.is_reserved or 
                       ip_obj.is_loopback or ip_obj.is_multicast)
        except ValueError:
            return False
    
    @staticmethod
    def resolve_hostname(hostname: str, timeout: int = 5) -> Dict[str, Any]:
        """Resolve hostname with validation"""
        try:
            # Set timeout for DNS resolution
            socket.setdefaulttimeout(timeout)
            
            # Resolve hostname
            ip_address = socket.gethostbyname(hostname)
            
            # Get additional info
            try:
                hostname_reverse = socket.gethostbyaddr(ip_address)[0]
            except socket.herror:
                hostname_reverse = None
            
            return {
                "success": True,
                "hostname": hostname,
                "ip_address": ip_address,
                "reverse_hostname": hostname_reverse,
                "is_private": SecurityValidator.is_internal_ip(ip_address),
                "is_routable": NetworkValidator.is_routable_ip(ip_address)
            }
            
        except socket.gaierror as e:
            return {
                "success": False,
                "hostname": hostname,
                "error": f"DNS resolution failed: {e}"
            }
        except Exception as e:
            return {
                "success": False,
                "hostname": hostname,
                "error": str(e)
            }
        finally:
            socket.setdefaulttimeout(None)  # Reset timeout


class PayloadValidator:
    """Validation for security testing payloads"""
    
    @staticmethod
    def validate_xss_payload(payload: str) -> Dict[str, Any]:
        """Validate XSS payload for safety and effectiveness"""
        validation_result = {
            "valid": True,
            "risk_level": "low",
            "payload_type": "unknown",
            "warnings": [],
            "effectiveness_score": 0
        }
        
        if not isinstance(payload, str):
            validation_result["valid"] = False
            validation_result["warnings"].append("Payload must be a string")
            return validation_result
        
        payload_lower = payload.lower()
        
        # Identify payload type
        if '<script' in payload_lower:
            validation_result["payload_type"] = "script_tag"
            validation_result["effectiveness_score"] += 30
        elif 'javascript:' in payload_lower:
            validation_result["payload_type"] = "javascript_protocol"
            validation_result["effectiveness_score"] += 25
        elif 'onerror=' in payload_lower or 'onload=' in payload_lower:
            validation_result["payload_type"] = "event_handler"
            validation_result["effectiveness_score"] += 35
        elif '<img' in payload_lower or '<svg' in payload_lower:
            validation_result["payload_type"] = "html_tag"
            validation_result["effectiveness_score"] += 20
        
        # Check for dangerous functions
        dangerous_functions = ['eval(', 'exec(', 'settimeout(', 'setinterval(']
        for func in dangerous_functions:
            if func in payload_lower:
                validation_result["risk_level"] = "high"
                validation_result["warnings"].append(f"Contains dangerous function: {func}")
        
        # Check for data exfiltration attempts
        exfiltration_indicators = ['document.cookie', 'fetch(', 'xmlhttprequest', 'websocket']
        for indicator in exfiltration_indicators:
            if indicator in payload_lower:
                validation_result["risk_level"] = "medium"
                validation_result["warnings"].append(f"Potential data exfiltration: {indicator}")
        
        # Check payload length
        if len(payload) > 1000:
            validation_result["warnings"].append("Payload is very long, may be truncated")
        
        return validation_result
    
    @staticmethod
    def validate_sql_injection_payload(payload: str) -> Dict[str, Any]:
        """Validate SQL injection payload"""
        validation_result = {
            "valid": True,
            "risk_level": "low",
            "injection_type": "unknown",
            "warnings": [],
            "effectiveness_score": 0
        }
        
        if not isinstance(payload, str):
            validation_result["valid"] = False
            validation_result["warnings"].append("Payload must be a string")
            return validation_result
        
        payload_lower = payload.lower()
        
        # Identify injection type
        if 'union' in payload_lower and 'select' in payload_lower:
            validation_result["injection_type"] = "union_based"
            validation_result["effectiveness_score"] += 40
        elif 'and' in payload_lower and ('1=1' in payload_lower or '1=2' in payload_lower):
            validation_result["injection_type"] = "boolean_based"
            validation_result["effectiveness_score"] += 30
        elif 'sleep(' in payload_lower or 'waitfor' in payload_lower:
            validation_result["injection_type"] = "time_based"
            validation_result["effectiveness_score"] += 35
        elif 'or' in payload_lower and '1=1' in payload_lower:
            validation_result["injection_type"] = "error_based"
            validation_result["effectiveness_score"] += 25
        
        # Check for dangerous operations
        dangerous_operations = [
            'drop table', 'delete from', 'update set', 'insert into',
            'exec', 'execute', 'xp_cmdshell', 'sp_configure'
        ]
        
        for operation in dangerous_operations:
            if operation in payload_lower:
                validation_result["risk_level"] = "high"
                validation_result["warnings"].append(f"Contains dangerous operation: {operation}")
        
        # Check for information disclosure attempts
        info_disclosure = ['information_schema', 'sys.tables', 'user()', 'version()']
        for disclosure in info_disclosure:
            if disclosure in payload_lower:
                validation_result["risk_level"] = "medium"
                validation_result["effectiveness_score"] += 10
        
        return validation_result
    
    @staticmethod
    def sanitize_payload_for_logging(payload: str, max_length: int = 200) -> str:
        """Sanitize payload for safe logging"""
        if not isinstance(payload, str):
            return "Invalid payload type"
        
        # Truncate if too long
        if len(payload) > max_length:
            payload = payload[:max_length] + "..."
        
        # Remove or escape dangerous characters for logging
        sanitized = payload.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
        
        # Remove null bytes
        sanitized = sanitized.replace('\x00', '\\x00')
        
        return sanitized


class ConfigurationValidator:
    """Validation for configuration settings"""
    
    @staticmethod
    def validate_database_config(config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate database configuration"""
        validation_result = {
            "valid": True,
            "warnings": [],
            "errors": []
        }
        
        required_fields = ['host', 'port', 'name', 'user']
        for field in required_fields:
            if field not in config:
                validation_result["errors"].append(f"Missing required field: {field}")
                validation_result["valid"] = False
        
        # Validate port
        if 'port' in config:
            if not InputValidator.validate_port(config['port']):
                validation_result["errors"].append("Invalid database port")
                validation_result["valid"] = False
        
        # Check for default credentials
        if config.get('user') in ['root', 'admin', 'sa'] and not config.get('password'):
            validation_result["warnings"].append("Using default user without password")
        
        # Validate SSL mode
        valid_ssl_modes = ['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full']
        if config.get('ssl_mode') and config['ssl_mode'] not in valid_ssl_modes:
            validation_result["warnings"].append(f"Invalid SSL mode: {config['ssl_mode']}")
        
        return validation_result
    
    @staticmethod
    def validate_security_config(config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate security configuration"""
        validation_result = {
            "valid": True,
            "warnings": [],
            "errors": []
        }
        
        # Validate session timeout
        session_timeout = config.get('session_timeout', 3600)
        if session_timeout < 300:  # 5 minutes minimum
            validation_result["warnings"].append("Session timeout is very short")
        elif session_timeout > 86400:  # 24 hours maximum
            validation_result["warnings"].append("Session timeout is very long")
        
        # Validate password requirements
        min_length = config.get('password_min_length', 12)
        if min_length < 8:
            validation_result["warnings"].append("Password minimum length is too short")
        
        # Validate API key length
        api_key_length = config.get('api_key_length', 32)
        if api_key_length < 16:
            validation_result["errors"].append("API key length is too short")
            validation_result["valid"] = False
        
        # Check 2FA requirement
        if not config.get('require_2fa', True):
            validation_result["warnings"].append("Two-factor authentication is not required")
        
        return validation_result
    
    @staticmethod
    def validate_ai_config(config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate AI configuration"""
        validation_result = {
            "valid": True,
            "warnings": [],
            "errors": []
        }
        
        # Check for API keys
        has_openai = bool(config.get('openai_api_key'))
        has_anthropic = bool(config.get('anthropic_api_key'))
        
        if not has_openai and not has_anthropic:
            validation_result["errors"].append("At least one AI API key is required")
            validation_result["valid"] = False
        
        # Validate model name
        valid_models = [
            'gpt-4', 'gpt-4-turbo', 'gpt-3.5-turbo',
            'claude-3-opus', 'claude-3-sonnet', 'claude-3-haiku'
        ]
        
        model_name = config.get('model_name', '')
        if model_name and model_name not in valid_models:
            validation_result["warnings"].append(f"Unknown model name: {model_name}")
        
        # Validate token limits
        max_tokens = config.get('max_tokens', 4096)
        if max_tokens > 32000:
            validation_result["warnings"].append("Max tokens is very high, may be expensive")
        elif max_tokens < 100:
            validation_result["warnings"].append("Max tokens is very low, may limit functionality")
        
        # Validate temperature
        temperature = config.get('temperature', 0.1)
        if not 0.0 <= temperature <= 2.0:
            validation_result["warnings"].append("Temperature should be between 0.0 and 2.0")
        
        return validation_result


# Global validator instances for easy access
input_validator = InputValidator()
security_validator = SecurityValidator()
network_validator = NetworkValidator()
payload_validator = PayloadValidator()
config_validator = ConfigurationValidator()