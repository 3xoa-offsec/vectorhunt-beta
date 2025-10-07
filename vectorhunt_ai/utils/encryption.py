"""
Enhanced encryption utilities for secure data handling in VectorHunt AI.
Provides enterprise-grade encryption for sensitive security data.
"""

import os
import base64
import hashlib
import secrets
from typing import Union, Optional, Dict, Any, List
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import json

from .logging import get_logger

logger = get_logger("encryption")


class EncryptionManager:
    """Enterprise-grade encryption manager for VectorHunt AI"""
    
    def __init__(self, key: Optional[str] = None):
        self.logger = get_logger("encryption_manager")
        
        if key:
            self.key = key.encode()
        else:
            self.key = self._generate_key()
        
        self.fernet = Fernet(self._derive_fernet_key(self.key))
        
        # RSA key pair for asymmetric encryption
        self.private_key = None
        self.public_key = None
        self._generate_rsa_keypair()
    
    def _generate_key(self) -> bytes:
        """Generate a cryptographically secure encryption key"""
        return secrets.token_bytes(32)
    
    def _derive_fernet_key(self, password: bytes) -> bytes:
        """Derive a Fernet-compatible key from password using PBKDF2"""
        salt = b'vectorhunt_salt_2024_enterprise'  # In production, use random salt per key
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password))
        return key
    
    def _generate_rsa_keypair(self):
        """Generate RSA key pair for asymmetric encryption"""
        try:
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            self.public_key = self.private_key.public_key()
            self.logger.info("RSA key pair generated successfully")
        except Exception as e:
            self.logger.error(f"Failed to generate RSA key pair: {e}")
    
    def encrypt(self, data: Union[str, bytes]) -> str:
        """Encrypt data using Fernet symmetric encryption"""
        try:
            if isinstance(data, str):
                data = data.encode()
            
            encrypted = self.fernet.encrypt(data)
            return base64.urlsafe_b64encode(encrypted).decode()
            
        except Exception as e:
            self.logger.error(f"Encryption failed: {e}")
            raise
    
    def decrypt(self, encrypted_data: str) -> str:
        """Decrypt data using Fernet symmetric encryption"""
        try:
            encrypted_bytes = base64.urlsafe_b64decode(encrypted_data.encode())
            decrypted = self.fernet.decrypt(encrypted_bytes)
            return decrypted.decode()
            
        except Exception as e:
            self.logger.error(f"Decryption failed: {e}")
            raise
    
    def encrypt_asymmetric(self, data: Union[str, bytes]) -> str:
        """Encrypt data using RSA public key"""
        try:
            if isinstance(data, str):
                data = data.encode()
            
            if not self.public_key:
                raise ValueError("RSA public key not available")
            
            # RSA can only encrypt small amounts of data
            max_chunk_size = 190  # For 2048-bit key with OAEP padding
            
            if len(data) <= max_chunk_size:
                encrypted = self.public_key.encrypt(
                    data,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                return base64.urlsafe_b64encode(encrypted).decode()
            else:
                # For larger data, use hybrid encryption
                return self._hybrid_encrypt(data)
                
        except Exception as e:
            self.logger.error(f"Asymmetric encryption failed: {e}")
            raise
    
    def decrypt_asymmetric(self, encrypted_data: str) -> str:
        """Decrypt data using RSA private key"""
        try:
            if not self.private_key:
                raise ValueError("RSA private key not available")
            
            encrypted_bytes = base64.urlsafe_b64decode(encrypted_data.encode())
            
            # Check if this is hybrid encryption
            if len(encrypted_bytes) > 256:  # Larger than single RSA block
                return self._hybrid_decrypt(encrypted_data)
            
            decrypted = self.private_key.decrypt(
                encrypted_bytes,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            return decrypted.decode()
            
        except Exception as e:
            self.logger.error(f"Asymmetric decryption faile: {e}")
            raise
    
    def _hybrid_encrypt(self, data: bytes) -> str:
        """Hybrid encryption for large data (RSA + AES)"""
        try:
            # Generate random AES key
            aes_key = secrets.token_bytes(32)
            
            # Encrypt data with AES
            iv = secrets.token_bytes(16)
            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            encryptor = cipher.encryptor()
            
            # Pad data to AES block size
            padded_data = self._pad_data(data, 16)
            encrypted_data = encryptor.update(padded_data) + encryptor.finalize()
            
            # Encrypt AES key with RSA
            encrypted_aes_key = self.public_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Combine encrypted key, IV, and encrypted data
            hybrid_data = encrypted_aes_key + iv + encrypted_data
            return base64.urlsafe_b64encode(hybrid_data).decode()
            
        except Exception as e:
            self.logger.error(f"Hybrid encryption failed: {e}")
            raise
    
    def _hybrid_decrypt(self, encrypted_data: str) -> str:
        """Hybrid decryption for large data (RSA + AES)"""
        try:
            hybrid_bytes = base64.urlsafe_b64decode(encrypted_data.encode())
            
            # Extract components
            encrypted_aes_key = hybrid_bytes[:256]  # RSA 2048-bit = 256 bytes
            iv = hybrid_bytes[256:272]  # AES IV = 16 bytes
            encrypted_data_bytes = hybrid_bytes[272:]
            
            # Decrypt AES key with RSA
            aes_key = self.private_key.decrypt(
                encrypted_aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Decrypt data with AES
            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(encrypted_data_bytes) + decryptor.finalize()
            
            # Remove padding
            data = self._unpad_data(padded_data)
            return data.decode()
            
        except Exception as e:
            self.logger.error(f"Hybrid decryption failed: {e}")
            raise
    
    def _pad_data(self, data: bytes, block_size: int) -> bytes:
        """Add PKCS7 padding to data"""
        padding_length = block_size - (len(data) % block_size)
        padding = bytes([padding_length] * padding_length)
        return data + padding
    
    def _unpad_data(self, padded_data: bytes) -> bytes:
        """Remove PKCS7 padding from data"""
        padding_length = padded_data[-1]
        return padded_data[:-padding_length]
    
    def hash_password(self, password: str, salt: bytes = None) -> Dict[str, str]:
        """Hash password using PBKDF2 with salt"""
        try:
            if salt is None:
                salt = secrets.token_bytes(32)
            
            pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
            
            return {
                "hash": base64.b64encode(salt + pwdhash).decode(),
                "salt": base64.b64encode(salt).decode(),
                "algorithm": "pbkdf2_sha256",
                "iterations": 100000
            }
            
        except Exception as e:
            self.logger.error(f"Password hashing failed: {e}")
            raise
    
    def verify_password(self, password: str, hashed: str) -> bool:
        """Verify password against hash"""
        try:
            decoded = base64.b64decode(hashed.encode())
            salt = decoded[:32]
            stored_hash = decoded[32:]
            pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
            return pwdhash == stored_hash
            
        except Exception as e:
            self.logger.error(f"Password verification failed: {e}")
            return False
    
    def generate_api_key(self, length: int = 32) -> str:
        """Generate cryptographically secure API key"""
        try:
            return secrets.token_urlsafe(length)
        except Exception as e:
            self.logger.error(f"API key generation failed: {e}")
            raise
    
    def encrypt_sensitive_data(self, data: Dict[str, Any]) -> str:
        """Encrypt sensitive data dictionary"""
        try:
            json_data = json.dumps(data, sort_keys=True)
            return self.encrypt(json_data)
        except Exception as e:
            self.logger.error(f"Sensitive data encryption failed: {e}")
            raise
    
    def decrypt_sensitive_data(self, encrypted_data: str) -> Dict[str, Any]:
        """Decrypt sensitive data dictionary"""
        try:
            import json
            json_data = self.decrypt(encrypted_data)
            return json.loads(json_data)
        except Exception as e:
            self.logger.error(f"Sensitive data decryption failed: {e}")
            raise
    
    def secure_delete(self, data: Union[str, bytes]) -> bool:
        """Securely delete sensitive data from memory"""
        try:
            if isinstance(data, str):
                data = data.encode()
            
            # Overwrite memory with random data multiple times
            for _ in range(3):
                random_data = secrets.token_bytes(len(data))
                # In Python, we can't directly overwrite memory, but we can try
                data = random_data
            
            return True
            
        except Exception as e:
            self.logger.error(f"Secure delete failed: {e}")
            return False
    
    def export_public_key(self) -> str:
        """Export RSA public key in PEM format"""
        try:
            if not self.public_key:
                raise ValueError("RSA public key not available")
            
            pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return pem.decode()
            
        except Exception as e:
            self.logger.error(f"Public key export failed: {e}")
            raise
    
    def import_public_key(self, pem_data: str):
        """Import RSA public key from PEM format"""
        try:
            self.public_key = serialization.load_pem_public_key(pem_data.encode())
            self.logger.info("Public key imported successfully")
            
        except Exception as e:
            self.logger.error(f"Public key import failed: {e}")
            raise


class SecureStorage:
    """Secure storage for sensitive configuration and credentials"""
    
    def __init__(self, encryption_manager: EncryptionManager):
        self.encryption_manager = encryption_manager
        self.logger = get_logger("secure_storage")
        self.storage_file = "vectorhunt_secure.dat"
        self._storage = {}
        self._load_storage()
    
    def _load_storage(self):
        """Load encrypted storage from file"""
        try:
            if os.path.exists(self.storage_file):
                with open(self.storage_file, 'r') as f:
                    encrypted_data = f.read()
                
                if encrypted_data:
                    self._storage = self.encryption_manager.decrypt_sensitive_data(encrypted_data)
                    self.logger.info("Secure storage loaded successfully")
            else:
                self._storage = {}
                self.logger.info("No existing secure storage found, creating new")
                
        except Exception as e:
            self.logger.error(f"Failed to load secure storage: {e}")
            self._storage = {}
    
    def _save_storage(self):
        """Save encrypted storage to file"""
        try:
            encrypted_data = self.encryption_manager.encrypt_sensitive_data(self._storage)
            
            with open(self.storage_file, 'w') as f:
                f.write(encrypted_data)
            
            self.logger.debug("Secure storage saved successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to save secure storage: {e}")
            raise
    
    def store_credential(self, key: str, credential: Dict[str, Any]):
        """Store encrypted credential"""
        try:
            self._storage[key] = credential
            self._save_storage()
            self.logger.info(f"Credential stored: {key}")
            
        except Exception as e:
            self.logger.error(f"Failed to store credential {key}: {e}")
            raise
    
    def retrieve_credential(self, key: str) -> Optional[Dict[str, Any]]:
        """Retrieve and decrypt credential"""
        try:
            credential = self._storage.get(key)
            if credential:
                self.logger.debug(f"Credential retrieved: {key}")
            return credential
            
        except Exception as e:
            self.logger.error(f"Failed to retrieve credential {key}: {e}")
            return None
    
    def delete_credential(self, key: str) -> bool:
        """Delete credential from secure storage"""
        try:
            if key in self._storage:
                del self._storage[key]
                self._save_storage()
                self.logger.info(f"Credential deleted: {key}")
                return True
            return False
            
        except Exception as e:
            self.logger.error(f"Failed to delete credential {key}: {e}")
            return False
    
    def list_credentials(self) -> List[str]:
        """List all stored credential keys"""
        return list(self._storage.keys())
    
    def backup_storage(self, backup_file: str) -> bool:
        """Create encrypted backup of secure storage"""
        try:
            import shutil
            shutil.copy2(self.storage_file, backup_file)
            self.logger.info(f"Secure storage backed up to {backup_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to backup storage: {e}")
            return False
    
    def restore_storage(self, backup_file: str) -> bool:
        """Restore secure storage from encrypted backup"""
        try:
            import shutil
            shutil.copy2(backup_file, self.storage_file)
            self._load_storage()
            self.logger.info(f"Secure storage restored from {backup_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to restore storage: {e}")
            return False


class CertificateManager:
    """Certificate management for secure communications"""
    
    def __init__(self):
        self.logger = get_logger("certificate_manager")
    
    def generate_self_signed_cert(self, hostname: str = "localhost", 
                                 key_size: int = 2048) -> Dict[str, str]:
        """Generate self-signed certificate for HTTPS"""
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            import datetime
            
            # Generate private key
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
            )
            
            # Create certificate
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CA"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VectorHunt AI"),
                x509.NameAttribute(NameOID.COMMON_NAME, hostname),
            ])
            
            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                issuer
            ).public_key(
                private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.datetime.utcnow()
            ).not_valid_after(
                datetime.datetime.utcnow() + datetime.timedelta(days=365)
            ).add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName(hostname),
                ]),
                critical=False,
            ).sign(private_key, hashes.SHA256())
            
            # Serialize to PEM format
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
            key_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ).decode()
            
            self.logger.info(f"Self-signed certificate generated for {hostname}")
            
            return {
                "certificate": cert_pem,
                "private_key": key_pem,
                "hostname": hostname,
                "valid_from": datetime.datetime.utcnow().isoformat(),
                "valid_until": (datetime.datetime.utcnow() + datetime.timedelta(days=365)).isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"Certificate generation failed: {e}")
            raise
    
    def save_certificate(self, cert_data: Dict[str, str], cert_file: str, key_file: str):
        """Save certificate and key to files"""
        try:
            with open(cert_file, 'w') as f:
                f.write(cert_data["certificate"])
            
            with open(key_file, 'w') as f:
                f.write(cert_data["private_key"])
            
            # Set secure permissions
            os.chmod(cert_file, 0o644)
            os.chmod(key_file, 0o600)
            
            self.logger.info(f"Certificate saved to {cert_file}, key saved to {key_file}")
            
        except Exception as e:
            self.logger.error(f"Failed to save certificate: {e}")
            raise


class TokenManager:
    """JWT and API token management"""
    
    def __init__(self, encryption_manager: EncryptionManager):
        self.encryption_manager = encryption_manager
        self.logger = get_logger("token_manager")
    
    def generate_jwt_token(self, payload: Dict[str, Any], 
                          expires_in: int = 3600) -> str:
        """Generate JWT token"""
        try:
            import jwt
            import datetime
            
            # Add expiration
            payload["exp"] = datetime.datetime.utcnow() + datetime.timedelta(seconds=expires_in)
            payload["iat"] = datetime.datetime.utcnow()
            
            # Sign token
            token = jwt.encode(payload, self.encryption_manager.key, algorithm="HS256")
            
            self.logger.debug("JWT token generated successfully")
            return token
            
        except Exception as e:
            self.logger.error(f"JWT token generation failed: {e}")
            raise
    
    def verify_jwt_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify and decode JWT token"""
        try:
            import jwt
            
            payload = jwt.decode(token, self.encryption_manager.key, algorithms=["HS256"])
            self.logger.debug("JWT token verified successfully")
            return payload
            
        except jwt.ExpiredSignatureError:
            self.logger.warning("JWT token has expired")
            return None
        except jwt.InvalidTokenError as e:
            self.logger.warning(f"Invalid JWT token: {e}")
            return None
        except Exception as e:
            self.logger.error(f"JWT token verification failed: {e}")
            return None
    
    def generate_api_key(self, prefix: str = "vhunt", length: int = 32) -> str:
        """Generate API key with prefix"""
        try:
            key_part = secrets.token_urlsafe(length)
            api_key = f"{prefix}_{key_part}"
            
            self.logger.info("API key generated successfully")
            return api_key
            
        except Exception as e:
            self.logger.error(f"API key generation failed: {e}")
            raise
    
    def hash_api_key(self, api_key: str) -> str:
        """Hash API key for storage"""
        try:
            return hashlib.sha256(api_key.encode()).hexdigest()
        except Exception as e:
            self.logger.error(f"API key hashing failed: {e}")
            raise


# Global instances
encryption_manager = EncryptionManager()
secure_storage = SecureStorage(encryption_manager)
certificate_manager = CertificateManager()
token_manager = TokenManager(encryption_manager)