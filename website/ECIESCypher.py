# election_agency/encryption.py
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag
import os
import base64
import json

class ECIESEncryption:
    def __init__(self):
        self.curve = ec.SECP256R1()
        self.protocol_version = b"ECIES-AES256-GCM-v1"
    
    def generate_keypair(self):
        private_key = ec.generate_private_key(self.curve)
        public_key = private_key.public_key()
        return private_key, public_key
    
    def serialize_public_key(self, public_key):
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        return {
            'curve': 'SECP256R1',
            'pem': pem
        }
    
    def serialize_private_key(self, private_key, password=None):
        encryption_algorithm = serialization.NoEncryption()
        if password:
            encryption_algorithm = serialization.BestAvailableEncryption(password)
            
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
    
    def deserialize_public_key(self, key_data):
        if isinstance(key_data, dict) and 'pem' in key_data:
            public_bytes = key_data['pem'].encode('utf-8')
        else:
            public_bytes = key_data
            
        return serialization.load_pem_public_key(public_bytes)
    
    def deserialize_private_key(self, key_bytes, password=None):
        return serialization.load_pem_private_key(key_bytes, password=password)
    
    def encrypt(self, public_key, plaintext):
        if isinstance(public_key, dict):
            public_key = self.deserialize_public_key(public_key)
        ephemeral_private_key = ec.generate_private_key(self.curve)
        ephemeral_public_key = ephemeral_private_key.public_key()
        shared_key = ephemeral_private_key.exchange(ec.ECDH(), public_key)
        salt = os.urandom(32)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=44, 
            salt=salt,
            info=self.protocol_version,
        ).derive(shared_key)
        encryption_key = derived_key[:32]
        iv = derived_key[32:44] 

        ephemeral_public_bytes = ephemeral_public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint
        )

        aad = self.protocol_version + ephemeral_public_bytes + salt
        encryptor = Cipher(
            algorithms.AES(encryption_key),
            modes.GCM(iv),
        ).encryptor()
        encryptor.authenticate_additional_data(aad)
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        result = {
            'algorithm': self.protocol_version.decode('utf-8'),
            'ephemeral_public_key': base64.b64encode(ephemeral_public_bytes).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8'),
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'tag': base64.b64encode(encryptor.tag).decode('utf-8')
        }
        
        return result
    
    def decrypt(self, private_key, encrypted_data):
        if isinstance(encrypted_data, str):
            encrypted_data = json.loads(encrypted_data)
            
        try:
            ephemeral_public_bytes = base64.b64decode(encrypted_data['ephemeral_public_key'])
            salt = base64.b64decode(encrypted_data['salt'])
            iv = base64.b64decode(encrypted_data['iv']) 
            ciphertext = base64.b64decode(encrypted_data['ciphertext'])
            tag = base64.b64decode(encrypted_data['tag'])

            ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve, ephemeral_public_bytes
            )

            shared_key = private_key.exchange(ec.ECDH(), ephemeral_public_key)

            derived_key = HKDF(
                algorithm=hashes.SHA256(),
                length=44,
                salt=salt,
                info=self.protocol_version,
            ).derive(shared_key)
            
            encryption_key = derived_key[:32]
            
            aad = self.protocol_version + ephemeral_public_bytes + salt

            decryptor = Cipher(
                algorithms.AES(encryption_key),
                modes.GCM(iv, tag),
            ).decryptor()
            
            decryptor.authenticate_additional_data(aad)
            
            try:
                plaintext = decryptor.update(ciphertext) 
                return plaintext + decryptor.finalize()
            except InvalidTag:
                raise InvalidTag("Помилка аутентифікації: дані були підроблені або пошкоджені")
                
        except KeyError as e:
            raise ValueError(f"Відсутнє обов'язкове поле в зашифрованих даних: {e}")