import os
import json
import getpass
import hashlib # Usado internamente pelo PBKDF2/HMAC
from datetime import datetime, timedelta

# Importações específicas do PyCryptodome
from Crypto.Cipher import AES
import shutil
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import HMAC, SHA256

# --- CONSTANTES DE ARQUIVOS E CRIPTOGRAFIA ---
KEY_FILE = "keys.json.enc"
HMAC_FILE = "keys.json.hmac"
SALT_FILE = "kek_config.json"
KEY_LENGTH = 32  # 256 bits para KEK e chaves AES-256
PBKDF2_ITERATIONS = 600000

class KeyManager:
    """Gerencia o ciclo de vida das chaves usando PyCryptodome."""
    
    # ----------------------------------------------------
    #  Autenticação e Derivação da KEK
    # ----------------------------------------------------
    
    def __init__(self, password: str):
        self.salt, self.iterations = self._load_or_create_salt()
        
        # Deriva a KEK usando PBKDF2-HMAC-SHA256
        self.kek = self._derive_kek(password)

    def _load_or_create_salt(self):
        """Carrega ou cria o salt e as iterações para o PBKDF2."""
        if os.path.exists(SALT_FILE):
            with open(SALT_FILE, 'r') as f:
                config = json.load(f)
            return bytes.fromhex(config['salt']), config['iterations']
        else:
            salt = os.urandom(16)
            config = {"salt": salt.hex(), "iterations": PBKDF2_ITERATIONS}
            with open(SALT_FILE, 'w') as f:
                json.dump(config, f, indent=4)
            print(f"INFO: Novo arquivo de configuração de KEK ({SALT_FILE}) criado.")
            return salt, PBKDF2_ITERATIONS

    def _derive_kek(self, password: str) -> bytes:
        """Deriva a KEK usando PBKDF2-HMAC-SHA256 (PyCryptodome)."""
        # A função PBKDF2 do PyCryptodome usa SHA256 por padrão.
        # [ Autenticação ]
        return PBKDF2(
            password.encode('utf-8'), 
            self.salt, 
            dkLen=KEY_LENGTH, 
            count=self.iterations, 
            prf=lambda p, s: HMAC.new(p, s, SHA256).digest()
        )

    # ----------------------------------------------------
    #  Geração, Cifragem e Decifragem de Chaves
    # ----------------------------------------------------

    def generate_data_key(self, length_bytes):
        """Gera uma chave criptográfica segura (uso de os.urandom)."""
        return os.urandom(length_bytes)

    def generate_aes_256_key(self):
        return self.generate_data_key(32)

    def generate_des_key(self):
        return self.generate_data_key(8)

    # [ Cifragem de Chaves: AES-256-GCM (PyCryptodome) ]
    def encrypt_key(self, key_data: bytes, rotation_days=90) -> dict:
        """Cifra a chave de dados usando AES-256-GCM com a KEK."""
        nonce = os.urandom(12)
        cipher = AES.new(self.kek, AES.MODE_GCM, nonce=nonce)
        
        # GCM retorna o ciphertext e a tag
        ciphertext, tag = cipher.encrypt_and_digest(key_data)
        
        return {
            "ciphertext": ciphertext.hex(),
            "nonce": nonce.hex(),
            "tag": tag.hex(),
            "creation_date": datetime.now().isoformat(),
            "expiry_date": (datetime.now() + timedelta(days=rotation_days)).isoformat(),
            "key_length": len(key_data)
        }

    def decrypt_key(self, encrypted_data: dict) -> bytes:
        """Decifra a chave de dados usando AES-256-GCM. Falha se a tag for inválida."""
        nonce = bytes.fromhex(encrypted_data["nonce"])
        ciphertext = bytes.fromhex(encrypted_data["ciphertext"])
        tag = bytes.fromhex(encrypted_data["tag"])
        
        cipher = AES.new(self.kek, AES.MODE_GCM, nonce=nonce)
    
        # Se a tag for inválida, a função raise uma exceção ValueError
        return cipher.decrypt_and_verify(ciphertext, tag)

    # ----------------------------------------------------
    #  Armazenamento e Integridade (HMAC-SHA256)
    # ----------------------------------------------------

    def _calculate_hmac(self, data: bytes) -> bytes:
        """Calcula o HMAC-SHA256 dos dados usando a KEK (PyCryptodome)."""
        # [ Autenticação: HMAC-SHA256 ]
        h = HMAC.new(self.kek, digestmod=SHA256)
        h.update(data)
        return h.digest()

    def save_keys_data(self, keys_data: dict):
        """Criptografa o JSON de chaves com a KEK e salva com HMAC."""
        
        json_content = json.dumps(keys_data, indent=4).encode('utf-8')
        
        # Criptografa o JSON inteiro
        nonce_file = os.urandom(12)
        cipher_file = AES.new(self.kek, AES.MODE_GCM, nonce=nonce_file)
        
        encrypted_file_data, file_tag = cipher_file.encrypt_and_digest(json_content)
        
        # O arquivo final armazena Nonce + Dados Cifrados + Tag
        final_file_data = nonce_file + encrypted_file_data + file_tag
        
        # Salva o arquivo cifrado e o HMAC
        file_hmac = self._calculate_hmac(final_file_data)

        with open(KEY_FILE, 'wb') as f:
            f.write(final_file_data)
        with open(HMAC_FILE, 'wb') as f:
            f.write(file_hmac)
            
        print(f"\n[SUCESSO] Chaves cifradas salvas em '{KEY_FILE}'.")

    def load_keys_data(self):
        """Carrega e valida a integridade do arquivo de chaves."""
        if not os.path.exists(KEY_FILE) or not os.path.exists(HMAC_FILE):
            print("[INFO] Arquivo de chaves não encontrado. Criando novo.")
            return {}
            
        with open(KEY_FILE, 'rb') as f:
            final_file_data = f.read()
        with open(HMAC_FILE, 'rb') as f:
            file_hmac_reference = f.read()
            
        # 1. Validação de Integridade (HMAC)
        file_hmac_calculated = self._calculate_hmac(final_file_data)
        if file_hmac_calculated != file_hmac_reference:
            raise Exception("ERRO: O arquivo de chaves foi adulterado (HMAC inválido)!")
            
        # 2. Decifra o Arquivo JSON (GCM)
        nonce_file = final_file_data[:12]
        encrypted_file_data = final_file_data[12:-16] # Cifra
        file_tag = final_file_data[-16:] # Tag
        
        cipher_file = AES.new(self.kek, AES.MODE_GCM, nonce=nonce_file)
        try:
            json_content = cipher_file.decrypt_and_verify(encrypted_file_data, file_tag)
            print("[SUCESSO] Arquivo carregado e integridade verificada.")
            return json.loads(json_content.decode('utf-8'))
        except ValueError:
             # ValueError é a exceção padrão do PyCryptodome para falha de GCM/Tag/KEK
             raise Exception("ERRO: Falha na Decifragem. Senha incorreta ou dados corrompidos.")
        except Exception:
             raise

    # ----------------------------------------------------
    #  Rotação e Backup (lógica não muda)
    # ----------------------------------------------------
    
    def rotate_expired_keys(self, keys_data: dict, rotation_days: int):
        """Verifica e rotaciona as chaves expiradas. A lógica é a mesma."""
        # ... (Mantém a mesma implementação de rotação)
        rotated_count = 0
        current_time = datetime.now()
        
        for key_alias, data in keys_data.items():
            if 'expiry_date' in data:
                expiry_time = datetime.fromisoformat(data['expiry_date'])
                
                if current_time >= expiry_time:
                    print(f"  -> Chave '{key_alias}' expirou em {expiry_time.strftime('%Y-%m-%d')}. Rotacionando...")
                    
                    # Gera nova chave e cifra
                    new_key = self.generate_data_key(data['key_length'])
                    keys_data[key_alias] = self.encrypt_key(new_key, rotation_days)
                    rotated_count += 1

        if rotated_count > 0:
            print(f"\n[INFO] {rotated_count} chaves rotacionadas com sucesso.")
            self.save_keys_data(keys_data)
        else:
            print("[INFO] Nenhuma chave precisou ser rotacionada.")
            
        return keys_data

    def backup_keys(self, backup_path: str):
        """Copia os arquivos de chaves cifrados e HMAC para um local de backup."""
        # ... (Mantém a mesma implementação de backup)
        if not os.path.exists(KEY_FILE) or not os.path.exists(HMAC_FILE):
             print("[AVISO] Arquivos de chaves não encontrados. Salve as chaves primeiro.")
             return

        os.makedirs(backup_path, exist_ok=True)
        # Usa shutil.copy2 para portabilidade entre plataformas (Windows/Linux/macOS).
        dst_key = os.path.join(backup_path, os.path.basename(KEY_FILE))
        dst_hmac = os.path.join(backup_path, os.path.basename(HMAC_FILE))

        try:
            shutil.copy2(KEY_FILE, dst_key)
            shutil.copy2(HMAC_FILE, dst_hmac)
        except Exception as e:
            print(f"[ERRO] Falha ao copiar arquivos para backup: {e}")
            return

        # Verifica se os arquivos foram efetivamente copiados
        if os.path.exists(dst_key) and os.path.exists(dst_hmac):
            print(f"\n[SUCESSO] Backup completo (criptografado) salvo em '{backup_path}'.")
        else:
            print(f"[ERRO] Backup declarado como concluído, mas arquivos ausentes em '{backup_path}'.")

def main_cli():
    """Interface de linha de comando para o KMS."""
    # ... (Mantém a mesma implementação da CLI)
    print("---  KMS: Sistema de Gerenciamento de Chaves (PyCryptodome) ---")
    password = getpass.getpass("Digite a senha mestra (para Autenticação): ")
    
    try:
        # Tenta inicializar o KeyManager (faz a autenticação)
        km = KeyManager(password)
        
        # 1. Carregar/Rotacionar Chaves
        keys_data = km.load_keys_data()
        
        # Define um período de rotação de 90 dias
        keys_data = km.rotate_expired_keys(keys_data, rotation_days=90) 
        
        if not keys_data:
            print("\n[CONFIG] Arquivo de chaves vazio. Gerando chaves iniciais...")
            aes_key = km.generate_aes_256_key()
            des_key = km.generate_des_key()

            keys_data = {
                "production_aes_256": km.encrypt_key(aes_key),
                "legacy_des_key": km.encrypt_key(des_key)
            }
            km.save_keys_data(keys_data)
            
        
        # 2. Exibir chaves (desenvolvimento/teste)
        print("\n--- Estado Atual das Chaves ---")
        for alias, data in keys_data.items():
            try:
                decrypted_key = km.decrypt_key(data)
                print(f"  - {alias}: OK (Tamanho: {len(decrypted_key)} bytes, Expira: {data['expiry_date'][:10]})")
            except ValueError:
                 print(f"  - {alias}: ERRO DE DECIFRAGEM/INTEGRIDADE (A KEK pode estar incorreta ou a chave adulterada!)")
            except Exception as e:
                 print(f"  - {alias}: ERRO INESPERADO: {e}")


        # 3. Executar Backup
        km.backup_keys("./kms_backup")

    except Exception as e:
        print(f"\n[ERRO FATAL] O Sistema não pode ser inicializado: {e}")

if __name__ == "__main__":
    main_cli()