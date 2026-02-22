import sqlite3 #biblioteca para integrar com banco de dados SQl
import bcrypt #biblioteca para gerar o Hash e Salt da Senha Mestre
import sqlite3
import bcrypt
import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class ShadowVaultDB:
    def __init__(self, db_name="shadowvault.db"):
        #Construtor: Executado automaticamente quando criamos o objeto
        # Define o nome do arquivo e garante que as tabelas existam
        self.db_name = db_name
        self._initialize_tables()
    
    def derive_key(self, password, salt):
        
        #KDF (Key Derivation Function):
        #Transforma a senha mestra (texto) + salt (aleatório) em uma
        #chave Fernet válida (url-safe base64 encoded 32-byte key).
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000, # Torna ataques de brute force muito lentos
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8')))

    def _get_connection(self):
        #Metodo Privado 
        #Cria a conexão com o banco
        conn = sqlite3.connect(self.db_name)
        conn.row_factory = sqlite3.Row
        return conn
    
    def _initialize_tables(self):
        #Cria a estrutura do banco se não existir
        conn = self._get_connection()
        cursor = conn.cursor()
    
    #Tabela de Configuração (Senha Mestra)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS master_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        ''')

    #Tabela de Senhas (Cofre)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_password TEXT NOT NULL
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def is_new_user(self):
        #Verifica se já existe uma senha mestra configurada
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT 1 FROM master_config WHERE key = ?', ('master_password_hash',))
        row = cursor.fetchone()
        conn.close()
        # Retorna True se NÃO achar nada (é novo usuário).
        return row is None

    def set_master_password(self, raw_password):
        # 1. Gerar Salt para o Hash (Bcrypt cuida disso) e salvar o Hash
        hashed_pw = bcrypt.hashpw(raw_password.encode('utf-8'), bcrypt.gensalt())
        
        # 2. Gerar Salt para a Criptografia (Nós cuidamos disso)
        crypto_salt = os.urandom(16) # 16 bytes aleatórios
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Salva o Hash de Autenticação
        cursor.execute(
            'INSERT OR REPLACE INTO master_config (key, value) VALUES (?, ?)',
            ('master_password_hash', hashed_pw.decode('utf-8'))
        )
        
        # Salva o Salt de Criptografia (codificado em hex para não quebrar o texto)
        cursor.execute(
            'INSERT OR REPLACE INTO master_config (key, value) VALUES (?, ?)',
            ('encryption_salt', crypto_salt.hex())
        )
        
        conn.commit()
        conn.close()

    def get_encryption_salt(self):
        #Busca o salt de criptografia salvo no banco
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT value FROM master_config WHERE key = ?', ('encryption_salt',))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return bytes.fromhex(row['value']) # Converte de volta de Hex para Bytes
        return None

    def check_master_password(self, raw_password):
       #Verifica se a senha bate com o hash salvo
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT value FROM master_config WHERE key = ?', ('master_password_hash',))
        row = cursor.fetchone()
        conn.close()

        if row:
            stored_hash = row['value'].encode('utf-8')
            return bcrypt.checkpw(raw_password.encode('utf-8'), stored_hash)
        else:
            return False

    def get_encryption_salt(self):
        #Busca o salt de criptografia salvo no banco
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT value FROM master_config WHERE key = ?', ('encryption_salt',))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return bytes.fromhex(row['value']) # Converte de volta de Hex para Bytes
        return None

    def add_service(self, service, username, password, master_key):
       
        #Criptografa a senha usando a master_key e salva no cofre.
       
        f = Fernet(master_key)
        encrypted_pw = f.encrypt(password.encode('utf-8'))
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute(
            'INSERT INTO vault (service, username, encrypted_password) VALUES (?, ?, ?)',
            (service, username, encrypted_pw.decode('utf-8'))
        )
        
        conn.commit()
        conn.close()
        print(f"\n[Success] Password for '{service}' saved and encrypted.")

    def get_service(self, service_name, master_key):
    
        #Busca um serviço, descriptografa a senha e retorna (username, password).
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # O 'LIKE' permite achar "Github" mesmo se digitar "github" (case insensitive)
        cursor.execute(
            'SELECT username, encrypted_password FROM vault WHERE service LIKE ?',
            (service_name,)
        )
        row = cursor.fetchone()
        conn.close()
        
        if row:
            username = row['username']
            encrypted_pw = row['encrypted_password']
            
            # Aqui acontece a reversão 
            f = Fernet(master_key)
            try:
                decrypted_pw = f.decrypt(encrypted_pw.encode('utf-8')).decode('utf-8')
                return username, decrypted_pw
            except Exception as e:
                print(f"[Critical Error] Decryption failed: {e}")
                return None
        
        return None # Se não achar nada

    def list_services(self):
        
        #Retorna uma lista de todos os serviços e usuários cadastrados.
        #Por segurança, NÃO busca as senhas criptografadas.
       
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # ORDER BY service ASC organiza em ordem alfabética (A-Z)
        cursor.execute('SELECT service, username FROM vault ORDER BY service ASC')
        rows = cursor.fetchall() # Traz todas as linhas de uma vez
        conn.close()
        
        # Retorna uma lista de tuplas: [('Facebook', 'eu@email.com'), ('Github', 'dev')]
        return [(row['service'], row['username']) for row in rows]
    
    def delete_service(self, service_name):
        #Busca um serviço pelo nome e o apaga definitivamente do cofre.
        #Retorna True se apagou, False se não encontrou.
       
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # Primeiro, verifica se o serviço existe
        cursor.execute('SELECT id FROM vault WHERE service LIKE ?', (service_name,))
        row = cursor.fetchone()
        
        if row:
            # Se encontrou, executa o comando DELETE usando o ID
            cursor.execute('DELETE FROM vault WHERE id = ?', (row['id'],))
            conn.commit()
            conn.close()
            return True
        
        conn.close()
        return False

# Instância de testes:
if __name__ == "__main__":
    #Instanciando a classe
    db = ShadowVaultDB() 
    
    print("Database Initialized")
    
    #Testando os metodos do objeto
    db.set_master_password("SecretPassword")
    
    if db.check_master_password("SecretPassword"):
        print("Login Test: SUCCESS")
    else:
        print("Login Test: FAILURE")