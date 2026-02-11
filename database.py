import sqlite3 #biblioteca para integrar com banco de dados SQl
import bcrypt #biblioteca para gerar o Hash e Salt da Senha Mestre

class ShadowVaultDB:
    def __init__(self, db_name="shadowvault.db"):
        #Construtor: Executado automaticamente quando criamos o objeto
        # Define o nome do arquivo e garante que as tabelas existam
        self.db_name = db_name
        self._initialize_tables()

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
        #Define e salva o hash da senha mestra
        hashed = bcrypt.hashpw(raw_password.encode('utf-8'), bcrypt.gensalt())
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute(
            'INSERT OR REPLACE INTO master_config (key, value) VALUES (?, ?)',
            ('master_password_hash', hashed.decode('utf-8'))
        )
        
        conn.commit()
        conn.close()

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