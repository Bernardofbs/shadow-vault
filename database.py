import sqlite3 #biblioteca para integrar com banco de dados SQl
import bcrypt #biblioteca para gerar o Hash e Salt da Senha Mestre

DB_NAME = "shadowvault.db" #nome do banco de dados

def get_db_connection(): #funcao para mexer no banco
    conn = sqlite3.connect(DB_NAME) #Python tenta abrir/criar o shadownvault.db
    conn.row_factory = sqlite3.Row #consultas por nomes ao inves de indices numericos
    return conn #Retorna a conexao aberta e pronta para mexer no banco





