import sys
import getpass
from database import ShadowVaultDB

class ShadowVaultCLI:
    def __init__(self):
        #Inicia o Banco de Dados assim que a interface é criada
        self.db = ShadowVaultDB()
        self.db = ShadowVaultDB()
        self.key = None # Aqui guardaremos a chave temporária enquanto o app estiver aberto

    def start(self):
        #Metodo Público: inicia a aplicação
        #Gerencia o fluxo macro: Autenticação - Menu Principal
        print("\n=== SHADOW VAULT CLI v1.0 ===")
        print("Secure Environment Initialized.\n")

        # 1. Fase de Autenticação
        if self.db.is_new_user():
            success = self._setup_new_user()
        else:
            success = self._login_existing_user()

        # Se falhar na senha ou no setup, encerra o programa
        if not success:
            print("\n[!] Security system shutting down.")
            sys.exit(1)

        # 2. Fase de Operação (Menu)
        self._main_menu_loop()
        

    def _setup_new_user(self):

        #Metodo Privado: Lida com a criacao da senha mestra
        #Retorna True se der certo, False se falhar
       
        print("[!] No settings found.")
        print("WARNING: If you lose your Master Password, your data will be lost FOREVER.\n")
        
        while True:
            # getpass esconde o que você digita
            p1 = getpass.getpass("Create your Master Password: ")
            p2 = getpass.getpass("Confirm Master Password: ")
            
            if p1 == p2 and p1.strip() != "":
                self.db.set_master_password(p1)
                # Ja logamos o usuario automaticamente criando a chave
                salt = self.db.get_encryption_salt()
                self.key = self.db.derive_key(p1, salt)
                print("\n[OK] Configuração inicial concluída com sucesso!")
                return True
            else:
                print("[X] The passwords either don't match or are empty. Please try again.")

    def _login_existing_user(self):
        
        #Método Privado: Lida com o login
        #ate 3 chances para o usuário. Retorna True ou False
      
        print("[?] User identified. Authentication required.")
        max_attempts = 3

        for attempt in range(max_attempts):
            password = getpass.getpass(f"Master Password (Attempt {attempt+1}/{max_attempts}): ")
            
            if self.db.check_master_password(password):
                # Login correto? Vamos recriar a chave de criptografia
                salt = self.db.get_encryption_salt()
                self.key = self.db.derive_key(password, salt)
                print("\n[OK] Access granted. Safe unlocked.")
                return True
            else:
                print("[X] Incorrect password. Try again.")
        
        print("\n[!!!] Multiple failed attempts. Access blocked.")
        return False

    def _show_options(self):
        #Exibe as opções visuais do menu.
        print("\n--- MAIN MENU ---")
        print("1. Add New Password")
        print("2. Find Password")
        print("3. List Services")
        print("q. Quit")
        return input("Choose an option: ")

    def _main_menu_loop(self):
      
        #O Loop Infinito que mantem o programa rodando ate o usuario sair
      
        while True:
            choice = self._show_options()

            if choice == '1':
                # Captura os dados
                service = input("Service (ex: GitHub): ")
                username = input("Username/Email: ")
                # getpass para a senha nova tambem, para segurança visual
                password = getpass.getpass("Password to be saved: ")
                
                # Manda para o banco criptografar
                if service and username and password:
                    self.db.add_service(service, username, password, self.key)
                else:
                    print("[X] Fields cannot be empty.")
            elif choice == '2':
                print("\n[Under Development] Function: Search...")
            elif choice == '3':
                print("\n[Under Development] Function: List...")
            elif choice.lower() == 'q':
                print("\nLocking the safe and clearing RAM...")
                print("Goodbye.")
                break
            else:
                print("\n[X] Invalid option.")

# --- (Entry Point) ---
if __name__ == "__main__":
    # Instancia a interface
    app = ShadowVaultCLI()
    # Aperta o botão Power
    app.start()