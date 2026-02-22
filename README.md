# ShadowVault 

A secure, offline, CLI-based Password Manager built with Python.

## Overview
ShadowVault is a "Zero-Knowledge" password manager that runs entirely on your local machine. It uses industry-standard cryptographic practices to ensure your data remains secure, accessible only via a single Master Password that is never saved to the disk.

## Security Architecture
This project implements a robust, two-tier security model:
* **Master Password Hashing:** Uses `bcrypt` with automatic salting to verify authentication without storing the actual password.
* **Data Encryption:** Uses `cryptography.fernet` (AES encryption) to encrypt all saved passwords in the vault.
* **Key Derivation:** Employs PBKDF2HMAC (SHA256 with 100,000 iterations) to derive a secure encryption key from the Master Password and a uniquely generated salt.
* **Zero-Knowledge:** The master key only exists in RAM during runtime. If the Master Password is lost, the database is mathematically unrecoverable.

## Features
* **Full CRUD Operations:** Add, Find, List, and Delete secure password entries.
* **Fully Offline:** No third-party servers, APIs, or cloud sync vulnerabilities.
* **Object-Oriented Design:** Clean, maintainable, and modular Python codebase (`main.py` controller and `database.py` model).
* **Interactive CLI:** Easy-to-use terminal interface with secure `getpass` inputs to prevent shoulder surfing.

## Getting Started

### Prerequisites
* Python 3.8 or higher
* Git

### Installation

1. Clone the repository:
```bash
git clone [https://github.com/Bernardofbs/ShadowVault.git](https://github.com/Bernardofbs/ShadowVault.git)
cd ShadowVault

### Create and activate a virtual environment:

python -m venv venv
# On Windows
.\venv\Scripts\activate
# On Linux/Mac
source venv/bin/activate

### Install the required security dependencies:

pip install -r requirements.txt

On the first run, you will be prompted to create your Master Password. Subsequent runs will require this password to unlock the vault.

Disclaimer:

This project was developed as a portfolio piece to demonstrate secure software engineering practices, Object-Oriented Programming (OOP), and applied cryptography in Python.