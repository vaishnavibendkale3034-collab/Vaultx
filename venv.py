import hashlib
import os
from getpass import getpass
from cryptography.fernet import Fernet

KEY_FILE = "secret.key"
MASTER_FILE = "master.hash"
DATA_FILE = "passwords.enc"


# 1. Generate or load encryption key
def load_key():
  if not os.path.exists(KEY_FILE):
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
      f.write(key)
  else:
    with open(KEY_FILE, "rb") as f:
      key = f.read()
  return Fernet(key)


# 2. Set up or verify Master Password
def verify_master_password():
  if not os.path.exists(MASTER_FILE):
    master = getpass("Create a Master Password: ")
    hashed = hashlib.sha256(master.encode()).hexdigest()
    with open(MASTER_FILE, "w") as f:
      f.write(hashed)
    print("Master Password saved!\n")
    return True
  else:
    master = getpass("Enter Master Password: ")
    hashed = hashlib.sha256(master.encode()).hexdigest()
    with open(MASTER_FILE, "r") as f:
      saved_hash = f.read().strip()
    if hashed == saved_hash:
      print("Access granted!\n")
      return True
    print("Incorrect Master Password!")
    return False


# Helper to read all decrypted entries
def read_entries(cipher):
  if not os.path.exists(DATA_FILE):
    return []
  entries = []
  with open(DATA_FILE, "rb") as f:
    for line in f:
      line = line.strip()
      if line:
        decrypted = cipher.decrypt(line).decode()
        site, pwd = decrypted.split(":", 1)
        entries.append((site, pwd))
  return entries


# Helper to rewrite all entries encrypted
def save_entries(cipher, entries):
  with open(DATA_FILE, "wb") as f:
    for site, pwd in entries:
      encrypted = cipher.encrypt(f"{site}:{pwd}".encode())
      f.write(encrypted + b"\n")


def main():
  print("=== Welcome to Password Manager ===")
  if not verify_master_password():
    return

  cipher = load_key()

  while True:
    print("\n1. Add Password")
    print("2. View All Passwords")
    print("3. Search Password")
    print("4. Delete Password")
    print("5. Exit")

    choice = input("Enter your choice: ").strip()

    if choice == "1":
      website = input("Enter website name: ").strip()
      password = getpass("Enter password: ")
      encrypted_data = cipher.encrypt(f"{website}:{password}".encode())
      with open(DATA_FILE, "ab") as f:
        f.write(encrypted_data + b"\n")
      print("Password encrypted and saved successfully!")

    elif choice == "2":
      entries = read_entries(cipher)
      if not entries:
        print("No passwords stored yet.")
      else:
        for site, pwd in entries:
          print(f"Website: {site} | Password: {pwd}")

    elif choice == "3":
      query = input("Enter website to search: ").strip().lower()
      entries = read_entries(cipher)
      matches = [e for e in entries if query in e[0].lower()]
      if matches:
        for site, pwd in matches:
          print(f"Found -> Website: {site} | Password: {pwd}")
      else:
        print("No matching website found.")

    elif choice == "4":
      target = input("Enter exact website name to delete: ").strip().lower()
      entries = read_entries(cipher)
      updated = [e for e in entries if e[0].lower() != target]
      if len(updated) < len(entries):
        save_entries(cipher, updated)
        print(f"Deleted entry for '{target}'.")
      else:
        print("Website not found.")

    elif choice == "5":
      print("Exiting Password Manager. Goodbye!")
      break
    else:
      print("Invalid choice, try again.")


if __name__ == "__main__":
  main()
