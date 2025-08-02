import os
import tkinter as tk
from tkinter import messagebox, simpledialog, filedialog, Listbox, END
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import bcrypt
import json

DATA_DIR = "vault_data"
USER_DB = "users.json"
KEY_FILE = "key.bin"

# Utility functions

def load_users():
    if not os.path.exists(USER_DB):
        return {}
    with open(USER_DB, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USER_DB, "w") as f:
        json.dump(users, f)

def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

def verify_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)

def generate_key():
    key = AESGCM.generate_key(bit_length=128)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key

def load_key():
    if not os.path.exists(KEY_FILE):
        return generate_key()
    with open(KEY_FILE, "rb") as f:
        return f.read()

def encrypt_file(filepath, key):
    with open(filepath, "rb") as f:
        data = f.read()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    encrypted = aesgcm.encrypt(nonce, data, None)
    return nonce + encrypted  # store nonce+encrypted

def decrypt_file(data, key):
    nonce = data[:12]
    ciphertext = data[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# GUI class

class SecureFileVaultApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure File Vault")
        self.geometry("600x400")
        self.key = load_key()
        self.users = load_users()
        self.logged_in_user = None

        self.login_screen()

    def login_screen(self):
        self.clear_screen()

        tk.Label(self, text="Secure File Vault Login", font=("Arial", 16)).pack(pady=20)

        tk.Label(self, text="Username:").pack()
        self.username_entry = tk.Entry(self)
        self.username_entry.pack()

        tk.Label(self, text="Password:").pack()
        self.password_entry = tk.Entry(self, show="*")
        self.password_entry.pack()

        tk.Button(self, text="Login", command=self.login).pack(pady=10)
        tk.Button(self, text="Register", command=self.register_screen).pack()

    def register_screen(self):
        self.clear_screen()

        tk.Label(self, text="Register New User", font=("Arial", 16)).pack(pady=20)

        tk.Label(self, text="Choose Username:").pack()
        self.new_username_entry = tk.Entry(self)
        self.new_username_entry.pack()

        tk.Label(self, text="Choose Password:").pack()
        self.new_password_entry = tk.Entry(self, show="*")
        self.new_password_entry.pack()

        tk.Button(self, text="Register", command=self.register).pack(pady=10)
        tk.Button(self, text="Back to Login", command=self.login_screen).pack()

    def register(self):
        username = self.new_username_entry.get().strip()
        password = self.new_password_entry.get().strip()
        if not username or not password:
            messagebox.showerror("Error", "Username and password required")
            return

        if username in self.users:
            messagebox.showerror("Error", "Username already exists")
            return

        hashed = hash_password(password).decode()
        self.users[username] = hashed
        save_users(self.users)
        os.makedirs(os.path.join(DATA_DIR, username), exist_ok=True)
        messagebox.showinfo("Success", "User registered! Please login.")
        self.login_screen()

    def login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()
        if username not in self.users:
            messagebox.showerror("Error", "Invalid username or password")
            return
        hashed = self.users[username].encode()
        if not verify_password(password, hashed):
            messagebox.showerror("Error", "Invalid username or password")
            return

        self.logged_in_user = username
        self.main_screen()

    def main_screen(self):
        self.clear_screen()
        tk.Label(self, text=f"Welcome, {self.logged_in_user}", font=("Arial", 16)).pack(pady=10)

        self.file_listbox = Listbox(self, width=60)
        self.file_listbox.pack(pady=10)

        btn_frame = tk.Frame(self)
        btn_frame.pack(pady=10)

        tk.Button(btn_frame, text="Add File", command=self.add_file).grid(row=0, column=0, padx=5)
        tk.Button(btn_frame, text="Open File", command=self.open_file).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Delete File", command=self.delete_file).grid(row=0, column=2, padx=5)
        tk.Button(btn_frame, text="Logout", command=self.logout).grid(row=0, column=3, padx=5)

        self.load_file_list()

    def load_file_list(self):
        self.file_listbox.delete(0, END)
        user_dir = os.path.join(DATA_DIR, self.logged_in_user)
        if not os.path.exists(user_dir):
            os.makedirs(user_dir)
        files = os.listdir(user_dir)
        for f in files:
            self.file_listbox.insert(END, f)

    def add_file(self):
        filepath = filedialog.askopenfilename()
        if not filepath:
            return

        try:
            encrypted_data = encrypt_file(filepath, self.key)
            filename = os.path.basename(filepath)
            save_path = os.path.join(DATA_DIR, self.logged_in_user, filename + ".enc")
            with open(save_path, "wb") as f:
                f.write(encrypted_data)
            messagebox.showinfo("Success", f"File '{filename}' encrypted and saved.")
            self.load_file_list()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to encrypt file: {e}")

    def open_file(self):
        selected = self.file_listbox.curselection()
        if not selected:
            messagebox.showwarning("Warning", "Select a file first")
            return
        filename = self.file_listbox.get(selected[0])
        filepath = os.path.join(DATA_DIR, self.logged_in_user, filename)

        try:
            with open(filepath, "rb") as f:
                encrypted_data = f.read()
            decrypted = decrypt_file(encrypted_data, self.key)

            # Save to temp file and open with default app
            import tempfile
            import subprocess
            suffix = os.path.splitext(filename)[0]
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(decrypted)
                tmp_path = tmp.name

            if os.name == 'nt':  # Windows
                os.startfile(tmp_path)
            elif os.name == 'posix':  # Linux/Mac
                subprocess.run(['xdg-open', tmp_path])
            else:
                messagebox.showinfo("Info", f"Decrypted file saved at {tmp_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to decrypt/open file: {e}")

    def delete_file(self):
        selected = self.file_listbox.curselection()
        if not selected:
            messagebox.showwarning("Warning", "Select a file first")
            return
        filename = self.file_listbox.get(selected[0])
        filepath = os.path.join(DATA_DIR, self.logged_in_user, filename)
        confirm = messagebox.askyesno("Confirm Delete", f"Delete file '{filename}' permanently?")
        if confirm:
            try:
                os.remove(filepath)
                messagebox.showinfo("Deleted", f"File '{filename}' deleted.")
                self.load_file_list()
            except Exception as e:
                messagebox.showerror("Error", f"Failed to delete file: {e}")

    def logout(self):
        self.logged_in_user = None
        self.login_screen()

    def clear_screen(self):
        for widget in self.winfo_children():
            widget.destroy()

if __name__ == "__main__":
    if not os.path.exists(DATA_DIR):
        os.makedirs(DATA_DIR)
    app = SecureFileVaultApp()
    app.mainloop()
