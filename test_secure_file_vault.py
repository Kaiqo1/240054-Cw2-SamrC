import unittest
import os
import tempfile
from secure_file_vault import (
    hash_password,
    verify_password,
    encrypt_file,
    decrypt_file,
    load_users,
    save_users,
    DATA_DIR,
)

class TestSecureFileVault(unittest.TestCase):
    def test_password_hash_and_verify(self):
        password = "StrongPass123!"
        hashed = hash_password(password)
        self.assertTrue(verify_password(password, hashed))
        self.assertFalse(verify_password("WrongPass", hashed))

    def test_encrypt_decrypt(self):
        key = b"0" * 16  # dummy key for test, not secure but ok for test
        data = b"Secret data for encryption"
        # create a temp file
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        # encrypt
        encrypted = encrypt_file(tmp_path, key)
        # decrypt
        decrypted = decrypt_file(encrypted, key)
        self.assertEqual(decrypted, data)
        os.remove(tmp_path)

    def test_load_and_save_users(self):
        users = {"user1": "hashed_password"}
        save_users(users)
        loaded = load_users()
        self.assertEqual(users, loaded)

    def test_data_dir_exists(self):
        self.assertTrue(os.path.exists(DATA_DIR))

if __name__ == "__main__":
    unittest.main()
