"""
Модуль для работы с сигнатурами вредоносных файлов.
Сигнатуры хранятся как хеши файлов (MD5, SHA256).
"""
import hashlib
import json
import os
from pathlib import Path
from typing import Set, Dict, List


class SignatureDatabase:
    """База данных сигнатур вредоносных файлов."""
    
    def __init__(self, db_path: str = None):
        """
        Инициализация базы данных сигнатур.
        
        Args:
            db_path: Путь к файлу базы данных. Если None, используется default.
        """
        if db_path is None:
            # Используем путь относительно модуля
            base_dir = Path(__file__).parent.parent.parent
            db_path = os.path.join(base_dir, "signatures_db.json")
        
        self.db_path = db_path
        self.signatures: Dict[str, Dict] = {}
        self.load_database()
    
    def load_database(self):
        """Загрузить базу данных сигнатур из файла."""
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    self.signatures = json.load(f)
            except (json.JSONDecodeError, IOError):
                self.signatures = {}
        else:
            self.signatures = {}
            self.save_database()
    
    def save_database(self):
        """Сохранить базу данных сигнатур в файл."""
        try:
            db_dir = os.path.dirname(self.db_path)
            if db_dir:  # Если путь содержит директорию
                os.makedirs(db_dir, exist_ok=True)
            with open(self.db_path, 'w', encoding='utf-8') as f:
                json.dump(self.signatures, f, indent=2, ensure_ascii=False)
        except IOError as e:
            print(f"Ошибка сохранения базы данных: {e}")
    
    def calculate_file_hash(self, file_path: str, algorithm: str = 'md5') -> str:
        """
        Вычислить хеш файла.
        
        Args:
            file_path: Путь к файлу
            algorithm: Алгоритм хеширования ('md5' или 'sha256')
        
        Returns:
            Хеш файла в виде строки
        """
        hash_obj = hashlib.md5() if algorithm == 'md5' else hashlib.sha256()
        
        try:
            with open(file_path, 'rb') as f:
                # Читаем файл блоками для больших файлов
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest()
        except (IOError, OSError) as e:
            print(f"Ошибка чтения файла {file_path}: {e}")
            return ""
    
    def add_signature(self, file_path: str, name: str = None, description: str = ""):
        """
        Добавить сигнатуру файла в базу данных.
        
        Args:
            file_path: Путь к вредоносному файлу
            name: Имя угрозы
            description: Описание угрозы
        """
        if not os.path.exists(file_path):
            print(f"Файл не найден: {file_path}")
            return False
        
        md5_hash = self.calculate_file_hash(file_path, 'md5')
        sha256_hash = self.calculate_file_hash(file_path, 'sha256')
        
        if not md5_hash or not sha256_hash:
            return False
        
        if name is None:
            name = os.path.basename(file_path)
        
        signature_data = {
            'name': name,
            'description': description,
            'md5': md5_hash,
            'sha256': sha256_hash,
            'file_size': os.path.getsize(file_path)
        }
        
        # Используем MD5 как ключ (можно использовать SHA256)
        self.signatures[md5_hash] = signature_data
        self.save_database()
        return True
    
    def check_file(self, file_path: str) -> Dict:
        """
        Проверить файл на наличие вредоносных сигнатур.
        
        Args:
            file_path: Путь к проверяемому файлу
        
        Returns:
            Словарь с результатами проверки:
            {
                'is_malicious': bool,
                'signature': dict или None,
                'hash': str
            }
        """
        if not os.path.exists(file_path):
            return {'is_malicious': False, 'signature': None, 'hash': ''}
        
        md5_hash = self.calculate_file_hash(file_path, 'md5')
        
        if not md5_hash:
            return {'is_malicious': False, 'signature': None, 'hash': ''}
        
        if md5_hash in self.signatures:
            return {
                'is_malicious': True,
                'signature': self.signatures[md5_hash],
                'hash': md5_hash
            }
        
        return {'is_malicious': False, 'signature': None, 'hash': md5_hash}
    
    def remove_signature(self, hash_value: str):
        """Удалить сигнатуру из базы данных."""
        if hash_value in self.signatures:
            del self.signatures[hash_value]
            self.save_database()
            return True
        return False
    
    def get_all_signatures(self) -> List[Dict]:
        """Получить все сигнатуры из базы данных."""
        return list(self.signatures.values())
    
    def get_signature_count(self) -> int:
        """Получить количество сигнатур в базе данных."""
        return len(self.signatures)
