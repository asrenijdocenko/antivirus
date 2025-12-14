"""
Модуль сканирования файлов на наличие вредоносных сигнатур.
"""
import os
from pathlib import Path
from typing import List, Dict, Callable, Optional
from .signatures import SignatureDatabase


class FileScanner:
    """Сканер файлов для проверки на вредоносное ПО."""
    
    def __init__(self, signature_db: SignatureDatabase = None):
        """
        Инициализация сканера.
        
        Args:
            signature_db: База данных сигнатур. Если None, создается новая.
        """
        self.signature_db = signature_db or SignatureDatabase()
        self.scanned_files = 0
        self.threats_found = 0
        self.threats: List[Dict] = []
    
    def scan_file(self, file_path: str) -> Dict:
        """
        Сканировать один файл.
        
        Args:
            file_path: Путь к файлу
        
        Returns:
            Результат проверки файла
        """
        result = self.signature_db.check_file(file_path)
        self.scanned_files += 1
        
        if result['is_malicious']:
            self.threats_found += 1
            threat_info = {
                'file_path': file_path,
                'signature': result['signature'],
                'hash': result['hash']
            }
            self.threats.append(threat_info)
            result['threat_info'] = threat_info
        
        return result
    
    def scan_directory(
        self,
        directory: str,
        extensions: Optional[List[str]] = None,
        max_depth: int = -1,
        progress_callback: Optional[Callable] = None
    ) -> List[Dict]:
        """
        Сканировать директорию на наличие вредоносных файлов.
        
        Args:
            directory: Путь к директории для сканирования
            extensions: Список расширений файлов для проверки (None = все файлы)
            max_depth: Максимальная глубина рекурсии (-1 = без ограничений)
            progress_callback: Функция обратного вызова для обновления прогресса
                               (file_path, scanned, threats_found)
        
        Returns:
            Список найденных угроз
        """
        self.scanned_files = 0
        self.threats_found = 0
        self.threats = []
        
        directory = os.path.abspath(directory)
        
        if not os.path.exists(directory):
            return []
        
        if extensions:
            # Нормализовать расширения: убрать пробелы, точки, привести к нижнему регистру
            extensions = [ext.strip().lower().lstrip('.') for ext in extensions if ext.strip()]
        
        def should_scan_file(file_path: str) -> bool:
            """Проверить, нужно ли сканировать файл."""
            if extensions is None:
                return True
            ext = Path(file_path).suffix.lower().lstrip('.')
            return ext in extensions
        
        def scan_recursive(current_dir: str, depth: int = 0):
            """Рекурсивное сканирование директории."""
            if max_depth >= 0 and depth > max_depth:
                return
            
            try:
                for item in os.listdir(current_dir):
                    item_path = os.path.join(current_dir, item)
                    
                    try:
                        if os.path.isfile(item_path):
                            if should_scan_file(item_path):
                                self.scan_file(item_path)
                                if progress_callback:
                                    progress_callback(
                                        item_path,
                                        self.scanned_files,
                                        self.threats_found
                                    )
                        elif os.path.isdir(item_path):
                            # Пропускаем системные директории
                            if not item.startswith('.') and item not in ['System Volume Information', '$Recycle.Bin']:
                                scan_recursive(item_path, depth + 1)
                    except (PermissionError, OSError):
                        # Пропускаем файлы без доступа
                        continue
            except (PermissionError, OSError):
                # Пропускаем директории без доступа
                pass
        
        scan_recursive(directory)
        return self.threats
    
    def scan_files(
        self,
        file_paths: List[str],
        progress_callback: Optional[Callable] = None
    ) -> List[Dict]:
        """
        Сканировать список файлов.
        
        Args:
            file_paths: Список путей к файлам
            progress_callback: Функция обратного вызова для обновления прогресса
        
        Returns:
            Список найденных угроз
        """
        self.scanned_files = 0
        self.threats_found = 0
        self.threats = []
        
        for file_path in file_paths:
            if os.path.exists(file_path) and os.path.isfile(file_path):
                self.scan_file(file_path)
                if progress_callback:
                    progress_callback(
                        file_path,
                        self.scanned_files,
                        self.threats_found
                    )
        
        return self.threats
    
    def get_statistics(self) -> Dict:
        """Получить статистику сканирования."""
        return {
            'scanned_files': self.scanned_files,
            'threats_found': self.threats_found,
            'threats': self.threats
        }
    
    def reset_statistics(self):
        """Сбросить статистику сканирования."""
        self.scanned_files = 0
        self.threats_found = 0
        self.threats = []
