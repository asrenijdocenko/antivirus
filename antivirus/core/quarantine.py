"""
Модуль карантина для изоляции подозрительных файлов.
"""
import os
import shutil
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional


class QuarantineManager:
    """Менеджер карантина для управления изолированными файлами."""
    
    def __init__(self, quarantine_dir: str = None):
        """
        Инициализация менеджера карантина.
        
        Args:
            quarantine_dir: Директория карантина. Если None, используется default.
        """
        if quarantine_dir is None:
            base_dir = Path(__file__).parent.parent.parent
            quarantine_dir = os.path.join(base_dir, "quarantine")
        
        self.quarantine_dir = quarantine_dir
        self.metadata_file = os.path.join(quarantine_dir, "metadata.json")
        self.metadata: Dict = {}
        
        # Создать директорию карантина, если её нет
        os.makedirs(self.quarantine_dir, exist_ok=True)
        self.load_metadata()
    
    def load_metadata(self):
        """Загрузить метаданные карантина из файла."""
        if os.path.exists(self.metadata_file):
            try:
                with open(self.metadata_file, 'r', encoding='utf-8') as f:
                    self.metadata = json.load(f)
            except (json.JSONDecodeError, IOError):
                self.metadata = {}
        else:
            self.metadata = {}
    
    def save_metadata(self):
        """Сохранить метаданные карантина в файл."""
        try:
            with open(self.metadata_file, 'w', encoding='utf-8') as f:
                json.dump(self.metadata, f, indent=2, ensure_ascii=False)
        except IOError as e:
            print(f"Ошибка сохранения метаданных карантина: {e}")
    
    def quarantine_file(
        self,
        file_path: str,
        threat_info: Dict,
        original_path: str = None
    ) -> Optional[str]:
        """
        Переместить файл в карантин.
        
        Args:
            file_path: Путь к файлу для карантина
            threat_info: Информация об угрозе
            original_path: Оригинальный путь (если файл уже перемещен)
        
        Returns:
            Путь к файлу в карантине или None при ошибке
        """
        if not os.path.exists(file_path):
            return None
        
        try:
            # Генерируем уникальное имя файла в карантине
            file_name = os.path.basename(file_path)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            safe_name = f"{timestamp}_{file_name}"
            quarantine_path = os.path.join(self.quarantine_dir, safe_name)
            
            # Перемещаем файл
            shutil.move(file_path, quarantine_path)
            
            # Сохраняем метаданные
            entry_id = safe_name
            self.metadata[entry_id] = {
                'original_path': original_path or file_path,
                'quarantine_path': quarantine_path,
                'quarantine_date': datetime.now().isoformat(),
                'threat_info': threat_info,
                'file_size': os.path.getsize(quarantine_path)
            }
            
            self.save_metadata()
            return quarantine_path
        
        except (IOError, OSError, shutil.Error) as e:
            print(f"Ошибка перемещения файла в карантин: {e}")
            return None
    
    def restore_file(self, entry_id: str) -> bool:
        """
        Восстановить файл из карантина.
        
        Args:
            entry_id: ID записи в карантине
        
        Returns:
            True если успешно, False в противном случае
        """
        if entry_id not in self.metadata:
            return False
        
        entry = self.metadata[entry_id]
        quarantine_path = entry['quarantine_path']
        original_path = entry['original_path']
        
        if not os.path.exists(quarantine_path):
            return False
        
        try:
            # Создать директорию для восстановления, если её нет
            os.makedirs(os.path.dirname(original_path), exist_ok=True)
            
            # Восстановить файл
            shutil.move(quarantine_path, original_path)
            
            # Удалить запись из метаданных
            del self.metadata[entry_id]
            self.save_metadata()
            
            return True
        
        except (IOError, OSError, shutil.Error) as e:
            print(f"Ошибка восстановления файла: {e}")
            return False
    
    def delete_file(self, entry_id: str) -> bool:
        """
        Удалить файл из карантина без восстановления.
        
        Args:
            entry_id: ID записи в карантине
        
        Returns:
            True если успешно, False в противном случае
        """
        if entry_id not in self.metadata:
            return False
        
        entry = self.metadata[entry_id]
        quarantine_path = entry['quarantine_path']
        
        try:
            if os.path.exists(quarantine_path):
                os.remove(quarantine_path)
            
            # Удалить запись из метаданных
            del self.metadata[entry_id]
            self.save_metadata()
            
            return True
        
        except (IOError, OSError) as e:
            print(f"Ошибка удаления файла из карантина: {e}")
            return False
    
    def get_quarantine_list(self) -> List[Dict]:
        """
        Получить список всех файлов в карантине.
        
        Returns:
            Список словарей с информацией о файлах в карантине
        """
        result = []
        for entry_id, entry_data in self.metadata.items():
            entry_data['entry_id'] = entry_id
            entry_data['exists'] = os.path.exists(entry_data['quarantine_path'])
            result.append(entry_data)
        
        return result
    
    def clear_quarantine(self) -> int:
        """
        Очистить весь карантин (удалить все файлы).
        
        Returns:
            Количество удаленных файлов
        """
        count = 0
        entry_ids = list(self.metadata.keys())
        
        for entry_id in entry_ids:
            if self.delete_file(entry_id):
                count += 1
        
        return count
    
    def get_quarantine_size(self) -> int:
        """Получить общий размер файлов в карантине в байтах."""
        total_size = 0
        for entry in self.metadata.values():
            if os.path.exists(entry['quarantine_path']):
                total_size += entry.get('file_size', 0)
        return total_size
