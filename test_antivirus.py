#!/usr/bin/env python3
"""
Тестовый скрипт для проверки функциональности антивируса.
Создает тестовые файлы и проверяет работу сканера.
"""
import os
import sys
import tempfile
from pathlib import Path

# Добавить путь к проекту
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from antivirus.core.signatures import SignatureDatabase
from antivirus.core.scanner import FileScanner
from antivirus.core.quarantine import QuarantineManager


def create_test_file(content: bytes, filename: str) -> str:
    """Создать тестовый файл."""
    test_dir = tempfile.mkdtemp(prefix="antivirus_test_")
    file_path = os.path.join(test_dir, filename)
    with open(file_path, 'wb') as f:
        f.write(content)
    return file_path


def test_signatures():
    """Тест базы данных сигнатур."""
    print("Тестирование базы данных сигнатур...")
    
    # Создать временную базу данных
    test_db_path = tempfile.mktemp(suffix=".json")
    db = SignatureDatabase(test_db_path)
    
    # Создать тестовый файл
    test_content = b"This is a test malicious file"
    test_file = create_test_file(test_content, "test_malware.txt")
    
    # Добавить сигнатуру
    result = db.add_signature(test_file, "Test Malware", "Тестовый вредоносный файл")
    assert result, "Не удалось добавить сигнатуру"
    print("✓ Сигнатура добавлена")
    
    # Проверить файл
    check_result = db.check_file(test_file)
    assert check_result['is_malicious'], "Файл должен быть определен как вредоносный"
    print("✓ Файл правильно определен как вредоносный")
    
    # Очистка
    os.remove(test_file)
    os.remove(test_db_path)
    print("✓ Тест базы данных сигнатур пройден\n")


def test_scanner():
    """Тест сканера."""
    print("Тестирование сканера...")
    
    # Создать временную базу данных с сигнатурой
    test_db_path = tempfile.mktemp(suffix=".json")
    db = SignatureDatabase(test_db_path)
    
    # Создать вредоносный файл
    malicious_content = b"Malicious code here"
    malicious_file = create_test_file(malicious_content, "malware.exe")
    db.add_signature(malicious_file, "Test Malware", "Тестовый вредоносный файл")
    
    # Создать безопасный файл
    safe_content = b"Safe file content"
    safe_file = create_test_file(safe_content, "safe.txt")
    
    # Сканировать файлы
    scanner = FileScanner(db)
    result1 = scanner.scan_file(malicious_file)
    result2 = scanner.scan_file(safe_file)
    
    assert result1['is_malicious'], "Вредоносный файл должен быть обнаружен"
    assert not result2['is_malicious'], "Безопасный файл не должен быть обнаружен"
    print("✓ Сканер правильно определяет угрозы")
    
    # Очистка
    os.remove(malicious_file)
    os.remove(safe_file)
    os.remove(test_db_path)
    print("✓ Тест сканера пройден\n")


def test_quarantine():
    """Тест карантина."""
    print("Тестирование карантина...")
    
    # Создать временный карантин
    quarantine_dir = tempfile.mkdtemp(prefix="quarantine_test_")
    quarantine = QuarantineManager(quarantine_dir)
    
    # Создать тестовый файл
    test_content = b"Test file for quarantine"
    test_file = create_test_file(test_content, "test.txt")
    
    # Переместить в карантин
    threat_info = {'name': 'Test Threat', 'description': 'Тестовая угроза'}
    result = quarantine.quarantine_file(test_file, threat_info)
    assert result is not None, "Не удалось переместить файл в карантин"
    assert os.path.exists(result), "Файл должен существовать в карантине"
    assert not os.path.exists(test_file), "Оригинальный файл должен быть удален"
    print("✓ Файл успешно перемещен в карантин")
    
    # Проверить список карантина
    files = quarantine.get_quarantine_list()
    assert len(files) == 1, "В карантине должен быть один файл"
    print("✓ Список карантина работает")
    
    # Восстановить файл
    entry_id = files[0]['entry_id']
    restore_result = quarantine.restore_file(entry_id)
    assert restore_result, "Не удалось восстановить файл"
    assert os.path.exists(test_file), "Файл должен быть восстановлен"
    print("✓ Файл успешно восстановлен из карантина")
    
    # Очистка
    if os.path.exists(test_file):
        os.remove(test_file)
    import shutil
    shutil.rmtree(quarantine_dir, ignore_errors=True)
    print("✓ Тест карантина пройден\n")


def main():
    """Запустить все тесты."""
    print("=" * 50)
    print("Тестирование антивируса")
    print("=" * 50)
    print()
    
    try:
        test_signatures()
        test_scanner()
        test_quarantine()
        
        print("=" * 50)
        print("Все тесты пройдены успешно! ✓")
        print("=" * 50)
        
    except Exception as e:
        print(f"\n❌ Ошибка при тестировании: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
