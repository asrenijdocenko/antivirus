#!/usr/bin/env python3
"""
Тест фильтрации по расширениям файлов.
"""
import os
import sys
import tempfile
from pathlib import Path

# Добавить путь к проекту
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from antivirus.core.scanner import FileScanner
from antivirus.core.signatures import SignatureDatabase


def test_extensions_filter():
    """Тест фильтрации по расширениям."""
    print("=" * 60)
    print("Тестирование фильтра по расширениям файлов")
    print("=" * 60)
    print()
    
    # Создать временную директорию с тестовыми файлами
    test_dir = tempfile.mkdtemp(prefix="antivirus_test_ext_")
    
    # Создать файлы с разными расширениями
    test_files = {
        'test1.exe': b'EXE file content',
        'test2.dll': b'DLL file content',
        'test3.bat': b'BAT file content',
        'test4.txt': b'TXT file content',
        'test5.py': b'PY file content',
    }
    
    print(f"Создана тестовая директория: {test_dir}")
    print("Созданы тестовые файлы:")
    for filename, content in test_files.items():
        file_path = os.path.join(test_dir, filename)
        with open(file_path, 'wb') as f:
            f.write(content)
        print(f"  - {filename}")
    print()
    
    # Создать сканер с пустой базой сигнатур (чтобы не находить угрозы)
    db = SignatureDatabase()
    scanner = FileScanner(db)
    
    # Тест 1: Сканирование без фильтра (должны быть проверены все файлы)
    print("Тест 1: Сканирование без фильтра расширений")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=None)
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: {len(test_files)}")
    assert scanned == len(test_files), f"Ожидалось {len(test_files)} файлов, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Тест 2: Фильтр только .exe и .dll
    print("Тест 2: Фильтр по расширениям: exe, dll")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=['exe', 'dll'])
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: 2 (test1.exe, test2.dll)")
    assert scanned == 2, f"Ожидалось 2 файла, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Тест 3: Фильтр только .txt
    print("Тест 3: Фильтр по расширению: txt")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=['txt'])
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: 1 (test4.txt)")
    assert scanned == 1, f"Ожидалось 1 файл, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Тест 4: Фильтр с точками в расширениях (exe, .dll)
    print("Тест 4: Фильтр с точками: exe, .dll")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=['exe', '.dll'])
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: 2 (test1.exe, test2.dll)")
    assert scanned == 2, f"Ожидалось 2 файла, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Тест 5: Фильтр с пробелами ( exe , dll )
    print("Тест 5: Фильтр с пробелами: ' exe ', ' dll '")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=[' exe ', ' dll '])
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: 2 (test1.exe, test2.dll)")
    assert scanned == 2, f"Ожидалось 2 файла, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Тест 6: Пустой фильтр (должны быть проверены все файлы)
    print("Тест 6: Пустой список расширений []")
    scanner.reset_statistics()
    threats = scanner.scan_directory(test_dir, extensions=[])
    scanned = scanner.scanned_files
    print(f"  Проверено файлов: {scanned}")
    print(f"  Ожидалось: 0 (пустой список = ничего не проверять)")
    assert scanned == 0, f"Ожидалось 0 файлов, проверено {scanned}"
    print("  ✓ Тест пройден")
    print()
    
    # Очистка
    import shutil
    shutil.rmtree(test_dir)
    
    print("=" * 60)
    print("Все тесты фильтрации по расширениям пройдены успешно! ✓")
    print("=" * 60)


def test_ui_extensions_parsing():
    """Тест парсинга расширений из UI."""
    print()
    print("=" * 60)
    print("Тестирование парсинга расширений из UI")
    print("=" * 60)
    print()
    
    test_cases = [
        ("exe, dll, bat", ['exe', 'dll', 'bat']),
        ("exe,dll,bat", ['exe', 'dll', 'bat']),
        (".exe, .dll", ['exe', 'dll']),
        (" exe , dll ", ['exe', 'dll']),
        ("", None),
        ("   ", None),
    ]
    
    for input_str, expected in test_cases:
        # Симулируем парсинг как в UI
        extensions_str = input_str.strip()
        extensions = [ext.strip().lstrip('.') for ext in extensions_str.split(",") if ext.strip()] if extensions_str else None
        
        print(f"Ввод: '{input_str}'")
        print(f"  Результат: {extensions}")
        print(f"  Ожидалось: {expected}")
        
        if expected is None:
            assert extensions is None, f"Ожидалось None, получено {extensions}"
        else:
            assert extensions == expected, f"Ожидалось {expected}, получено {extensions}"
        print("  ✓ Тест пройден")
        print()
    
    print("=" * 60)
    print("Все тесты парсинга пройдены успешно! ✓")
    print("=" * 60)


if __name__ == "__main__":
    try:
        test_extensions_filter()
        test_ui_extensions_parsing()
    except AssertionError as e:
        print(f"\n❌ Ошибка: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Неожиданная ошибка: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
