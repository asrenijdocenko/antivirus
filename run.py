#!/usr/bin/env python3
"""
Скрипт запуска антивируса.
Можно запускать из корневой директории проекта.
"""
import os
import sys
from pathlib import Path

# Подавить предупреждение о deprecated системной версии Tk
os.environ['TK_SILENCE_DEPRECATION'] = '1'

# Добавить путь к проекту
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from antivirus.main import main

if __name__ == "__main__":
    main()
