"""
Главный файл запуска антивируса.
"""
import os
import sys
from pathlib import Path

# Подавить предупреждение о deprecated системной версии Tk
os.environ['TK_SILENCE_DEPRECATION'] = '1'

import tkinter as tk

# Добавить путь к родительской директории для правильных импортов
current_dir = Path(__file__).parent.parent
sys.path.insert(0, str(current_dir))

from antivirus.ui.main_window import AntivirusGUI


def main():
    """Главная функция запуска приложения."""
    root = tk.Tk()
    app = AntivirusGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
