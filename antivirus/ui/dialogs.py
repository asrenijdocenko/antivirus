"""
Диалоговые окна для антивируса.
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
from typing import Optional


class SettingsDialog:
    """Диалог настроек и управления сигнатурами."""
    
    def __init__(self, parent, signature_db):
        """
        Инициализация диалога настроек.
        
        Args:
            parent: Родительское окно
            signature_db: База данных сигнатур
        """
        self.signature_db = signature_db
        self.dialog = tk.Toplevel(parent)
        self.dialog.title("Настройки и управление сигнатурами")
        self.dialog.geometry("600x500")
        self.dialog.transient(parent)
        self.dialog.grab_set()
        
        self.create_widgets()
    
    def create_widgets(self):
        """Создать виджеты диалога."""
        main_frame = ttk.Frame(self.dialog, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Информация о базе данных
        info_frame = ttk.LabelFrame(main_frame, text="Информация о базе данных", padding="10")
        info_frame.pack(fill=tk.X, pady=5)
        
        count = self.signature_db.get_signature_count()
        ttk.Label(
            info_frame,
            text=f"Количество сигнатур в базе: {count}"
        ).pack(anchor=tk.W)
        
        # Добавление сигнатур
        add_frame = ttk.LabelFrame(main_frame, text="Добавить сигнатуру", padding="10")
        add_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(add_frame, text="Файл для добавления:").pack(anchor=tk.W)
        
        file_frame = ttk.Frame(add_frame)
        file_frame.pack(fill=tk.X, pady=5)
        
        self.file_path_var = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.file_path_var, width=50).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=5
        )
        ttk.Button(
            file_frame,
            text="Выбрать...",
            command=self.browse_file
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Label(add_frame, text="Имя угрозы:").pack(anchor=tk.W, pady=(5, 0))
        self.threat_name_var = tk.StringVar()
        ttk.Entry(add_frame, textvariable=self.threat_name_var, width=50).pack(
            fill=tk.X, pady=5
        )
        
        ttk.Label(add_frame, text="Описание:").pack(anchor=tk.W)
        self.description_text = tk.Text(add_frame, height=3, width=50)
        self.description_text.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            add_frame,
            text="Добавить сигнатуру",
            command=self.add_signature
        ).pack(pady=5)
        
        # Список сигнатур
        list_frame = ttk.LabelFrame(main_frame, text="Список сигнатур", padding="10")
        list_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        columns = ("Имя", "MD5", "Описание")
        self.signatures_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=10)
        
        for col in columns:
            self.signatures_tree.heading(col, text=col)
            self.signatures_tree.column(col, width=150)
        
        self.signatures_tree.column("Имя", width=200)
        self.signatures_tree.column("MD5", width=250)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.signatures_tree.yview)
        self.signatures_tree.configure(yscrollcommand=scrollbar.set)
        
        self.signatures_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Кнопки управления
        buttons_frame = ttk.Frame(list_frame)
        buttons_frame.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            buttons_frame,
            text="Удалить выбранную",
            command=self.remove_signature
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            buttons_frame,
            text="Обновить список",
            command=self.refresh_list
        ).pack(side=tk.LEFT, padx=5)
        
        # Кнопка закрытия
        ttk.Button(
            main_frame,
            text="Закрыть",
            command=self.dialog.destroy
        ).pack(pady=10)
        
        self.refresh_list()
    
    def browse_file(self):
        """Выбрать файл для добавления сигнатуры."""
        file_path = filedialog.askopenfilename(
            title="Выберите файл для добавления в базу сигнатур"
        )
        if file_path:
            self.file_path_var.set(file_path)
            # Автоматически заполнить имя угрозы
            if not self.threat_name_var.get():
                self.threat_name_var.set(os.path.basename(file_path))
    
    def add_signature(self):
        """Добавить сигнатуру в базу данных."""
        file_path = self.file_path_var.get()
        if not file_path or not os.path.exists(file_path):
            messagebox.showerror("Ошибка", "Укажите существующий файл")
            return
        
        name = self.threat_name_var.get().strip()
        description = self.description_text.get("1.0", tk.END).strip()
        
        if self.signature_db.add_signature(file_path, name, description):
            messagebox.showinfo("Успех", "Сигнатура добавлена в базу данных")
            self.file_path_var.set("")
            self.threat_name_var.set("")
            self.description_text.delete("1.0", tk.END)
            self.refresh_list()
        else:
            messagebox.showerror("Ошибка", "Не удалось добавить сигнатуру")
    
    def remove_signature(self):
        """Удалить выбранную сигнатуру."""
        selected = self.signatures_tree.selection()
        if not selected:
            messagebox.showwarning("Предупреждение", "Выберите сигнатуру для удаления")
            return
        
        item_id = selected[0]
        values = self.signatures_tree.item(item_id, 'values')
        md5_hash = values[1]  # MD5 находится во второй колонке
        
        if messagebox.askyesno("Подтверждение", "Удалить выбранную сигнатуру?"):
            if self.signature_db.remove_signature(md5_hash):
                messagebox.showinfo("Успех", "Сигнатура удалена")
                self.refresh_list()
            else:
                messagebox.showerror("Ошибка", "Не удалось удалить сигнатуру")
    
    def refresh_list(self):
        """Обновить список сигнатур."""
        # Очистить текущий список
        for item in self.signatures_tree.get_children():
            self.signatures_tree.delete(item)
        
        # Загрузить сигнатуры из базы данных
        signatures = self.signature_db.get_all_signatures()
        for sig in signatures:
            self.signatures_tree.insert(
                "",
                tk.END,
                values=(
                    sig.get('name', 'Неизвестно'),
                    sig.get('md5', ''),
                    sig.get('description', '')
                )
            )


class QuarantineDialog:
    """Диалог управления карантином."""
    
    def __init__(self, parent, quarantine_manager):
        """
        Инициализация диалога карантина.
        
        Args:
            parent: Родительское окно
            quarantine_manager: Менеджер карантина
        """
        self.quarantine = quarantine_manager
        self.updated = False
        self.dialog = tk.Toplevel(parent)
        self.dialog.title("Управление карантином")
        self.dialog.geometry("800x600")
        self.dialog.transient(parent)
        self.dialog.grab_set()
        
        self.create_widgets()
    
    def create_widgets(self):
        """Создать виджеты диалога."""
        main_frame = ttk.Frame(self.dialog, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Информация о карантине
        info_frame = ttk.LabelFrame(main_frame, text="Информация о карантине", padding="10")
        info_frame.pack(fill=tk.X, pady=5)
        
        self.info_label = ttk.Label(info_frame, text="")
        self.info_label.pack(anchor=tk.W)
        
        # Список файлов в карантине
        list_frame = ttk.LabelFrame(main_frame, text="Файлы в карантине", padding="10")
        list_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        columns = ("Оригинальный путь", "Дата карантина", "Угроза", "Размер")
        self.quarantine_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=15)
        
        for col in columns:
            self.quarantine_tree.heading(col, text=col)
            self.quarantine_tree.column(col, width=150)
        
        self.quarantine_tree.column("Оригинальный путь", width=300)
        self.quarantine_tree.column("Дата карантина", width=150)
        self.quarantine_tree.column("Угроза", width=200)
        self.quarantine_tree.column("Размер", width=100)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.quarantine_tree.yview)
        self.quarantine_tree.configure(yscrollcommand=scrollbar.set)
        
        self.quarantine_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Кнопки управления
        buttons_frame = ttk.Frame(main_frame)
        buttons_frame.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            buttons_frame,
            text="Восстановить выбранный",
            command=self.restore_selected
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            buttons_frame,
            text="Удалить выбранный",
            command=self.delete_selected
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            buttons_frame,
            text="Очистить весь карантин",
            command=self.clear_quarantine
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            buttons_frame,
            text="Обновить список",
            command=self.refresh_list
        ).pack(side=tk.LEFT, padx=5)
        
        # Кнопка закрытия
        ttk.Button(
            main_frame,
            text="Закрыть",
            command=self.dialog.destroy
        ).pack(pady=10)
        
        self.refresh_list()
    
    def refresh_list(self):
        """Обновить список файлов в карантине."""
        # Очистить текущий список
        for item in self.quarantine_tree.get_children():
            self.quarantine_tree.delete(item)
        
        # Загрузить файлы из карантина
        files = self.quarantine.get_quarantine_list()
        
        # Обновить информацию
        total_size = self.quarantine.get_quarantine_size()
        size_mb = total_size / (1024 * 1024)
        self.info_label.config(
            text=f"Файлов в карантине: {len(files)} | Общий размер: {size_mb:.2f} MB"
        )
        
        # Добавить файлы в таблицу
        for file_info in files:
            threat_name = "Неизвестно"
            if 'threat_info' in file_info and file_info['threat_info']:
                if isinstance(file_info['threat_info'], dict):
                    threat_name = file_info['threat_info'].get('name', 'Неизвестно')
            
            file_size = file_info.get('file_size', 0)
            size_str = f"{file_size / 1024:.1f} KB" if file_size < 1024 * 1024 else f"{file_size / (1024 * 1024):.2f} MB"
            
            date_str = file_info.get('quarantine_date', '')
            if 'T' in date_str:
                date_str = date_str.split('T')[0]
            
            self.quarantine_tree.insert(
                "",
                tk.END,
                values=(
                    file_info.get('original_path', ''),
                    date_str,
                    threat_name,
                    size_str
                ),
                tags=(file_info.get('entry_id', ''),)
            )
    
    def restore_selected(self):
        """Восстановить выбранный файл из карантина."""
        selected = self.quarantine_tree.selection()
        if not selected:
            messagebox.showwarning("Предупреждение", "Выберите файл для восстановления")
            return
        
        item_id = selected[0]
        entry_id = self.quarantine_tree.item(item_id, 'tags')[0] if self.quarantine_tree.item(item_id, 'tags') else None
        
        if not entry_id:
            messagebox.showerror("Ошибка", "Не удалось определить ID записи")
            return
        
        if messagebox.askyesno("Подтверждение", "Восстановить файл из карантина?"):
            if self.quarantine.restore_file(entry_id):
                messagebox.showinfo("Успех", "Файл восстановлен")
                self.updated = True
                self.refresh_list()
            else:
                messagebox.showerror("Ошибка", "Не удалось восстановить файл")
    
    def delete_selected(self):
        """Удалить выбранный файл из карантина."""
        selected = self.quarantine_tree.selection()
        if not selected:
            messagebox.showwarning("Предупреждение", "Выберите файл для удаления")
            return
        
        item_id = selected[0]
        entry_id = self.quarantine_tree.item(item_id, 'tags')[0] if self.quarantine_tree.item(item_id, 'tags') else None
        
        if not entry_id:
            messagebox.showerror("Ошибка", "Не удалось определить ID записи")
            return
        
        if messagebox.askyesno("Подтверждение", "Удалить файл из карантина без возможности восстановления?"):
            if self.quarantine.delete_file(entry_id):
                messagebox.showinfo("Успех", "Файл удален")
                self.updated = True
                self.refresh_list()
            else:
                messagebox.showerror("Ошибка", "Не удалось удалить файл")
    
    def clear_quarantine(self):
        """Очистить весь карантин."""
        if not messagebox.askyesno(
            "Подтверждение",
            "Вы уверены, что хотите удалить все файлы из карантина?\nЭто действие нельзя отменить!"
        ):
            return
        
        count = self.quarantine.clear_quarantine()
        messagebox.showinfo("Успех", f"Удалено файлов: {count}")
        self.updated = True
        self.refresh_list()
