"""
Главное окно антивируса с графическим интерфейсом.
"""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import os
from pathlib import Path
from typing import List, Optional

from ..core.scanner import FileScanner
from ..core.quarantine import QuarantineManager
from .dialogs import SettingsDialog, QuarantineDialog


class AntivirusGUI:
    """Главное окно антивируса."""
    
    def __init__(self, root: tk.Tk):
        """
        Инициализация главного окна.
        
        Args:
            root: Корневое окно Tkinter
        """
        self.root = root
        self.root.title("Антивирус - Сканер файлов")
        self.root.geometry("1000x750")
        self.root.minsize(800, 600)
        
        # Инициализация компонентов
        self.scanner = FileScanner()
        self.quarantine = QuarantineManager()
        
        # Переменные состояния
        self.scan_path = tk.StringVar(value=os.path.expanduser("~"))
        self.scan_extensions = tk.StringVar(value="")
        self.scan_in_progress = False
        self.found_threats: List[dict] = []
        
        # Создание интерфейса
        self.create_widgets()
    
    def create_widgets(self):
        """Создать виджеты интерфейса."""
        # Главный контейнер с padding
        main_container = ttk.Frame(self.root, padding="10")
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Заголовок
        title_frame = ttk.Frame(main_container)
        title_frame.pack(fill=tk.X, pady=(0, 20))
        
        title_label = ttk.Label(
            title_frame,
            text="Антивирус - Сканер файлов",
            font=("Arial", 18, "bold")
        )
        title_label.pack()
        
        # Секция выбора пути для сканирования
        path_frame = ttk.LabelFrame(main_container, text="Диапазон проверки", padding="10")
        path_frame.pack(fill=tk.X, pady=5)
        
        path_inner = ttk.Frame(path_frame)
        path_inner.pack(fill=tk.X)
        
        ttk.Label(path_inner, text="Путь:").pack(side=tk.LEFT, padx=5)
        
        path_entry = ttk.Entry(path_inner, textvariable=self.scan_path, width=60)
        path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        ttk.Button(
            path_inner,
            text="Выбрать...",
            command=self.browse_path
        ).pack(side=tk.LEFT, padx=5)
        
        # Настройки сканирования
        settings_frame = ttk.LabelFrame(main_container, text="Настройки сканирования", padding="10")
        settings_frame.pack(fill=tk.X, pady=5)
        
        settings_inner = ttk.Frame(settings_frame)
        settings_inner.pack(fill=tk.X)
        
        ttk.Label(settings_inner, text="Расширения файлов (через запятую, пусто = все):").pack(side=tk.LEFT, padx=5)
        
        extensions_entry = ttk.Entry(settings_inner, textvariable=self.scan_extensions, width=30)
        extensions_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            settings_inner,
            text="Дополнительные настройки",
            command=self.open_settings
        ).pack(side=tk.LEFT, padx=5)
        
        # Кнопки управления
        buttons_frame = ttk.Frame(main_container)
        buttons_frame.pack(fill=tk.X, pady=10)
        
        self.scan_button = ttk.Button(
            buttons_frame,
            text="Начать сканирование",
            command=self.start_scan
        )
        self.scan_button.pack(side=tk.LEFT, padx=5)
        
        self.stop_button = ttk.Button(
            buttons_frame,
            text="Остановить",
            command=self.stop_scan,
            state=tk.DISABLED
        )
        self.stop_button.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            buttons_frame,
            text="Карантин",
            command=self.open_quarantine
        ).pack(side=tk.LEFT, padx=5)
        
        # Прогресс-бар
        self.progress_bar = ttk.Progressbar(
            main_container,
            mode='indeterminate',
            length=400
        )
        self.progress_bar.pack(fill=tk.X, pady=5)
        
        # Статус
        self.status_label = ttk.Label(main_container, text="Готов к сканированию")
        self.status_label.pack(pady=5)
        
        # Результаты сканирования
        results_frame = ttk.LabelFrame(main_container, text="Результаты сканирования", padding="10")
        results_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        # Таблица результатов с прокруткой
        tree_frame = ttk.Frame(results_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True)
        
        columns = ("Файл", "Угроза", "Действие")
        self.results_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=12)
        
        # Настройка колонок
        self.results_tree.heading("Файл", text="Файл")
        self.results_tree.heading("Угроза", text="Угроза")
        self.results_tree.heading("Действие", text="Действие")
        
        self.results_tree.column("Файл", width=500, minwidth=200)
        self.results_tree.column("Угроза", width=200, minwidth=100)
        self.results_tree.column("Действие", width=150, minwidth=100)
        
        # Скроллбар для таблицы
        scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.results_tree.yview)
        self.results_tree.configure(yscrollcommand=scrollbar.set)
        
        self.results_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Кнопки действий с результатами
        actions_frame = ttk.Frame(results_frame)
        actions_frame.pack(fill=tk.X, pady=(10, 0))
        
        ttk.Button(
            actions_frame,
            text="Удалить выбранные",
            command=self.delete_selected
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            actions_frame,
            text="В карантин (выбранные)",
            command=self.quarantine_selected
        ).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(
            actions_frame,
            text="Очистить результаты",
            command=self.clear_results
        ).pack(side=tk.LEFT, padx=5)
        
        # Статистика
        stats_frame = ttk.Frame(main_container)
        stats_frame.pack(fill=tk.X, pady=5)
        
        self.stats_label = ttk.Label(
            stats_frame,
            text="Проверено файлов: 0 | Найдено угроз: 0",
            font=("Arial", 10)
        )
        self.stats_label.pack()
        
        # Контекстное меню для результатов
        self.create_context_menu()
    
    def create_context_menu(self):
        """Создать контекстное меню для таблицы результатов."""
        self.context_menu = tk.Menu(self.root, tearoff=0)
        self.context_menu.add_command(label="Удалить", command=self.delete_selected)
        self.context_menu.add_command(label="В карантин", command=self.quarantine_selected)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Открыть папку", command=self.open_file_location)
        
        self.results_tree.bind("<Button-3>", self.show_context_menu)
        # Для macOS используем Button-2 или Control-Button-1
        self.results_tree.bind("<Button-2>", self.show_context_menu)
        self.results_tree.bind("<Control-Button-1>", self.show_context_menu)
    
    def show_context_menu(self, event):
        """Показать контекстное меню."""
        item = self.results_tree.identify_row(event.y)
        if item:
            if item not in self.results_tree.selection():
                self.results_tree.selection_set(item)
            try:
                self.context_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.context_menu.grab_release()
    
    def browse_path(self):
        """Открыть диалог выбора пути для сканирования."""
        current_path = self.scan_path.get()
        initial_dir = current_path if os.path.exists(current_path) else os.path.expanduser("~")
        
        # Сначала попробуем выбрать файл
        path = filedialog.askopenfilename(
            title="Выберите файл (или нажмите Отмена для выбора директории)",
            initialdir=initial_dir
        )
        
        # Если файл не выбран, выбрать директорию
        if not path:
            path = filedialog.askdirectory(
                title="Выберите директорию для сканирования",
                initialdir=initial_dir
            )
        
        if path:
            self.scan_path.set(path)
    
    def open_settings(self):
        """Открыть диалог дополнительных настроек."""
        try:
            dialog = SettingsDialog(self.root, self.scanner.signature_db)
            self.root.wait_window(dialog.dialog)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть настройки: {e}")
    
    def open_quarantine(self):
        """Открыть диалог управления карантином."""
        try:
            dialog = QuarantineDialog(self.root, self.quarantine)
            self.root.wait_window(dialog.dialog)
            # Обновить результаты, если что-то изменилось
            if hasattr(dialog, 'updated') and dialog.updated:
                self.refresh_results()
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть карантин: {e}")
    
    def start_scan(self):
        """Начать сканирование в отдельном потоке."""
        if self.scan_in_progress:
            return
        
        scan_path = self.scan_path.get().strip()
        if not scan_path:
            messagebox.showerror("Ошибка", "Укажите путь для сканирования")
            return
        
        if not os.path.exists(scan_path):
            messagebox.showerror("Ошибка", f"Путь не существует: {scan_path}")
            return
        
        # Очистить предыдущие результаты
        self.clear_results()
        self.found_threats = []
        self.scanner.reset_statistics()
        
        # Обновить интерфейс
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.progress_bar.start(10)
        self.status_label.config(text="Сканирование...")
        self.scan_in_progress = True
        
        # Запустить сканирование в отдельном потоке
        thread = threading.Thread(target=self.scan_thread, daemon=True)
        thread.start()
    
    def scan_thread(self):
        """Поток сканирования."""
        try:
            scan_path = self.scan_path.get().strip()
            extensions_str = self.scan_extensions.get().strip()
            extensions = [ext.strip().lstrip('.') for ext in extensions_str.split(",") if ext.strip()] if extensions_str else None
            
            # Обработчик прогресса
            def progress_callback(file_path, scanned, threats):
                if self.scan_in_progress:
                    self.root.after(0, self.update_progress, file_path, scanned, threats)
            
            # Сканирование
            if os.path.isfile(scan_path):
                threats = self.scanner.scan_files([scan_path], progress_callback)
            elif os.path.isdir(scan_path):
                threats = self.scanner.scan_directory(scan_path, extensions, -1, progress_callback)
            else:
                raise ValueError(f"Указанный путь не является файлом или директорией: {scan_path}")
            
            self.found_threats = threats if threats else []
            
            # Обновить интерфейс в главном потоке
            self.root.after(0, self.scan_completed)
        
        except Exception as e:
            import traceback
            error_msg = f"Ошибка сканирования: {str(e)}"
            self.root.after(0, lambda: messagebox.showerror("Ошибка сканирования", error_msg))
            self.root.after(0, self.scan_completed)
    
    def update_progress(self, file_path, scanned, threats):
        """Обновить прогресс сканирования."""
        if not self.scan_in_progress:
            return
        
        try:
            file_name = os.path.basename(file_path) if file_path else "Обработка..."
            self.status_label.config(text=f"Сканирование: {file_name}")
            self.stats_label.config(text=f"Проверено файлов: {scanned} | Найдено угроз: {threats}")
            
            # Добавить новые найденные угрозы в таблицу
            existing_paths = {values[0] for values in [
                self.results_tree.item(item, 'values') 
                for item in self.results_tree.get_children()
            ]}
            
            for threat in self.scanner.threats:
                threat_path = threat.get('file_path', '')
                if threat_path and threat_path not in existing_paths:
                    existing_paths.add(threat_path)
                    threat_name = 'Неизвестная угроза'
                    if threat.get('signature'):
                        if isinstance(threat['signature'], dict):
                            threat_name = threat['signature'].get('name', 'Неизвестная угроза')
                        else:
                            threat_name = str(threat['signature'])
                    
                    self.results_tree.insert(
                        "",
                        tk.END,
                        values=(threat_path, threat_name, "Не обработано"),
                        tags=("threat",)
                    )
        except Exception as e:
            print(f"Ошибка обновления прогресса: {e}")
    
    def scan_completed(self):
        """Завершить сканирование."""
        self.scan_in_progress = False
        self.scan_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.progress_bar.stop()
        
        try:
            stats = self.scanner.get_statistics()
            self.status_label.config(text="Сканирование завершено")
            self.stats_label.config(
                text=f"Проверено файлов: {stats['scanned_files']} | Найдено угроз: {stats['threats_found']}"
            )
            
            # Убедиться, что все найденные угрозы добавлены в таблицу
            existing_paths = {values[0] for values in [
                self.results_tree.item(item, 'values') 
                for item in self.results_tree.get_children()
            ]}
            
            for threat in self.found_threats:
                threat_path = threat.get('file_path', '')
                if threat_path and threat_path not in existing_paths:
                    threat_name = 'Неизвестная угроза'
                    if threat.get('signature'):
                        if isinstance(threat['signature'], dict):
                            threat_name = threat['signature'].get('name', 'Неизвестная угроза')
                        else:
                            threat_name = str(threat['signature'])
                    
                    self.results_tree.insert(
                        "",
                        tk.END,
                        values=(threat_path, threat_name, "Не обработано"),
                        tags=("threat",)
                    )
            
            if stats['threats_found'] > 0:
                messagebox.showwarning(
                    "Сканирование завершено",
                    f"Найдено угроз: {stats['threats_found']}\nПроверено файлов: {stats['scanned_files']}"
                )
            else:
                messagebox.showinfo(
                    "Сканирование завершено",
                    f"Угроз не найдено.\nПроверено файлов: {stats['scanned_files']}"
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Ошибка при завершении сканирования: {e}")
    
    def stop_scan(self):
        """Остановить сканирование."""
        self.scan_in_progress = False
        self.status_label.config(text="Сканирование остановлено")
        self.scan_completed()
    
    def delete_selected(self):
        """Удалить выбранные файлы."""
        selected = self.results_tree.selection()
        if not selected:
            messagebox.showwarning("Предупреждение", "Выберите файлы для удаления")
            return
        
        if not messagebox.askyesno("Подтверждение", "Вы уверены, что хотите удалить выбранные файлы?"):
            return
        
        deleted_count = 0
        failed_count = 0
        items_to_remove = []
        
        for item_id in selected:
            try:
                values = self.results_tree.item(item_id, 'values')
                file_path = values[0] if values else ""
                
                if not file_path:
                    items_to_remove.append(item_id)
                    continue
                
                # Проверить, не в карантине ли файл
                if len(values) > 2 and values[2] == "В карантине":
                    items_to_remove.append(item_id)
                    continue
                
                if os.path.exists(file_path):
                    os.remove(file_path)
                    items_to_remove.append(item_id)
                    deleted_count += 1
                else:
                    items_to_remove.append(item_id)
            except Exception as e:
                failed_count += 1
                messagebox.showerror("Ошибка", f"Не удалось удалить файл: {e}")
        
        # Удалить элементы из таблицы
        for item_id in items_to_remove:
            try:
                self.results_tree.delete(item_id)
            except:
                pass
        
        if deleted_count > 0:
            messagebox.showinfo("Успех", f"Удалено файлов: {deleted_count}")
            if failed_count > 0:
                messagebox.showwarning("Предупреждение", f"Не удалось удалить: {failed_count} файлов")
            self.refresh_results()
        elif failed_count > 0:
            messagebox.showerror("Ошибка", f"Не удалось удалить файлы")
    
    def quarantine_selected(self):
        """Переместить выбранные файлы в карантин."""
        selected = self.results_tree.selection()
        if not selected:
            messagebox.showwarning("Предупреждение", "Выберите файлы для карантина")
            return
        
        quarantined_count = 0
        failed_count = 0
        
        for item_id in selected:
            try:
                values = self.results_tree.item(item_id, 'values')
                file_path = values[0] if values else ""
                
                if not file_path:
                    continue
                
                # Проверить, не в карантине ли уже
                if len(values) > 2 and values[2] == "В карантине":
                    continue
                
                # Найти информацию об угрозе
                threat_info = None
                for threat in self.found_threats:
                    if threat.get('file_path') == file_path:
                        threat_info = threat
                        break
                
                if os.path.exists(file_path):
                    signature = threat_info.get('signature', {}) if threat_info and threat_info.get('signature') else {}
                    result = self.quarantine.quarantine_file(file_path, signature)
                    if result:
                        self.results_tree.item(item_id, values=(file_path, values[1] if len(values) > 1 else "", "В карантине"))
                        quarantined_count += 1
                    else:
                        failed_count += 1
                else:
                    failed_count += 1
            except Exception as e:
                failed_count += 1
                messagebox.showerror("Ошибка", f"Ошибка при отправке в карантин: {e}")
        
        if quarantined_count > 0:
            messagebox.showinfo("Успех", f"Файлов отправлено в карантин: {quarantined_count}")
            if failed_count > 0:
                messagebox.showwarning("Предупреждение", f"Не удалось отправить в карантин: {failed_count} файлов")
            self.refresh_results()
        elif failed_count > 0:
            messagebox.showerror("Ошибка", f"Не удалось отправить файлы в карантин")
    
    def open_file_location(self):
        """Открыть папку с выбранным файлом."""
        selected = self.results_tree.selection()
        if not selected:
            return
        
        try:
            item_id = selected[0]
            values = self.results_tree.item(item_id, 'values')
            file_path = values[0] if values else ""
            
            if not file_path:
                return
            
            # Если файл в карантине, открыть карантин
            if len(values) > 2 and values[2] == "В карантине":
                import subprocess
                import platform
                quarantine_dir = self.quarantine.quarantine_dir
                if os.path.exists(quarantine_dir):
                    if platform.system() == "Darwin":
                        subprocess.Popen(["open", quarantine_dir])
                    elif platform.system() == "Windows":
                        os.startfile(quarantine_dir)
                    else:
                        subprocess.Popen(["xdg-open", quarantine_dir])
                return
            
            if os.path.exists(file_path):
                import subprocess
                import platform
                
                dir_path = os.path.dirname(file_path)
                if platform.system() == "Windows":
                    os.startfile(dir_path)
                elif platform.system() == "Darwin":
                    subprocess.Popen(["open", dir_path])
                else:
                    subprocess.Popen(["xdg-open", dir_path])
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть папку: {e}")
    
    def clear_results(self):
        """Очистить результаты сканирования."""
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.found_threats = []
        self.stats_label.config(text="Проверено файлов: 0 | Найдено угроз: 0")
    
    def refresh_results(self):
        """Обновить результаты сканирования."""
        # Удалить записи о файлах, которых больше нет
        items_to_remove = []
        for item_id in self.results_tree.get_children():
            try:
                values = self.results_tree.item(item_id, 'values')
                file_path = values[0] if values else ""
                
                # Если файл в карантине, не проверять его существование
                if len(values) > 2 and values[2] == "В карантине":
                    continue
                
                if file_path and not os.path.exists(file_path):
                    items_to_remove.append(item_id)
            except:
                pass
        
        for item_id in items_to_remove:
            try:
                self.results_tree.delete(item_id)
            except:
                pass
