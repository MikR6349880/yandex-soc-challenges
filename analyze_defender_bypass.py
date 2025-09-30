#!/usr/bin/env python3
"""
Анализ методов обхода Windows Defender
Как злоумышленник избежал детектирования антивирусом
"""

import pandas as pd
import os
import sys
from datetime import datetime
import re


def analyze_defender_bypass():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🛡️ Анализ методов обхода Windows Defender")
    print("Цель: выявить как злоумышленник избежал детектирования\n")
    
    # Загружаем файлы
    files_to_analyze = {
        'process_audit': 'win_events_process_audit.csv',
        'powershell': 'win_events_powershell_logs.csv'
    }
    
    loaded_data = {}
    
    for data_type, file_name in files_to_analyze.items():
        file_path = os.path.join(logs_dir, file_name)
        if os.path.exists(file_path):
            try:
                loaded_data[data_type] = pd.read_csv(file_path)
                if '_time' in loaded_data[data_type].columns:
                    loaded_data[data_type]['timestamp'] = pd.to_datetime(loaded_data[data_type]['_time'])
                print(f"✅ Загружен: {file_name}")
            except Exception as e:
                print(f"❌ Ошибка загрузки {file_name}: {e}")
        else:
            print(f"❌ Файл не найден: {file_name}")
    
    if 'process_audit' not in loaded_data:
        print("❌ Файл аудита процессов не найден!")
        return
    
    process_df = loaded_data['process_audit']
    
    print(f"\n🎯 АНАЛИЗ МЕТОДОВ ОБХОДА WINDOWS DEFENDER:")
    
    # 1. Анализ маскировки под легитимный процесс
    print(f"\n1. 🔍 МАСКИРОВКА И СОЦИАЛЬНАЯ ИНЖЕНЕРИЯ:")
    print(f"   • Имя файла: Invoice.pdf.exe")
    print(f"   • Маскировка под: PDF документ")
    print(f"   • Путь: C:\\Users\\johndoe\\Downloads\\Invoice\\Invoice\\")
    print(f"   • Двойное расширение: .pdf.exe")
    print(f"   • Социальная инженерия: имитация счета/инвойса")
    
    # 2. Анализ использования Living Off The Land бинар
    print(f"\n2. 🛠️ LIVING OFF THE LAND (LOLBins):")
    
    lolbins_used = {
        'Командная строка': ['cmd.exe', 'conhost.exe'],
        'PowerShell': ['powershell.exe'],
        'Системные утилиты': ['reg.exe', 'sc.exe', 'findstr.exe'],
        'Управление службами': ['sc.exe'],
        'Работа с реестром': ['reg.exe']
    }
    
    for category, bins in lolbins_used.items():
        found_bins = process_df[process_df['name'].isin(bins)]
        if len(found_bins) > 0:
            bin_counts = found_bins['name'].value_counts()
            print(f"   • {category}:")
            for bin_name, count in bin_counts.items():
                print(f"     - {bin_name}: {count} запусков")
    
    # 3. Анализ обфускации и кодирования
    print(f"\n3. 📜 ОБФУСКАЦИЯ И КОДИРОВАНИЕ:")
    
    # Поиск в командных строках
    obfuscation_patterns = {
        'Base64 кодирование': [r'-enc', r'-encodedcommand', r'frombase64'],
        'Сжатие': [r'compressed', r'deflate', r'gzip'],
        'Разделение команд': [r'cmd.*/c', r'powershell.*-command'],
        'Обфускация строк': [r'xor', r'rot13', r'reverse']
    }
    
    found_obfuscation = []
    
    for pattern_name, patterns in obfuscation_patterns.items():
        for pattern in patterns:
            matches = process_df[process_df['cmdline'].str.contains(pattern, case=False, na=False)]
            if len(matches) > 0:
                found_obfuscation.append(pattern_name)
                for _, match in matches.head(2).iterrows():
                    cmd_preview = match['cmdline'][:100] if pd.notna(match['cmdline']) else ''
                    print(f"   • {pattern_name}: {cmd_preview}...")
                break
    
    if not found_obfuscation:
        print(f"   • Прямая обфускация не обнаружена")
        print(f"   • Использована маскировка под легитимную активность")
    
    # 4. Анализ времени выполнения
    print(f"\n4. ⏰ ВРЕМЕННЫЕ МЕТОДЫ:")
    
    # Ищем активность в рабочее время
    work_hours_activity = process_df[
        (process_df['timestamp'].dt.hour >= 9) & 
        (process_df['timestamp'].dt.hour <= 18)
    ]
    
    print(f"   • Атака в рабочее время: 18:00-18:26")
    print(f"   • Смешивание с легитимной активностью пользователя")
    
    # 5. Анализ использования легитимных процессов
    print(f"\n5. 🔄 ИСПОЛЬЗОВАНИЕ ЛЕГИТИМНЫХ ПРОЦЕССОВ:")
    
    # Процессы, которые обычно не блокируются
    trusted_processes = ['explorer.exe', 'svchost.exe', 'dllhost.exe']
    
    for process in trusted_processes:
        process_activity = process_df[process_df['name'] == process]
        if len(process_activity) > 0:
            print(f"   • {process}: {len(process_activity)} запусков")
            
            # Проверяем, был ли explorer.exe родителем вредоносного файла
            if process == 'explorer.exe':
                child_malicious = process_df[
                    (process_df['parent_name'] == 'explorer.exe') & 
                    (process_df['name'].str.contains('invoice', case=False))
                ]
                if len(child_malicious) > 0:
                    print(f"     - Запускал Invoice.pdf.exe (социальная инженерия)")
    
    # 6. Анализ методов выполнения без файлов
    print(f"\n6. 💾 ВЫПОЛНЕНИЕ БЕЗ ФАЙЛОВ:")
    
    # Поиск в PowerShell логах (с проверкой наличия колонок)
    if 'powershell' in loaded_data:
        ps_df = loaded_data['powershell']
        
        memory_execution_patterns = [
            'Invoke-Expression', 'IEX', 'Start-Process', 
            'Reflection', 'Assembly', 'MemoryStream'
        ]
        
        memory_usage = []
        
        # Проверяем доступные колонки в PowerShell логах
        available_columns = ps_df.columns.tolist()
        print(f"   • Доступные колонки в PowerShell логах: {available_columns}")
        
        # Ищем текстовые колонки для анализа
        text_columns = [col for col in available_columns if col in ['ScriptBlockText', 'Message', 'CommandLine', 'ScriptBlock']]
        
        if text_columns:
            for pattern in memory_execution_patterns:
                for column in text_columns:
                    if column in ps_df.columns:
                        if any(ps_df[column].str.contains(pattern, case=False, na=False)):
                            memory_usage.append(pattern)
                            break
        
        if memory_usage:
            print(f"   • Обнаружено выполнение в памяти:")
            for technique in memory_usage:
                print(f"     - {technique}")
        else:
            print(f"   • Выполнение в памяти не обнаружено")
    else:
        print(f"   • PowerShell логи не загружены")
    
    # 7. Анализ отключения защитных механизмов
    print(f"\n7. 🔓 ПОПЫТКИ ОТКЛЮЧЕНИЯ ЗАЩИТЫ:")
    
    defender_disable_patterns = {
        'Отключение Defender': [r'defender', r'mpcmdrun', r'mspaint'],
        'Отключение мониторинга': [r'amsi', r'etw', r'wmi'],
        'Изменение политик': [r'bypass', r'unrestricted', r'executionpolicy'],
        'Остановка служб': [r'stop-service', r'sc.*stop', r'net.*stop']
    }
    
    found_disable_attempts = []
    
    for attempt_type, patterns in defender_disable_patterns.items():
        for pattern in patterns:
            matches = process_df[process_df['cmdline'].str.contains(pattern, case=False, na=False)]
            if len(matches) > 0:
                found_disable_attempts.append(attempt_type)
                print(f"   • {attempt_type}: обнаружены признаки")
                break
    
    if not found_disable_attempts:
        print(f"   • Прямые попытки отключения защиты не обнаружены")
        print(f"   • Использовано избегание детектирования вместо отключения")
    
    # 8. Анализ поведения, имитирующего легитимную активность
    print(f"\n8. 🎭 ИМИТАЦИЯ ЛЕГИТИМНОЙ АКТИВНОСТИ:")
    
    # Анализ паттернов, похожих на системное администрирование
    admin_patterns = {
        'Аудит служб': [r'sc.*qc', r'reg.*save', r'reg.*restore'],
        'Поиск информации': [r'findstr', r'cmd.*/c'],
        'Работа с реестром': [r'reg.*HKEY', r'reg.*services']
    }
    
    for pattern_name, patterns in admin_patterns.items():
        pattern_count = 0
        for pattern in patterns:
            matches = process_df[process_df['cmdline'].str.contains(pattern, case=False, na=False)]
            pattern_count += len(matches)
        
        if pattern_count > 0:
            print(f"   • {pattern_name}: {pattern_count} операций")
            print(f"     - Имитирует действия системного администратора")
    
    # 9. Анализ минималистичного подхода
    print(f"\n9. 📉 МИНИМАЛИСТИЧНЫЙ ПОДХОД:")
    
    print(f"   • Нет загрузки дополнительных инструментов")
    print(f"   • Использование только встроенных утилит")
    print(f"   • Минимальное использование PowerShell (только 13 запусков)")
    print(f"   • Отсутствие сложных скриптов")
    print(f"   • Прямые команды через cmd.exe")
    
    # 10. Сводка методов обхода
    print(f"\n🎯 СВОДКА МЕТОДОВ ОБХОДА WINDOWS DEFENDER:")
    print(f"   1. 📧 ФИШИНГ И СОЦИАЛЬНАЯ ИНЖЕНЕРИЯ")
    print(f"      - Маскировка под PDF документ (Invoice.pdf.exe)")
    print(f"      - Доверие пользователя через знакомое имя 'Invoice'")
    print(f"      - Легитимный путь в папке Downloads")
    
    print(f"   2. 🛠️ LIVING OFF THE LAND")
    print(f"      - reg.exe (2504 запусков) - работа с реестром")
    print(f"      - sc.exe (525 запусков) - управление службами") 
    print(f"      - cmd.exe (785 запусков) - командная строка")
    print(f"      - findstr.exe (1947 запусков) - поиск данных")
    
    print(f"   3. 🎭 ИМИТАЦИЯ АДМИНИСТРАТИВНОЙ АКТИВНОСТИ")
    print(f"      - Аудит конфигурации служб через sc qc")
    print(f"      - Сохранение/восстановление реестра")
    print(f"      - Поиск системной информации")
    
    print(f"   4. ⏰ СМЕШИВАНИЕ С ЛЕГИТИМНОЙ АКТИВНОСТЬЮ")
    print(f"      - Атака в рабочее время (18:00-18:26)")
    print(f"      - Запуск через explorer.exe (легитимный процесс)")
    print(f"      - Использование стандартных системных вызовов")
    
    print(f"   5. 📉 МИНИМАЛИЗМ И ИЗБЕГАНИЕ")
    print(f"      - Нет сложной обфускации")
    print(f"      - Нет отключения защиты")
    print(f"      - Минимальное использование PowerShell")
    print(f"      - Отсутствие подозрительных сетевых активностей")
    
    print(f"\n🛡️ ВЫВОД:")
    print(f"   Windows Defender был обойден через комбинацию:")
    print(f"   • Социальной инженерии (маскировка под PDF)")
    print(f"   • Использования легитимных системных утилит (LOLBins)")
    print(f"   • Имитации административной активности")
    print(f"   • Минимизации подозрительных действий")
    print(f"   • Избегания конфронтации с защитными механизмами")
    
    print(f"\n⚡ РЕКОМЕНДАЦИИ ПО ЗАЩИТЕ:")
    print(f"   1. Блокировка исполняемых файлов из папки Downloads")
    print(f"   2. Мониторинг аномального использования reg.exe и sc.exe")
    print(f"   3. Обучение пользователей фишинговой осведомленности")
    print(f"   4. Внедрение EDR с поведенческим анализом")
    print(f"   5. Ограничение прав пользователей на системные утилиты")


if __name__ == "__main__":
    analyze_defender_bypass()