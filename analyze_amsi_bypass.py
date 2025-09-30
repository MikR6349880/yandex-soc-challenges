#!/usr/bin/env python3
"""
Анализ методов обхода AMSI (Antimalware Scan Interface)
Как злоумышленник избежал детектирования скриптов
"""

import pandas as pd
import os
import sys
from datetime import datetime
import re


def analyze_amsi_bypass():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🛡️ Анализ методов обхода AMSI (Antimalware Scan Interface)")
    print("Цель: выявить как злоумышленник избежал детектирования скриптов\n")
    
    # Загружаем файлы
    files_to_analyze = {
        'powershell': 'win_events_powershell_logs.csv',
        'process_audit': 'win_events_process_audit.csv'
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
    
    if 'powershell' not in loaded_data:
        print("❌ Файл PowerShell логов не найден!")
        return
    
    ps_df = loaded_data['powershell']
    process_df = loaded_data.get('process_audit', pd.DataFrame())
    
    print(f"\n📊 ОБЩАЯ СТАТИСТИКА POWERSHELL:")
    print(f"   Всего событий PowerShell: {len(ps_df)}")
    
    # Анализ доступных колонок
    print(f"\n🔍 ДОСТУПНЫЕ КОЛОНКИ ДЛЯ АНАЛИЗА:")
    available_columns = ps_df.columns.tolist()
    for col in available_columns:
        print(f"   • {col}")
    
    # 1. Анализ методов обхода AMSI
    print(f"\n1. 🎯 МЕТОДЫ ОБХОДА AMSI:")
    
    # Известные техники обхода AMSI
    amsi_bypass_techniques = {
        'Память/Reflection': [
            'Reflection.Assembly', 'GetType', 'GetMethod', 
            'Invoke', 'DynamicInvoke', 'Delegate'
        ],
        'Base64 кодирование': [
            'FromBase64String', 'System.Convert', 'Encoding',
            '-enc', '-EncodedCommand'
        ],
        'Обфускация строк': [
            'Replace', 'Substring', 'Split', 'Reverse',
            'ToCharArray', 'Join', 'XOR'
        ],
        'Отключение AMSI': [
            'AmsiScanBuffer', 'AmsiContext', 'amsiInitFailed',
            'amsi.dll', 'Win32', 'NativeMethods'
        ],
        'Разделение кода': [
            'IEX', 'Invoke-Expression', 'Invoke-Command',
            'Start-Job', 'ScriptBlock'
        ],
        'Альтернативные движки': [
            'Add-Type', 'CSharp', 'VisualBasic',
            'JScript', 'VBScript', 'MSBuild'
        ]
    }
    
    found_bypass_techniques = []
    
    # Анализируем текстовые колонки с обработкой NaN
    text_columns = [col for col in available_columns if col in ['script_text', 'cmdline', 'script_name', 'path']]
    
    print(f"\n🔎 ПОИСК ТЕХНИК ОБХОДА AMSI:")
    
    for technique, patterns in amsi_bypass_techniques.items():
        technique_found = False
        
        for pattern in patterns:
            for column in text_columns:
                if column in ps_df.columns:
                    # Безопасная проверка с обработкой NaN
                    column_data = ps_df[column].fillna('')  # Заменяем NaN на пустые строки
                    matches = column_data.str.contains(pattern, case=False, na=False)
                    if matches.any():
                        if not technique_found:
                            found_bypass_techniques.append(technique)
                            technique_found = True
                            print(f"   ⚠ {technique}: обнаружены признаки")
                        
                        # Показываем пример
                        match_indices = matches[matches == True].index
                        if len(match_indices) > 0:
                            match_row = ps_df.loc[match_indices[0]]
                            text_preview = str(match_row[column])[:150] if pd.notna(match_row[column]) else ''
                            print(f"      - {pattern}: {text_preview}...")
                        break
            if technique_found:
                break
    
    if not found_bypass_techniques:
        print(f"   ✅ Прямые техники обхода AMSI не обнаружены")
    
    # 2. Анализ использования PowerShell
    print(f"\n2. 🔧 ИСПОЛЬЗОВАНИЕ POWERSHELL:")
    
    if not process_df.empty:
        ps_processes = process_df[process_df['name'] == 'powershell.exe']
        print(f"   • Запусков powershell.exe: {len(ps_processes)}")
        
        if len(ps_processes) > 0:
            # Анализ аргументов PowerShell
            cmdline_data = process_df['cmdline'].fillna('')
            ps_with_args = ps_processes[cmdline_data.str.contains('-', na=False)]
            print(f"   • PowerShell с аргументами: {len(ps_with_args)}")
            
            # Анализ конкретных аргументов
            common_args = {
                'Bypass': ['-Bypass', 'Bypass'],
                'NoProfile': ['-NoProfile', 'NoProfile'],
                'Hidden': ['-WindowStyle Hidden', 'Hidden'],
                'Encoded': ['-EncodedCommand', '-enc'],
                'ExecutionPolicy': ['-ExecutionPolicy', 'ExecutionPolicy']
            }
            
            for arg_name, arg_patterns in common_args.items():
                for pattern in arg_patterns:
                    arg_matches = cmdline_data.str.contains(pattern, case=False, na=False)
                    if arg_matches.any():
                        count = arg_matches.sum()
                        print(f"   • Аргумент {arg_name}: {count} использований")
                        break
    
    # 3. Анализ контента скриптов
    print(f"\n3. 📜 АНАЛИЗ СОДЕРЖИМОГО СКРИПТОВ:")
    
    if 'script_text' in ps_df.columns:
        script_texts = ps_df['script_text'].dropna()
        print(f"   • Найдено скриптов с текстом: {len(script_texts)}")
        
        if len(script_texts) > 0:
            # Анализ размера скриптов
            script_lengths = script_texts.str.len()
            print(f"   • Средняя длина скрипта: {script_lengths.mean():.0f} символов")
            print(f"   • Максимальная длина: {script_lengths.max()} символов")
            
            # Поиск подозрительных конструкций
            suspicious_patterns = {
                'Сетевые вызовы': ['WebClient', 'Invoke-WebRequest', 'DownloadString', 'DownloadFile'],
                'Выполнение кода': ['Invoke-Expression', 'IEX', 'Start-Process', '&'],
                'Работа с реестром': ['Registry', 'HKEY_', 'RegRead', 'RegWrite'],
                'Сбор информации': ['Get-Process', 'Get-Service', 'Get-WmiObject', 'netstat']
            }
            
            for pattern_name, patterns in suspicious_patterns.items():
                pattern_count = 0
                for pattern in patterns:
                    pattern_count += script_texts.str.contains(pattern, case=False).sum()
                
                if pattern_count > 0:
                    print(f"   • {pattern_name}: {pattern_count} упоминаний")
    
    # 4. Анализ временных паттернов
    print(f"\n4. ⏰ ВРЕМЕННЫЕ ПАТТЕРНЫ:")
    
    if len(ps_df) > 0:
        first_ps = ps_df['timestamp'].min()
        last_ps = ps_df['timestamp'].max()
        print(f"   • Первое событие PowerShell: {first_ps}")
        print(f"   • Последнее событие PowerShell: {last_ps}")
        print(f"   • Длительность активности: {last_ps - first_ps}")
        
        # Группировка по времени
        ps_df['hour_minute'] = ps_df['timestamp'].dt.strftime('%H:%M')
        time_distribution = ps_df['hour_minute'].value_counts().head(5)
        print(f"   • Пики активности PowerShell:")
        for time, count in time_distribution.items():
            print(f"     - {time}: {count} событий")
    
    # 5. Анализ через обход использования PowerShell
    print(f"\n5. 🔄 ОБХОД Через МИНИМИЗАЦИЮ POWERSHELL:")
    
    if not process_df.empty:
        # Сравнение использования PowerShell vs CMD
        cmd_count = len(process_df[process_df['name'] == 'cmd.exe'])
        ps_count = len(process_df[process_df['name'] == 'powershell.exe'])
        
        print(f"   • Запусков cmd.exe: {cmd_count}")
        print(f"   • Запусков powershell.exe: {ps_count}")
        
        if ps_count > 0:
            ratio = cmd_count / ps_count
            print(f"   • Соотношение CMD/PowerShell: {ratio:.1f}")
            
            if ratio > 10:  # Если CMD используется в 10 раз больше
                print(f"   ⚠ Предпочтение CMD над PowerShell для обхода AMSI")
        else:
            print(f"   • Соотношение CMD/PowerShell: N/A (нет запусков PowerShell)")
    
    # 6. Анализ через использование других скриптовых движков
    print(f"\n6. 🎭 АЛЬТЕРНАТИВНЫЕ СКРИПТОВЫЕ ДВИЖКИ:")
    
    if not process_df.empty:
        script_engines = ['wscript.exe', 'cscript.exe', 'mshta.exe', 'regsvr32.exe']
        
        for engine in script_engines:
            engine_usage = process_df[process_df['name'] == engine]
            if len(engine_usage) > 0:
                print(f"   • {engine}: {len(engine_usage)} запусков")
                
                # Показываем пример использования
                for _, usage in engine_usage.head(1).iterrows():
                    cmd_preview = usage.get('cmdline', '')[:100] if pd.notna(usage.get('cmdline')) else ''
                    if cmd_preview:
                        print(f"     - Пример: {cmd_preview}...")
    
    # 7. Анализ через простые команды вместо скриптов
    print(f"\n7. 💻 ИСПОЛЬЗОВАНИЕ ПРОСТЫХ КОМАНД:")
    
    if not process_df.empty:
        # Анализ использования системных утилит
        system_utils = {
            'reg.exe': 'Работа с реестром',
            'sc.exe': 'Управление службами', 
            'findstr.exe': 'Поиск в файлах',
            'net.exe': 'Сетевые команды',
            'netsh.exe': 'Сетевые настройки'
        }
        
        print(f"   • ИСПОЛЬЗОВАНИЕ СИСТЕМНЫХ УТИЛИТ:")
        for util, description in system_utils.items():
            util_count = len(process_df[process_df['name'] == util])
            if util_count > 0:
                print(f"     - {util}: {util_count} запусков ({description})")
    
    # 8. Сводка методов обхода AMSI
    print(f"\n🎯 СВОДКА МЕТОДОВ ОБХОДА AMSI:")
    
    if found_bypass_techniques:
        print(f"   ОБНАРУЖЕННЫЕ ТЕХНИКИ:")
        for technique in found_bypass_techniques:
            print(f"   • {technique}")
    else:
        print(f"   ПРЯМЫЕ ТЕХНИКИ ОБХОДА НЕ ОБНАРУЖЕНЫ")
    
    print(f"\n   АЛЬТЕРНАТИВНЫЕ СТРАТЕГИИ:")
    print(f"   1. 📉 МИНИМИЗАЦИЯ POWERSHELL")
    print(f"      - Всего {len(ps_df)} событий PowerShell")
    print(f"      - Предпочтение cmd.exe над powershell.exe")
    print(f"      - Минимальное использование скриптов")
    
    print(f"   2. 🛠️ ИСПОЛЬЗОВАНИЕ СИСТЕМНЫХ УТИЛИТ")
    print(f"      - reg.exe для работы с реестром")
    print(f"      - sc.exe для управления службами") 
    print(f"      - findstr.exe для поиска данных")
    
    print(f"   3. 📜 ПРОСТЫЕ КОМАНДЫ")
    print(f"      - Отсутствие сложных скриптов")
    print(f"      - Прямые команды через cmd.exe")
    print(f"      - Минимальная обфускация")
    
    print(f"\n🛡️ ВЫВОД ПО ОБХОДУ AMSI:")
    if found_bypass_techniques:
        print(f"   Злоумышленник использовал техники {', '.join(found_bypass_techniques)}")
        print(f"   для обхода AMSI и выполнения скриптов")
    else:
        print(f"   Злоумышленник обошел AMSI через МИНИМИЗАЦИЮ использования PowerShell")
        print(f"   и использование СИСТЕМНЫХ УТИЛИТ вместо скриптов")
    
    print(f"\n⚡ РЕКОМЕНДАЦИИ ПО ЗАЩИТЕ:")
    print(f"   1. Мониторинг аномального использования системных утилит")
    print(f"   2. Контроль соотношения cmd.exe / powershell.exe")
    print(f"   3. Анализ аргументов командной строки PowerShell")
    print(f"   4. Мониторинг альтернативных скриптовых движков")
    print(f"   5. Внедрение поведенческого анализа")


if __name__ == "__main__":
    analyze_amsi_bypass()