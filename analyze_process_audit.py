#!/usr/bin/env python3
"""
Анализатор журнала процессов Windows
Фильтрует подозрительные события создания процессов по заданным критериям
"""

import pandas as pd
import sys
import os
from datetime import datetime


def main():
    # Проверяем аргументы командной строки
    if len(sys.argv) != 2:
        print("Использование: python analyze_process_audit.py <input_csv_file>")
        sys.exit(1)
    
    input_file = sys.argv[1]
    
    # Проверяем существование файла
    if not os.path.isfile(input_file):
        print(f"Ошибка: Файл '{input_file}' не найден")
        sys.exit(1)
    
    # Определяем путь для выходного файла (в той же папке, что и входной файл)
    input_dir = os.path.dirname(input_file)
    if not input_dir:  # Если путь относительный
        input_dir = os.getcwd()
    
    output_file = os.path.join(input_dir, 'suspicious_processes.csv')
    print(f"Входной файл: {input_file}")
    print(f"Выходной файл: {output_file}")
    
    try:
        # Загружаем CSV-файл
        print(f"Загрузка файла: {input_file}")
        df = pd.read_csv(input_file)
        print(f"Размер данных: {df.shape}")
        
        # Проверяем наличие обязательных колонок (обновленные имена)
        required_columns = ['_time', 'parent_name', 'name', 'cmdline']
        user_columns = ['user']
        
        print(f"Найденные колонки: {list(df.columns)}")
        
        # Проверяем наличие колонки с именем пользователя
        user_column = None
        for col in user_columns:
            if col in df.columns:
                user_column = col
                break
        
        if user_column is None:
            print("Ошибка: Не найдена колонка с именем пользователя (ожидаемые имена: user)")
            print(f"Найденные колонки: {list(df.columns)}")
            sys.exit(1)
        
        # Проверяем остальные обязательные колонки
        missing_columns = [col for col in required_columns if col not in df.columns]
        if missing_columns:
            print(f"Ошибка: В файле отсутствуют обязательные колонки: {missing_columns}")
            print(f"Найденные колонки: {list(df.columns)}")
            sys.exit(1)
        
        print(f"✓ Успешно загружено {len(df)} записей")
        print(f"✓ Колонка пользователя: '{user_column}'")
        
        # Работаем со всеми записями (так как EventID нет)
        process_events = df.copy()
        print("ℹ Колонка EventID не найдена, работаем со всеми записями")
        
        if len(process_events) == 0:
            print("❌ Нет событий для анализа")
            # Создаем пустой файл для consistency
            pd.DataFrame(columns=['Time', 'User', 'ParentProcessName', 'NewProcessName', 'CommandLine', 'SuspiciousReason']).to_csv(output_file, index=False)
            print(f"✓ Создан пустой файл результатов: {output_file}")
            return
        
        # Нормализуем время в ISO-формат
        print("⏰ Нормализация времени...")
        process_events['_time'] = pd.to_datetime(process_events['_time'], errors='coerce')
        
        # Проверяем, есть ли корректные даты после преобразования
        if process_events['_time'].isna().all():
            print("⚠ Предупреждение: Не удалось преобразовать временные метки. Используем оригинальные значения.")
            process_events['TimeCreated_ISO'] = process_events['_time'].astype(str)
        else:
            process_events['TimeCreated_ISO'] = process_events['_time'].dt.strftime('%Y-%m-%dT%H:%M:%S')
            print(f"✓ Время нормализовано. Пример: {process_events['TimeCreated_ISO'].iloc[0]}")
        
        # Заполняем пропущенные значения
        print("🔧 Заполнение пропущенных значений...")
        process_events['parent_name'] = process_events['parent_name'].fillna('Unknown')
        process_events['name'] = process_events['name'].fillna('Unknown')
        process_events['cmdline'] = process_events['cmdline'].fillna('')
        process_events[user_column] = process_events[user_column].fillna('Unknown')
        
        # Приводим имена процессов к нижнему регистру для сравнения
        process_events['parent_name_lower'] = process_events['parent_name'].str.lower()
        process_events['name_lower'] = process_events['name'].str.lower()
        process_events['cmdline_lower'] = process_events['cmdline'].str.lower()
        
        # Создаем колонку для подозрительных причин
        process_events['SuspiciousReason'] = ''
        
        # КРИТЕРИЙ 1: Подозрительные родительские → дочерние процессы (расширенный список)
        print("🔍 Поиск подозрительных связей процессов...")
        
        # Расширяем списки подозрительных процессов
        suspicious_parents = [
            'explorer.exe', 'winword.exe', 'excel.exe', 'outlook.exe', 
            'powerpnt.exe', 'msaccess.exe', 'visio.exe', 'acrord32.exe',
            'chrome.exe', 'firefox.exe', 'iexplore.exe'
        ]
        
        suspicious_children = [
            'powershell.exe', 'pwsh.exe', 'cmd.exe', 'rundll32.exe', 
            'wscript.exe', 'cscript.exe', 'mshta.exe', 'regsvr32.exe',
            'schtasks.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe'
        ]
        
        parent_child_mask = (
            process_events['parent_name_lower'].isin([p.lower() for p in suspicious_parents]) & 
            process_events['name_lower'].isin([c.lower() for c in suspicious_children])
        )
        
        parent_child_count = parent_child_mask.sum()
        print(f"✓ Найдено {parent_child_count} подозрительных связей процессов")
        
        # Добавляем метки для подозрительных связей
        for idx in process_events[parent_child_mask].index:
            parent = process_events.loc[idx, 'parent_name']
            child = process_events.loc[idx, 'name']
            process_events.loc[idx, 'SuspiciousReason'] = f"SuspiciousParent: {parent}→{child}"
        
        # КРИТЕРИЙ 2: Признаки обфускации в командной строке
        print("🔍 Поиск признаков обфускации...")
        obfuscation_patterns = [
            '-enc', '-encodedcommand', 'iex', 'invoke-expression', 
            'frombase64string', ' -e ', ' -en', ' -enc',
            'downloadstring', 'downloadfile', 'webclient',
            'bitstransfer', 'start-bitstransfer', 'invoke-webrequest'
        ]
        
        obfuscation_count = 0
        for pattern in obfuscation_patterns:
            encoded_mask = process_events['cmdline_lower'].str.contains(pattern, na=False)
            pattern_count = encoded_mask.sum()
            if pattern_count > 0:
                print(f"✓ Найдено {pattern_count} событий с паттерном '{pattern}'")
                obfuscation_count += pattern_count
            for idx in process_events[encoded_mask].index:
                current_reason = process_events.loc[idx, 'SuspiciousReason']
                if current_reason:
                    process_events.loc[idx, 'SuspiciousReason'] = f"{current_reason}, Obfuscation: {pattern}"
                else:
                    process_events.loc[idx, 'SuspiciousReason'] = f"Obfuscation: {pattern}"
        
        # КРИТЕРИЙ 3: Длинная командная строка (>200 символов)
        print("🔍 Поиск длинных командных строк...")
        long_cmd_mask = process_events['cmdline'].str.len() > 200
        long_cmd_count = long_cmd_mask.sum()
        print(f"✓ Найдено {long_cmd_count} длинных командных строк (>200 символов)")
        
        for idx in process_events[long_cmd_mask].index:
            current_reason = process_events.loc[idx, 'SuspiciousReason']
            cmd_length = len(process_events.loc[idx, 'cmdline'])
            if current_reason:
                process_events.loc[idx, 'SuspiciousReason'] = f"{current_reason}, LongCommandLine: {cmd_length} chars"
            else:
                process_events.loc[idx, 'SuspiciousReason'] = f"LongCommandLine: {cmd_length} chars"
        
        # КРИТЕРИЙ 4: Подозрительные аргументы командной строки
        print("🔍 Поиск подозрительных аргументов...")
        suspicious_args = [
            'bypass', 'hidden', 'windowstyle hidden', 'noprofile',
            'executionpolicy bypass', 'noninteractive', 'encodedcommand'
        ]
        
        suspicious_args_count = 0
        for arg in suspicious_args:
            arg_mask = process_events['cmdline_lower'].str.contains(arg, na=False)
            arg_count = arg_mask.sum()
            if arg_count > 0:
                print(f"✓ Найдено {arg_count} событий с аргументом '{arg}'")
                suspicious_args_count += arg_count
            for idx in process_events[arg_mask].index:
                current_reason = process_events.loc[idx, 'SuspiciousReason']
                if current_reason:
                    process_events.loc[idx, 'SuspiciousReason'] = f"{current_reason}, SuspiciousArg: {arg}"
                else:
                    process_events.loc[idx, 'SuspiciousReason'] = f"SuspiciousArg: {arg}"
        
        # Фильтруем только подозрительные события
        suspicious_mask = (
            parent_child_mask | 
            process_events['cmdline_lower'].str.contains('|'.join(obfuscation_patterns), na=False) |
            long_cmd_mask |
            process_events['cmdline_lower'].str.contains('|'.join(suspicious_args), na=False)
        )
        
        suspicious_processes = process_events[suspicious_mask].copy()
        
        print(f"🎯 Найдено {len(suspicious_processes)} подозрительных событий")
        
        if len(suspicious_processes) > 0:
            # Создаем финальную таблицу с нужными колонками
            result_df = pd.DataFrame({
                'Time': suspicious_processes['TimeCreated_ISO'],
                'User': suspicious_processes[user_column],
                'ParentProcessName': suspicious_processes['parent_name'],
                'NewProcessName': suspicious_processes['name'],
                'CommandLine': suspicious_processes['cmdline'].str[:150] + '...',  # Обрезаем до 150 символов
                'SuspiciousReason': suspicious_processes['SuspiciousReason']
            })
            
            # Сохраняем результат
            print(f"💾 Сохранение результатов в {output_file}...")
            result_df.to_csv(output_file, index=False, encoding='utf-8')
            print(f"✅ Результат сохранен в файл: {output_file}")
            
            # Выводим краткую статистику
            print("\n📊 Статистика подозрительных событий:")
            print(f"- Подозрительные связи процессов: {parent_child_count}")
            print(f"- С признаками обфускации: {obfuscation_count}")
            print(f"- С длинной командной строкой: {long_cmd_count}")
            print(f"- С подозрительными аргументами: {suspicious_args_count}")
            
            # Показываем несколько примеров
            print("\n📋 Первые 10 подозрительных событий:")
            print(result_df.head(10).to_string(index=False))
            
            # Сохраняем также полную версию для детального анализа
            full_output_file = os.path.join(input_dir, 'suspicious_processes_detailed.csv')
            result_df_full = pd.DataFrame({
                'Time': suspicious_processes['TimeCreated_ISO'],
                'User': suspicious_processes[user_column],
                'ParentProcessName': suspicious_processes['parent_name'],
                'NewProcessName': suspicious_processes['name'],
                'CommandLine': suspicious_processes['cmdline'],  # Полная командная строка
                'SuspiciousReason': suspicious_processes['SuspiciousReason']
            })
            result_df_full.to_csv(full_output_file, index=False, encoding='utf-8')
            print(f"✅ Полная версия сохранена в: {full_output_file}")
            
        else:
            print("✅ Подозрительные события не обнаружены")
            # Создаем пустой файл для consistency
            pd.DataFrame(columns=['Time', 'User', 'ParentProcessName', 'NewProcessName', 'CommandLine', 'SuspiciousReason']).to_csv(output_file, index=False)
            print(f"✓ Создан пустой файл результатов: {output_file}")
            
        print(f"\n🎉 Анализ завершен!")
            
    except Exception as e:
        print(f"❌ Произошла ошибка при обработке файла: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()