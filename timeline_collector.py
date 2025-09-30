#!/usr/bin/env python3
"""
Сборщик таймлайна из ключевых логов для анализа временной последовательности событий
Анализ разрывов во времени и поиск признаков удаления строк
"""

import pandas as pd
import os
import sys
from datetime import datetime, timedelta
import numpy as np


def collect_timeline():
    # Определяем путь к папке с логами
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    # Проверяем существование папки
    if not os.path.exists(logs_dir):
        print(f"❌ Папка с логами не найдена: {logs_dir}")
        sys.exit(1)
    
    print(f"📁 Рабочая папка: {logs_dir}")
    
    # Только указанные файлы
    target_files = [
        'network_extra_process_connections.csv',
        'processes_running_processes.csv', 
        'win_events_powershell_logs.csv',
        'win_events_process_audit.csv'
    ]
    
    # Проверяем наличие файлов
    available_files = []
    for file_name in target_files:
        file_path = os.path.join(logs_dir, file_name)
        if os.path.exists(file_path):
            available_files.append(file_path)
            print(f"✅ Найден: {file_name}")
        else:
            print(f"❌ Отсутствует: {file_name}")
    
    if not available_files:
        print("❌ Не найдено ни одного целевого файла")
        sys.exit(1)
    
    # Создаем список для хранения всех событий
    all_events = []
    
    # Терминальные процессы для поиска
    terminal_processes = [
        'cmd.exe', 'powershell.exe', 'pwsh.exe', 'bash.exe',
        'wsl.exe', 'conhost.exe', 'WindowsTerminal.exe',
        'mshta.exe', 'regsvr32.exe', 'wscript.exe', 'cscript.exe'
    ]
    
    print("\n🔍 Анализ файлов и поиск разрывов...")
    
    # Собираем статистику по каждому файлу
    file_stats = {}
    
    for file_path in available_files:
        file_name = os.path.basename(file_path)
        print(f"\n📊 Анализ файла: {file_name}")
        
        try:
            # Загружаем CSV файл
            df = pd.read_csv(file_path)
            print(f"   Загружено записей: {len(df)}")
            
            # Определяем временную колонку
            time_column = None
            possible_time_columns = ['_time', 'TimeCreated', 'timestamp', 'time', 'DateTime']
            
            for col in possible_time_columns:
                if col in df.columns:
                    time_column = col
                    break
            
            if not time_column:
                print(f"   ⚠ В файле {file_name} не найдена временная колонка")
                continue
            
            print(f"   ⏰ Временная колонка: {time_column}")
            
            # Анализ временных разрывов
            time_gaps = analyze_time_gaps(df, time_column, file_name)
            file_stats[file_name] = time_gaps
            
            # Обрабатываем события в зависимости от типа файла
            if file_name == 'win_events_process_audit.csv':
                events = process_process_audit(df, time_column, file_name, terminal_processes)
                all_events.extend(events)
                
            elif file_name == 'win_events_powershell_logs.csv':
                events = process_powershell_logs(df, time_column, file_name)
                all_events.extend(events)
                
            elif file_name == 'processes_running_processes.csv':
                events = process_running_processes(df, time_column, file_name, terminal_processes)
                all_events.extend(events)
                
            elif file_name == 'network_extra_process_connections.csv':
                events = process_network_connections(df, time_column, file_name, terminal_processes)
                all_events.extend(events)
                
        except Exception as e:
            print(f"   ❌ Ошибка при обработке файла {file_name}: {e}")
            continue
    
    # Анализ разрывов между файлами
    print(f"\n🔍 АНАЛИЗ РАЗРЫВОВ ВО ВРЕМЕНИ:")
    analyze_cross_file_gaps(file_stats)
    
    # Создаем DataFrame из всех событий
    if not all_events:
        print("\n❌ Не найдено событий для анализа")
        return None, None
    
    timeline_df = pd.DataFrame(all_events)
    
    # Сортируем по времени
    timeline_df['timestamp'] = pd.to_datetime(timeline_df['Time'], errors='coerce')
    timeline_df = timeline_df.dropna(subset=['timestamp'])
    timeline_df = timeline_df.sort_values('timestamp')
    
    print(f"\n🎯 Всего собрано событий: {len(timeline_df)}")
    
    # Сохраняем полный таймлайн
    output_file = os.path.join(logs_dir, 'key_files_timeline.csv')
    timeline_df.to_csv(output_file, index=False)
    print(f"💾 Таймлайн сохранен в: {output_file}")
    
    # Фильтруем события терминалов
    terminal_events = timeline_df[
        timeline_df['EventType'].str.contains('terminal|powershell|cmd', case=False, na=False) |
        timeline_df['Description'].str.contains('|'.join(terminal_processes), case=False, na=False)
    ]
    
    print(f"\n🔍 События терминалов/командной строки: {len(terminal_events)}")
    
    if len(terminal_events) > 0:
        # Сохраняем таймлайн терминалов
        terminal_output = os.path.join(logs_dir, 'terminal_events_timeline.csv')
        terminal_events.to_csv(terminal_output, index=False)
        print(f"💾 Таймлайн терминалов сохранен в: {terminal_output}")
        
        # Анализ первых терминальных событий
        print(f"\n⏰ ПЕРВЫЕ ТЕРМИНАЛЬНЫЕ СОБЫТИЯ:")
        first_terminals = terminal_events.head(5)
        for idx, event in first_terminals.iterrows():
            print(f"   {event['Time']} - {event['SourceFile']}")
            print(f"      {event['EventType']}: {event['Description'][:100]}...")
    
    # Анализ временных кластеров
    analyze_time_clusters(timeline_df, terminal_events)
    
    return timeline_df, terminal_events


def analyze_time_gaps(df, time_column, file_name):
    """Анализ временных разрывов в файле"""
    print(f"   🔎 Анализ временных разрывов...")
    
    # Конвертируем время
    df_sorted = df.copy()
    df_sorted['datetime'] = pd.to_datetime(df_sorted[time_column], errors='coerce')
    df_sorted = df_sorted.dropna(subset=['datetime'])
    df_sorted = df_sorted.sort_values('datetime')
    
    if len(df_sorted) < 2:
        return {
            'file': file_name,
            'total_records': len(df_sorted),
            'time_range': None,
            'gaps': [],
            'suspicious_gaps': []
        }
    
    # Вычисляем разницы между последовательными событиями
    df_sorted['time_diff'] = df_sorted['datetime'].diff()
    
    # Статистика по файлу
    time_range = df_sorted['datetime'].max() - df_sorted['datetime'].min()
    avg_gap = df_sorted['time_diff'].mean()
    
    print(f"   📅 Временной диапазон: {time_range}")
    print(f"   ⏱ Средний интервал: {avg_gap}")
    
    # Находим большие разрывы (> 5 минут)
    large_gaps = df_sorted[df_sorted['time_diff'] > timedelta(minutes=5)]
    suspicious_gaps = []
    
    for idx, row in large_gaps.iterrows():
        gap_info = {
            'gap_start': row['datetime'] - row['time_diff'],
            'gap_end': row['datetime'],
            'gap_duration': row['time_diff'],
            'records_before_gap': len(df_sorted[df_sorted['datetime'] < row['datetime']])
        }
        suspicious_gaps.append(gap_info)
        
        if len(suspicious_gaps) <= 3:  # Показываем только первые 3 больших разрыва
            print(f"   ⚠ Большой разрыв: {row['time_diff']} с {gap_info['gap_start']} по {gap_info['gap_end']}")
    
    return {
        'file': file_name,
        'total_records': len(df_sorted),
        'time_range': time_range,
        'time_min': df_sorted['datetime'].min(),
        'time_max': df_sorted['datetime'].max(),
        'avg_gap': avg_gap,
        'gaps': df_sorted['time_diff'].tolist(),
        'suspicious_gaps': suspicious_gaps
    }


def analyze_cross_file_gaps(file_stats):
    """Анализ разрывов между разными файлами"""
    print(f"\n📊 СРАВНЕНИЕ ВРЕМЕННЫХ ДИАПАЗОНОВ ПО ФАЙЛАМ:")
    
    files_with_time = {name: stats for name, stats in file_stats.items() 
                      if stats['time_min'] is not None and stats['time_max'] is not None}
    
    if len(files_with_time) < 2:
        print("   ⚠ Недостаточно файлов для сравнения временных диапазонов")
        return
    
    # Сортируем файлы по времени начала
    sorted_files = sorted(files_with_time.items(), key=lambda x: x[1]['time_min'])
    
    print("   Временные диапазоны файлов:")
    for file_name, stats in sorted_files:
        print(f"   📁 {file_name}:")
        print(f"      Начало: {stats['time_min']}")
        print(f"      Конец:  {stats['time_max']}")
        print(f"      Длительность: {stats['time_range']}")
        print(f"      Записей: {stats['total_records']}")
    
    # Анализ перекрытий и разрывов между файлами
    print(f"\n🔍 АНАЛИЗ РАЗРЫВОВ МЕЖДУ ФАЙЛАМИ:")
    for i in range(len(sorted_files) - 1):
        current_file, current_stats = sorted_files[i]
        next_file, next_stats = sorted_files[i + 1]
        
        gap = next_stats['time_min'] - current_stats['time_max']
        
        if gap > timedelta(minutes=10):
            print(f"   ⚠ БОЛЬШОЙ РАЗРЫВ между {current_file} и {next_file}: {gap}")
        elif gap < timedelta(0):
            print(f"   📊 Перекрытие между {current_file} и {next_file}: {-gap}")
        else:
            print(f"   ✅ Нормальный интервал между {current_file} и {next_file}: {gap}")


def analyze_time_clusters(timeline_df, terminal_events):
    """Анализ временных кластеров активности"""
    print(f"\n🔍 АНАЛИЗ ВРЕМЕННЫХ КЛАСТЕРОВ:")
    
    # Группируем по 5-минутным интервалам
    timeline_df['time_5min'] = timeline_df['timestamp'].dt.floor('5min')
    activity_by_5min = timeline_df.groupby('time_5min').size()
    
    # Находим периоды высокой активности
    high_activity_threshold = activity_by_5min.quantile(0.8)  # Верхние 20%
    high_activity_periods = activity_by_5min[activity_by_5min > high_activity_threshold]
    
    print(f"   Периоды высокой активности (> {high_activity_threshold:.1f} событий/5мин):")
    for time_period, count in high_activity_periods.head(10).items():
        print(f"   ⚡ {time_period}: {count} событий")
    
    # Анализ кластеров терминальных событий
    if len(terminal_events) > 0:
        terminal_events['time_5min'] = terminal_events['timestamp'].dt.floor('5min')
        terminal_clusters = terminal_events.groupby('time_5min').size()
        
        print(f"\n   Кластеры терминальных событий:")
        for time_period, count in terminal_clusters.items():
            print(f"   💻 {time_period}: {count} терминальных событий")


def process_process_audit(df, time_column, file_name, terminal_processes):
    """Обработка файла аудита процессов"""
    events = []
    
    for _, row in df.iterrows():
        time_val = row[time_column]
        
        # Проверяем на терминальные процессы
        is_terminal = False
        description = ""
        
        if 'name' in df.columns and pd.notna(row.get('name')):
            process_name = str(row['name']).lower()
            if any(term in process_name for term in [p.lower() for p in terminal_processes]):
                is_terminal = True
                description = f"Process: {row['name']}"
                
                if 'parent_name' in df.columns and pd.notna(row.get('parent_name')):
                    description += f" (Parent: {row['parent_name']})"
                
                if 'cmdline' in df.columns and pd.notna(row.get('cmdline')):
                    cmd_preview = str(row['cmdline'])[:100]
                    description += f" - Cmd: {cmd_preview}..."
        
        event_type = "terminal_process" if is_terminal else "process_audit"
        
        events.append({
            'Time': time_val,
            'SourceFile': file_name,
            'EventType': event_type,
            'Description': description,
            'User': row.get('user', 'Unknown') if pd.notna(row.get('user', 'Unknown')) else 'Unknown'
        })
    
    print(f"   Обработано событий процессов: {len(events)}")
    return events


def process_powershell_logs(df, time_column, file_name):
    """Обработка логов PowerShell"""
    events = []
    
    for _, row in df.iterrows():
        time_val = row[time_column]
        
        description = "PowerShell activity"
        if 'ScriptBlockText' in df.columns and pd.notna(row.get('ScriptBlockText')):
            script_preview = str(row['ScriptBlockText'])[:100]
            description += f" - Script: {script_preview}..."
        elif 'Message' in df.columns and pd.notna(row.get('Message')):
            msg_preview = str(row['Message'])[:100]
            description += f" - Message: {msg_preview}..."
        elif 'CommandLine' in df.columns and pd.notna(row.get('CommandLine')):
            cmd_preview = str(row['CommandLine'])[:100]
            description += f" - Command: {cmd_preview}..."
        
        events.append({
            'Time': time_val,
            'SourceFile': file_name,
            'EventType': 'powershell',
            'Description': description,
            'User': 'Unknown'
        })
    
    print(f"   Обработано событий PowerShell: {len(events)}")
    return events


def process_running_processes(df, time_column, file_name, terminal_processes):
    """Обработка информации о запущенных процессах"""
    events = []
    
    for _, row in df.iterrows():
        time_val = row[time_column]
        
        is_terminal = False
        description = ""
        
        # Адаптируем под возможные имена колонок
        process_col = None
        for col in ['process_name', 'name', 'image_name', 'process']:
            if col in df.columns and pd.notna(row.get(col)):
                process_col = col
                break
        
        if process_col:
            process_name = str(row[process_col]).lower()
            if any(term in process_name for term in [p.lower() for p in terminal_processes]):
                is_terminal = True
                description = f"Running process: {row[process_col]}"
        
        event_type = "terminal_running" if is_terminal else "running_process"
        
        events.append({
            'Time': time_val,
            'SourceFile': file_name,
            'EventType': event_type,
            'Description': description,
            'User': 'Unknown'
        })
    
    print(f"   Обработано запущенных процессов: {len(events)}")
    return events


def process_network_connections(df, time_column, file_name, terminal_processes):
    """Обработка сетевых соединений"""
    events = []
    
    for _, row in df.iterrows():
        time_val = row[time_column]
        
        description = "Network connection"
        
        # Проверяем процесс, установивший соединение
        process_col = None
        for col in ['process_name', 'name', 'image', 'process']:
            if col in df.columns and pd.notna(row.get(col)):
                process_col = col
                break
        
        if process_col:
            process_name = str(row[process_col])
            description += f" - Process: {process_name}"
            
            # Проверяем на терминальные процессы
            if any(term in process_name.lower() for term in [p.lower() for p in terminal_processes]):
                description += " [TERMINAL]"
        
        if 'remote_address' in df.columns and pd.notna(row.get('remote_address')):
            description += f" -> {row['remote_address']}"
        elif 'dest_ip' in df.columns and pd.notna(row.get('dest_ip')):
            description += f" -> {row['dest_ip']}"
        
        events.append({
            'Time': time_val,
            'SourceFile': file_name,
            'EventType': 'network',
            'Description': description,
            'User': 'Unknown'
        })
    
    print(f"   Обработано сетевых событий: {len(events)}")
    return events


if __name__ == "__main__":
    print("🚀 Запуск анализа ключевых файлов...")
    print("Цель: найти момент появления терминалов и анализировать временные разрывы\n")
    
    full_timeline, terminal_timeline = collect_timeline()
    
    if terminal_timeline is not None and len(terminal_timeline) > 0:
        print(f"\n🎯 ВЫВОД: Первые терминальные события обнаружены")
        print("   Для детального анализа используйте файлы:")
        print("   - key_files_timeline.csv (все события из 4 ключевых файлов)")
        print("   - terminal_events_timeline.csv (только терминальные события)")
    else:
        print("\n⚠ Терминальные события не обнаружены в ключевых файлах")