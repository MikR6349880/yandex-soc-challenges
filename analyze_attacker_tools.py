#!/usr/bin/env python3
"""
Анализ инструментов и действий злоумышленника после компрометации
Что пытался сделать злоумышленник и какие инструменты использовал
"""

import pandas as pd
import os
import sys
from datetime import datetime, timedelta
import re


def analyze_attacker_tools_actions():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🔧 Анализ инструментов и действий злоумышленника")
    print("Цель: определить что пытался сделать злоумышленник\n")
    
    # Загружаем ключевые файлы
    files_to_analyze = {
        'process_audit': 'win_events_process_audit.csv',
        'network': 'network_extra_process_connections.csv', 
        'powershell': 'win_events_powershell_logs.csv',
        'running_processes': 'processes_running_processes.csv'
    }
    
    loaded_data = {}
    
    for data_type, file_name in files_to_analyze.items():
        file_path = os.path.join(logs_dir, file_name)
        if os.path.exists(file_path):
            try:
                loaded_data[data_type] = pd.read_csv(file_path)
                loaded_data[data_type]['timestamp'] = pd.to_datetime(loaded_data[data_type]['_time'])
                print(f"✅ Загружен: {file_name}")
            except Exception as e:
                print(f"❌ Ошибка загрузки {file_name}: {e}")
        else:
            print(f"❌ Файл не найден: {file_name}")
    
    if 'process_audit' not in loaded_data:
        print("❌ Критический файл аудита процессов не найден!")
        return
    
    process_df = loaded_data['process_audit']
    
    # Время компрометации из предыдущего анализа
    compromise_time = pd.to_datetime('2024-02-02 18:26:42+03:00')
    
    print(f"\n🎯 АНАЛИЗ АКТИВНОСТИ ПОСЛЕ КОМПРОМЕТАЦИИ (после {compromise_time})")
    
    # Фильтруем события после компрометации
    post_compromise_events = process_df[process_df['timestamp'] >= compromise_time]
    print(f"Событий после компрометации: {len(post_compromise_events)}")
    
    # 1. Анализ цепочки процессов от Invoice.pdf.exe
    print(f"\n🔗 АНАЛИЗ ЦЕПОЧКИ ПРОЦЕССОВ:")
    
    # Находим все процессы, связанные с Invoice.pdf.exe
    invoice_related = process_df[
        (process_df['name'].str.contains('invoice', case=False, na=False)) |
        (process_df['parent_name'].str.contains('invoice', case=False, na=False))
    ]
    
    if len(invoice_related) > 0:
        print(f"Процессов, связанных с Invoice.pdf.exe: {len(invoice_related)}")
        
        # Строим дерево процессов
        process_tree = build_process_tree(invoice_related, process_df)
        print(f"Построено дерево процессов из {len(process_tree)} узлов")
    
    # 2. Анализ инструментов злоумышленника
    print(f"\n🛠️ ИНСТРУМЕНТЫ ЗЛОУМЫШЛЕННИКА:")
    
    # Список инструментов для поиска
    attacker_tools = {
        'Командная строка': ['cmd.exe', 'conhost.exe'],
        'PowerShell': ['powershell.exe', 'pwsh.exe'],
        'Скриптовые движки': ['wscript.exe', 'cscript.exe', 'mshta.exe'],
        'Системные утилиты': ['schtasks.exe', 'sc.exe', 'net.exe', 'reg.exe', 'net1.exe'],
        'Сетевые утилиты': ['netsh.exe', 'ftp.exe', 'tftp.exe'],
        'Вспомогательные утилиты': ['rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe']
    }
    
    tools_found = analyze_tools_usage(post_compromise_events, attacker_tools)
    
    # 3. Анализ подозрительных команд
    print(f"\n📟 АНАЛИЗ КОМАНД И СКРИПТОВ:")
    
    suspicious_commands = analyze_suspicious_commands(post_compromise_events)
    
    # 4. Анализ PowerShell активности
    if 'powershell' in loaded_data:
        print(f"\n🔧 АНАЛИЗ POWERSHELL СКРИПТОВ:")
        analyze_powershell_scripts(loaded_data['powershell'], compromise_time)
    
    # 5. Анализ сетевой активности
    if 'network' in loaded_data:
        print(f"\n🌐 АНАЛИЗ СЕТЕВОЙ АКТИВНОСТИ:")
        analyze_network_activity(loaded_data['network'], compromise_time)
    
    # 6. Сводный вывод о действиях злоумышленника
    print(f"\n🎯 СВОДКА ДЕЙСТВИЙ ЗЛОУМЫШЛЕННИКА:")
    generate_attack_summary(tools_found, suspicious_commands)


def build_process_tree(invoice_related, process_df):
    """Построение дерева процессов от Invoice.pdf.exe"""
    tree = {}
    
    # Находим корневой процесс (Invoice.pdf.exe)
    root_processes = invoice_related[invoice_related['name'].str.contains('invoice', case=False, na=False)]
    
    for _, root in root_processes.iterrows():
        process_name = root['name']
        tree[process_name] = {
            'time': root['timestamp'],
            'cmdline': root.get('cmdline', ''),
            'children': []
        }
        
        # Ищем дочерние процессы
        child_processes = process_df[process_df['parent_name'] == process_name]
        
        for _, child in child_processes.iterrows():
            tree[process_name]['children'].append({
                'name': child['name'],
                'time': child['timestamp'],
                'cmdline': child.get('cmdline', ''),
                'user': child.get('user', '')
            })
    
    # Выводим дерево процессов
    for process, info in tree.items():
        print(f"   🌳 {process} ({info['time']})")
        print(f"      Команда: {info['cmdline'][:100]}...")
        for child in info['children']:
            print(f"      └── {child['name']} ({child['time']})")
            if child['cmdline']:
                print(f"          Команда: {child['cmdline'][:80]}...")
    
    return tree


def analyze_tools_usage(events, tools_dict):
    """Анализ использования инструментов злоумышленника"""
    tools_found = {}
    
    for tool_category, tool_list in tools_dict.items():
        category_processes = events[events['name'].str.lower().isin([t.lower() for t in tool_list])]
        
        if len(category_processes) > 0:
            tools_found[tool_category] = category_processes
            print(f"   🔍 {tool_category}: {len(category_processes)} запусков")
            
            # Анализируем наиболее частые процессы в категории
            tool_counts = category_processes['name'].value_counts()
            for tool, count in tool_counts.items():
                first_use = category_processes[category_processes['name'] == tool]['timestamp'].min()
                print(f"      - {tool}: {count} раз, первый в {first_use}")
                
                # Показываем примеры командных строк
                sample_cmd = category_processes[category_processes['name'] == tool].iloc[0].get('cmdline', '')
                if sample_cmd and len(sample_cmd) > 10:
                    print(f"        Пример: {sample_cmd[:100]}...")
    
    return tools_found


def analyze_suspicious_commands(events):
    """Анализ подозрительных команд и паттернов"""
    print(f"\n   🔎 ПОИСК ПОДОЗРИТЕЛЬНЫХ КОМАНД:")
    
    suspicious_patterns = {
        'Обфускация': [r'-enc\w*', r'encodedcommand', r'frombase64', r'iex\s', r'invoke-expression'],
        'Загрузка файлов': [r'webclient', r'invoke-webrequest', r'wget', r'curl', r'bitsadmin', r'certutil.*url'],
        'Выполнение кода': [r'regsvr32.*scrobj', r'rundll32.*javascript', r'mshta.*http', r'wscript.*http'],
        'Обход безопасности': [r'bypass', r'unrestricted', r'executionpolicy', r'noprofile'],
        'Скрытие активности': [r'windowstyle hidden', r'-windowstyle hidden', r'hidden'],
        'Сетевые команды': [r'net\s+use', r'net\s+user', r'net\s+localgroup', r'netsh', r'portqry'],
        'Поиск данных': [r'dir.*\.pdf', r'dir.*\.doc', r'findstr.*password', r'select-string.*pass'],
        'Управление службами': [r'sc\s+', r'net\s+start', r'net\s+stop'],
        'Работа с реестром': [r'reg\s+add', r'reg\s+delete', r'reg\s+export']
    }
    
    found_commands = {}
    
    for pattern_name, patterns in suspicious_patterns.items():
        matches = []
        for pattern in patterns:
            pattern_matches = events[events['cmdline'].str.contains(pattern, case=False, na=False)]
            matches.extend(pattern_matches.to_dict('records'))
        
        if matches:
            found_commands[pattern_name] = matches
            print(f"      ⚠ {pattern_name}: {len(matches)} совпадений")
            
            # Показываем примеры
            for match in matches[:2]:  # Первые 2 примера
                cmdline = match.get('cmdline', '')[:150]
                time = match['timestamp']
                process = match.get('name', '')
                print(f"        • {time} - {process}: {cmdline}...")
    
    return found_commands


def analyze_powershell_scripts(ps_df, compromise_time):
    """Анализ PowerShell скриптов"""
    post_compromise_ps = ps_df[ps_df['timestamp'] >= compromise_time]
    
    if len(post_compromise_ps) > 0:
        print(f"   Событий PowerShell после компрометации: {len(post_compromise_ps)}")
        
        # Анализ подозрительных блоков скриптов
        suspicious_scripts = post_compromise_ps[
            post_compromise_ps.get('ScriptBlockText', '').str.contains(
                r'download|webclient|invoke-|frombase64|iex|encodedcommand|bypass|malware',
                case=False, na=False
            )
        ]
        
        if len(suspicious_scripts) > 0:
            print(f"   ⚠ Подозрительных PowerShell скриптов: {len(suspicious_scripts)}")
            
            for idx, script in suspicious_scripts.head(3).iterrows():
                script_text = script.get('ScriptBlockText', '')[:200]
                print(f"      • {script['timestamp']}: {script_text}...")
        else:
            print(f"   ✅ Подозрительные PowerShell скрипты не обнаружены")


def analyze_network_activity(network_df, compromise_time):
    """Анализ сетевой активности"""
    post_compromise_network = network_df[network_df['timestamp'] >= compromise_time]
    
    if len(post_compromise_network) > 0:
        print(f"   Сетевых соединений после компрометации: {len(post_compromise_network)}")
        
        # Анализ по процессам
        process_connections = post_compromise_network['name'].value_counts()
        print(f"   🔍 Сетевые соединения по процессам:")
        
        for process, count in process_connections.head(5).items():
            print(f"      - {process}: {count} соединений")
            
            # Показываем примеры адресов для этого процесса
            process_conns = post_compromise_network[post_compromise_network['name'] == process]
            remote_ips = process_conns['remote_address'].unique()[:3]
            for ip in remote_ips:
                print(f"        → {ip}")


def generate_attack_summary(tools_found, suspicious_commands):
    """Генерация сводки об атаке"""
    
    print(f"\n📊 ОБНАРУЖЕННЫЕ ИНСТРУМЕНТЫ:")
    for tool_category, processes in tools_found.items():
        tool_list = processes['name'].unique()
        print(f"   🛠️ {tool_category}: {', '.join(tool_list)}")
    
    print(f"\n🎯 ЦЕЛИ АТАКИ (что пытался сделать злоумышленник):")
    
    # Анализ на основе обнаруженных паттернов
    attack_goals = []
    
    if any('Обфускация' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("📜 Скрытие активности через обфускацию кода")
    
    if any('Загрузка файлов' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("📥 Загрузка дополнительных вредоносных инструментов")
    
    if any('Выполнение кода' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("⚡ Выполнение скриптов и кода")
    
    if any('Обход безопасности' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("🔓 Обход механизмов безопасности")
    
    if any('Скрытие активности' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("👻 Скрытие окон и активности")
    
    if any('Сетевые команды' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("🌐 Исследование сети и подключение к ресурсам")
    
    if any('Поиск данных' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("🔍 Поиск ценных данных и документов")
    
    if any('Управление службами' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("⚙️ Управление системными службами")
    
    if any('Работа с реестром' in cmd for cmd in suspicious_commands.keys()):
        attack_goals.append("🗂️ Изменение системного реестра")
    
    if not attack_goals:
        attack_goals.append("❓ Цели не ясны - требуется дополнительный анализ")
    
    for goal in attack_goals:
        print(f"   {goal}")
    
    print(f"\n🚨 ВЫВОДЫ:")
    print(f"   1. Злоумышленник использовал стандартные системные утилиты (Living Off The Land)")
    print(f"   2. Основной вектор - выполнение команд через cmd.exe и PowerShell")
    print(f"   3. Вероятные цели: разведка, кража данных, установка persistence")
    print(f"   4. Рекомендуется проверить: историю команд, сетевые соединения, изменения в реестре")


if __name__ == "__main__":
    analyze_attacker_tools_actions()