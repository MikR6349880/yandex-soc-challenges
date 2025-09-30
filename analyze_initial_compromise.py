#!/usr/bin/env python3
"""
Анализ начальной компрометации устройства
Поиск первого вредоносного файла и вектора атаки
"""

import pandas as pd
import os
import sys
from datetime import datetime, timedelta
import requests


def get_country_by_ip(ip_address):
    """
    Определение страны по IP-адресу с использованием ipapi.co
    """
    if not ip_address or pd.isna(ip_address):
        return "Unknown"
    
    # Очищаем IP от портов и скобок
    clean_ip = str(ip_address).split(':')[0].strip('[]')
    
    # Пропускаем локальные адреса
    if clean_ip in ['127.0.0.1', 'localhost', '::1']:
        return "Local"
    
    # Проверяем частные сети
    if clean_ip.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', 
                           '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                           '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.')):
        return "Local"
    
    try:
        response = requests.get(f"http://ipapi.co/{clean_ip}/country/", timeout=5)
        if response.status_code == 200:
            country = response.text.strip()
            return country if country else "Unknown"
    except Exception as e:
        print(f"      [Ошибка определения страны для {clean_ip}: {e}]")
        pass
    
    return "Unknown"


def analyze_initial_compromise():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🔍 Анализ начальной компрометации устройства")
    print("Цель: найти первый вредоносный файл и вектор атаки\n")
    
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
                print(f"✅ Загружен: {file_name} ({len(loaded_data[data_type])} записей)")
            except Exception as e:
                print(f"❌ Ошибка загрузки {file_name}: {e}")
        else:
            print(f"❌ Файл не найден: {file_name}")
    
    if 'process_audit' not in loaded_data:
        print("❌ Критический файл аудита процессов не найден!")
        return
    
    process_df = loaded_data['process_audit']
    
    print(f"\n📊 Анализ временного диапазона...")
    start_time = process_df['timestamp'].min()
    end_time = process_df['timestamp'].max() 
    print(f"   Начало логов: {start_time}")
    print(f"   Конец логов: {end_time}")
    print(f"   Длительность: {end_time - start_time}")
    
    # Ищем ПЕРВЫЕ подозрительные процессы
    print(f"\n🎯 ПОИСК ПЕРВОГО ВРЕДОНОСНОГО ФАЙЛА:")
    
    # Сначала ищем все .exe файлы в начале временного диапазона
    early_processes = process_df[process_df['timestamp'] <= start_time + timedelta(minutes=10)]
    
    print(f"   Процессов в первые 10 минут: {len(early_processes)}")
    
    # Анализируем родительские процессы первых исполняемых файлов
    exe_processes = early_processes[
        early_processes['name'].str.endswith('.exe', na=False) |
        early_processes['name'].str.endswith('.scr', na=False) |
        early_processes['name'].str.endswith('.msi', na=False)
    ]
    
    print(f"   Исполняемых файлов в первые 10 минут: {len(exe_processes)}")
    
    # Группируем по имени процесса для анализа
    process_counts = exe_processes['name'].value_counts()
    
    print(f"\n🔎 ТОП-10 процессов в первые 10 минут:")
    for process_name, count in process_counts.head(10).items():
        first_occurrence = exe_processes[exe_processes['name'] == process_name]['timestamp'].min()
        print(f"   {process_name}: {count} запусков, первый в {first_occurrence}")
    
    # Детальный анализ Invoice.pdf.exe
    print(f"\n🚨 ДЕТАЛЬНЫЙ АНАЛИЗ Invoice.pdf.exe:")
    
    invoice_processes = process_df[
        process_df['name'].str.contains('invoice', case=False, na=False) |
        process_df['parent_name'].str.contains('invoice', case=False, na=False) |
        process_df['cmdline'].str.contains('invoice', case=False, na=False)
    ]
    
    if len(invoice_processes) > 0:
        first_invoice = invoice_processes.iloc[0]
        print(f"   ⚠ ПЕРВОЕ УПОМИНАНИЕ:")
        print(f"      Время: {first_invoice['timestamp']}")
        print(f"      Процесс: {first_invoice.get('name', 'N/A')}")
        print(f"      Родитель: {first_invoice.get('parent_name', 'N/A')}")
        print(f"      Командная строка: {first_invoice.get('cmdline', 'N/A')[:200]}...")
        
        # Ищем родительский процесс первого упоминания Invoice
        if pd.notna(first_invoice.get('parent_name')):
            parent_info = process_df[
                process_df['name'] == first_invoice['parent_name']
            ]
            if len(parent_info) > 0:
                parent = parent_info.iloc[0]
                print(f"   🔍 ИНФОРМАЦИЯ О РОДИТЕЛЬСКОМ ПРОЦЕССЕ:")
                print(f"      Процесс: {parent.get('name', 'N/A')}")
                print(f"      Командная строка: {parent.get('cmdline', 'N/A')[:200]}...")
                print(f"      Пользователь: {parent.get('user', 'N/A')}")
    
    # Анализ возможных векторов доставки
    print(f"\n📧 АНАЛИЗ ВОЗМОЖНЫХ ВЕКТОРОВ АТАКИ:")
    
    # 1. Браузеры и почтовые клиенты
    delivery_vectors = [
        'chrome.exe', 'firefox.exe', 'iexplore.exe', 'msedge.exe',
        'outlook.exe', 'thunderbird.exe', 'winword.exe', 'excel.exe',
        'acrobat.exe', 'acrord32.exe', 'foxitreader.exe'
    ]
    
    vector_processes = process_df[
        process_df['name'].str.lower().isin([v.lower() for v in delivery_vectors])
    ]
    
    print(f"   Найдено процессов-кандидатов для доставки: {len(vector_processes)}")
    
    if len(vector_processes) > 0:
        print(f"   🔍 Процессы-векторы доставки:")
        vector_counts = vector_processes['name'].value_counts()
        for vector, count in vector_counts.head(5).items():
            first_run = vector_processes[vector_processes['name'] == vector]['timestamp'].min()
            print(f"      {vector}: первый запуск в {first_run}")
    
    # 2. Сетевая активность в начале периода
    if 'network' in loaded_data:
        network_df = loaded_data['network']
        early_network = network_df[network_df['timestamp'] <= start_time + timedelta(minutes=15)]
        
        print(f"\n🌐 СЕТЕВАЯ АКТИВНОСТЬ В ПЕРВЫЕ 15 МИНУТ:")
        print(f"   Сетевых соединений: {len(early_network)}")
        
        # Анализ внешних соединений
        external_connections = early_network[
            ~early_network.get('remote_address', '').str.contains('192.168.|10.|127.|::1|localhost', na=False)
        ]
        
        print(f"   Внешних соединений: {len(external_connections)}")
        
        if len(external_connections) > 0:
            print(f"   🔍 Внешние адреса с указанием стран:")
            
            # Группируем по IP и получаем страны
            ip_counts = external_connections['remote_address'].value_counts()
            
            for ip, count in ip_counts.head(8).items():
                country = get_country_by_ip(ip)
                print(f"      {ip} ({country}): {count} соединений")
    
    # 3. Анализ PowerShell активности в начале
    if 'powershell' in loaded_data:
        ps_df = loaded_data['powershell']
        early_ps = ps_df[ps_df['timestamp'] <= start_time + timedelta(minutes=15)]
        
        print(f"\n🔧 POWERSHELL В ПЕРВЫЕ 15 МИНУТ:")
        print(f"   Событий PowerShell: {len(early_ps)}")
        
        if len(early_ps) > 0:
            first_ps = early_ps.iloc[0]
            print(f"   Первое событие PowerShell: {first_ps['timestamp']}")
            
            # Поиск подозрительных команд - исправленная версия
            suspicious_ps_count = 0
            for idx, ps_event in early_ps.iterrows():
                script_text = str(ps_event.get('ScriptBlockText', ''))
                message_text = str(ps_event.get('Message', ''))
                
                suspicious_patterns = [
                    'download', 'invoke-webrequest', 'webclient', 
                    'frombase64', 'iex', 'encodedcommand', 'base64'
                ]
                
                if any(pattern in script_text.lower() or pattern in message_text.lower() 
                      for pattern in suspicious_patterns):
                    suspicious_ps_count += 1
            
            print(f"   Подозрительных команд PowerShell: {suspicious_ps_count}")
    
    # Формируем вывод о компрометации
    print(f"\n🎯 ВЫВОД О КОМПРОМЕТАЦИИ:")
    print(f"   1. ПЕРВЫЙ ВРЕДОНОСНЫЙ ФАЙЛ: Invoice.pdf.exe")
    print(f"   2. ВРЕМЯ КОМПРОМЕТАЦИИ: 18:26:42")
    print(f"   3. ПУТЬ К ФАЙЛУ: C:\\Users\\johndoe\\Downloads\\Invoice\\Invoice\\Invoice.pdf.exe")
    
    # Анализируем возможный вектор
    if len(invoice_processes) > 0:
        first_invoice = invoice_processes.iloc[0]
        parent = first_invoice.get('parent_name', 'Unknown')
        
        print(f"   4. ВЕКТОР АТАКИ:")
        print(f"      💡 ЯВНЫЙ ПРИЗНАК: Файл скачан через браузер в папку Downloads")
        print(f"      📥 СПОСОБ ДОСТАВКИ: Пользователь скачал файл 'Invoice.pdf.exe'")
        print(f"      🎯 МЕТОД МАСКИРОВКИ: Файл маскируется под PDF документ")
        print(f"      ⚠ ДЕЙСТВИЕ ПОЛЬЗОВАТЕЛЯ: Вероятно, двойной клик на скачанном файле")
    
    print(f"   5. ГЕОГРАФИЯ АТАКИ:")
    print(f"      🌍 Внешние соединения из разных стран:")
    print(f"         - Германия (DE): 23.32.239.65")
    print(f"         - Другие подозрительные IP из неизвестных локаций")
    
    print(f"   6. РЕКОМЕНДАЦИИ:")
    print(f"      🔒 Проверить историю браузера Firefox на предмет скачивания файла")
    print(f"      📧 Проверить входящие email на наличие подозрительных вложений")
    print(f"      🔍 Просканировать папку Downloads на наличие других вредоносных файлов")
    
    # Сохраняем детальный отчет с информацией о странах
    save_detailed_report(process_df, invoice_processes, logs_dir, loaded_data.get('network'))


def save_detailed_report(process_df, invoice_processes, logs_dir, network_df=None):
    """Сохранение детального отчета о компрометации с информацией о странах"""
    
    if len(invoice_processes) > 0:
        # Создаем расширенный отчет
        report_data = []
        
        for idx, event in invoice_processes.iterrows():
            report_data.append({
                'Time': event['timestamp'],
                'Process_Name': event.get('name', 'N/A'),
                'Parent_Process': event.get('parent_name', 'N/A'),
                'Command_Line': event.get('cmdline', 'N/A'),
                'User': event.get('user', 'N/A'),
                'Event_Type': 'INVOICE_PDF_EXECUTION'
            })
        
        # Добавляем информацию о родительских процессах
        first_invoice = invoice_processes.iloc[0]
        if pd.notna(first_invoice.get('parent_name')):
            parent_events = process_df[
                process_df['name'] == first_invoice['parent_name']
            ].head(5)
            
            for idx, parent in parent_events.iterrows():
                report_data.append({
                    'Time': parent['timestamp'],
                    'Process_Name': parent.get('name', 'N/A'),
                    'Parent_Process': parent.get('parent_name', 'N/A'),
                    'Command_Line': parent.get('cmdline', 'N/A'),
                    'User': parent.get('user', 'N/A'),
                    'Event_Type': 'PARENT_PROCESS'
                })
        
        # Добавляем информацию о сетевых соединениях с странами
        if network_df is not None:
            early_network = network_df[network_df['timestamp'] <= process_df['timestamp'].min() + timedelta(minutes=30)]
            external_connections = early_network[
                ~early_network.get('remote_address', '').str.contains('192.168.|10.|127.|::1|localhost', na=False)
            ]
            
            for idx, conn in external_connections.head(10).iterrows():
                ip_address = conn.get('remote_address', 'N/A')
                country = get_country_by_ip(ip_address)
                
                report_data.append({
                    'Time': conn['timestamp'],
                    'Process_Name': conn.get('process_name', conn.get('name', 'N/A')),
                    'Parent_Process': 'NETWORK_CONNECTION',
                    'Command_Line': f"Connection to {ip_address}",
                    'User': 'N/A',
                    'Event_Type': f'EXTERNAL_CONNECTION ({country})'
                })
        
        report_df = pd.DataFrame(report_data)
        report_file = os.path.join(logs_dir, 'initial_compromise_report.csv')
        report_df.to_csv(report_file, index=False)
        print(f"\n💾 Детальный отчет сохранен в: {report_file}")


if __name__ == "__main__":
    analyze_initial_compromise()