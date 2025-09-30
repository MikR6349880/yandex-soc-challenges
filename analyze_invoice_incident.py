#!/usr/bin/env python3
"""
Детальный анализ подозрительного процесса Invoice.pdf.exe
и связанных с ним терминальных активностей
"""

import pandas as pd
import os
import sys
from datetime import datetime


def analyze_invoice_pdf_incident():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    # Загружаем ранее созданные таймлайны
    timeline_file = os.path.join(logs_dir, 'key_files_timeline.csv')
    terminal_timeline_file = os.path.join(logs_dir, 'terminal_events_timeline.csv')
    
    if not os.path.exists(timeline_file):
        print("❌ Файл таймлайна не найден. Сначала запустите timeline_collector.py")
        return
    
    print("🔍 Детальный анализ инцидента с Invoice.pdf.exe")
    
    # Загружаем данные
    timeline_df = pd.read_csv(timeline_file)
    terminal_df = pd.read_csv(terminal_timeline_file)
    
    # Конвертируем время
    timeline_df['timestamp'] = pd.to_datetime(timeline_df['Time'])
    terminal_df['timestamp'] = pd.to_datetime(terminal_df['Time'])
    
    print(f"📊 Всего событий в таймлайне: {len(timeline_df)}")
    print(f"📊 Терминальных событий: {len(terminal_df)}")
    
    # Анализ событий вокруг 18:05:28
    print(f"\n🎯 АНАЛИЗ КРИТИЧЕСКОГО МОМЕНТА 18:05:28")
    
    critical_time = pd.to_datetime('2024-02-02 18:05:28+03:00')
    time_window = pd.Timedelta(minutes=2)
    
    # События в окрестности критического времени
    around_critical = timeline_df[
        (timeline_df['timestamp'] >= critical_time - time_window) & 
        (timeline_df['timestamp'] <= critical_time + time_window)
    ]
    
    print(f"Событий за ±2 минуты от 18:05:28: {len(around_critical)}")
    
    # Ищем все упоминания Invoice.pdf.exe
    print(f"\n🔎 ПОИСК УПОМИНАНИЙ Invoice.pdf.exe:")
    
    invoice_events = timeline_df[
        timeline_df['Description'].str.contains('Invoice\.pdf\.exe', case=False, na=False) |
        timeline_df['Description'].str.contains('Invoice.pdf.exe', case=False, na=False)
    ]
    
    print(f"Найдено событий с Invoice.pdf.exe: {len(invoice_events)}")
    
    if len(invoice_events) > 0:
        print("\n📋 Все события с Invoice.pdf.exe:")
        for idx, event in invoice_events.iterrows():
            print(f"   {event['Time']} - {event['SourceFile']}")
            print(f"      {event['EventType']}: {event['Description']}")
    
    # Детальный анализ цепочки процессов
    print(f"\n🔗 АНАЛИЗ ЦЕПОЧКИ ПРОЦЕССОВ:")
    
    # Загружаем оригинальный файл аудита процессов для деталей
    process_audit_file = os.path.join(logs_dir, 'win_events_process_audit.csv')
    if os.path.exists(process_audit_file):
        process_df = pd.read_csv(process_audit_file)
        process_df['timestamp'] = pd.to_datetime(process_df['_time'])
        
        # Ищем процессы, связанные с Invoice.pdf.exe
        invoice_processes = process_df[
            (process_df['name'].str.contains('Invoice\.pdf\.exe', case=False, na=False)) |
            (process_df['parent_name'].str.contains('Invoice\.pdf\.exe', case=False, na=False)) |
            (process_df['cmdline'].str.contains('Invoice\.pdf\.exe', case=False, na=False))
        ]
        
        print(f"Найдено записей процессов, связанных с Invoice.pdf.exe: {len(invoice_processes)}")
        
        if len(invoice_processes) > 0:
            print("\n📋 Детали процессов Invoice.pdf.exe:")
            for idx, process in invoice_processes.iterrows():
                print(f"\n   ⏰ Время: {process['_time']}")
                print(f"   👤 Пользователь: {process.get('user', 'N/A')}")
                print(f"   🔧 Процесс: {process.get('name', 'N/A')}")
                print(f"   👨‍👦 Родитель: {process.get('parent_name', 'N/A')}")
                print(f"   💻 Командная строка: {process.get('cmdline', 'N/A')[:200]}...")
                
                # Ищем дочерние процессы
                if pd.notna(process.get('name')):
                    child_processes = process_df[
                        process_df['parent_name'] == process['name']
                    ]
                    if len(child_processes) > 0:
                        print(f"   🎯 Дочерние процессы ({len(child_processes)}):")
                        for _, child in child_processes.head(3).iterrows():  # Показываем первые 3
                            print(f"      - {child['name']}: {child.get('cmdline', 'N/A')[:100]}...")
    
    # Анализ сетевой активности вокруг этого времени
    print(f"\n🌐 СЕТЕВАЯ АКТИВНОСТЬ ВОКРУГ 18:05:28:")
    
    network_file = os.path.join(logs_dir, 'network_extra_process_connections.csv')
    if os.path.exists(network_file):
        network_df = pd.read_csv(network_file)
        network_df['timestamp'] = pd.to_datetime(network_df['_time'])
        
        network_around_critical = network_df[
            (network_df['timestamp'] >= critical_time - time_window) & 
            (network_df['timestamp'] <= critical_time + time_window)
        ]
        
        print(f"Сетевых событий за ±2 минуты: {len(network_around_critical)}")
        
        if len(network_around_critical) > 0:
            print("\n📋 Сетевые соединения:")
            for idx, conn in network_around_critical.head(10).iterrows():
                process_name = conn.get('process_name', conn.get('name', 'N/A'))
                remote_addr = conn.get('remote_address', conn.get('dest_ip', 'N/A'))
                print(f"   {conn['_time']} - {process_name} -> {remote_addr}")
    
    # Анализ PowerShell активности
    print(f"\n🔧 АНАЛИЗ POWERSHELL АКТИВНОСТИ:")
    
    ps_file = os.path.join(logs_dir, 'win_events_powershell_logs.csv')
    if os.path.exists(ps_file):
        ps_df = pd.read_csv(ps_file)
        ps_df['timestamp'] = pd.to_datetime(ps_df['_time'])
        
        ps_around_critical = ps_df[
            (ps_df['timestamp'] >= critical_time - time_window) & 
            (ps_df['timestamp'] <= critical_time + time_window)
        ]
        
        print(f"PowerShell событий за ±2 минуты: {len(ps_around_critical)}")
        
        if len(ps_around_critical) > 0:
            print("\n📋 PowerShell команды:")
            for idx, ps_event in ps_around_critical.iterrows():
                script_text = ps_event.get('ScriptBlockText', ps_event.get('Message', 'N/A'))
                print(f"   {ps_event['_time']} - {script_text[:200]}...")
    
    # Создаем сводный отчет
    print(f"\n🎯 СВОДКА ИНЦИДЕНТА:")
    print(f"   ⚠ КРИТИЧЕСКИЙ ФАЙЛ: Invoice.pdf.exe - исполняемый файл маскирующийся под PDF")
    print(f"   ⏰ ВРЕМЯ АТАКИ: 18:05:28")
    print(f"   🔗 ЦЕПОЧКА: Invoice.pdf.exe → cmd.exe → powershell.exe")
    print(f"   📊 МАСШТАБ: {len(invoice_events)} связанных событий")
    print(f"   🕵️‍♂️ ПРИЗНАКИ: Маскировка под PDF, запуск командной строки, эскалация в PowerShell")
    
    # Сохраняем детальный отчет
    output_file = os.path.join(logs_dir, 'invoice_pdf_incident_report.csv')
    
    if len(invoice_events) > 0:
        detailed_report = pd.DataFrame({
            'Time': invoice_events['Time'],
            'SourceFile': invoice_events['SourceFile'],
            'EventType': invoice_events['EventType'],
            'Description': invoice_events['Description'],
            'Criticality': 'HIGH'
        })
        detailed_report.to_csv(output_file, index=False)
        print(f"\n💾 Детальный отчет сохранен в: {output_file}")


if __name__ == "__main__":
    analyze_invoice_pdf_incident()
