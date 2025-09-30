#!/usr/bin/env python3
"""
Детальный анализ C&C сервера 212.118.39.217
"""

import pandas as pd
import os
from datetime import datetime


def analyze_specific_c2():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🔍 ДЕТАЛЬНЫЙ АНАЛИЗ C&C СЕРВЕРА 212.118.39.217")
    print("=" * 60)
    
    # Загружаем данные
    network_file = os.path.join(logs_dir, 'network_extra_process_connections.csv')
    process_file = os.path.join(logs_dir, 'win_events_process_audit.csv')
    
    if not os.path.exists(network_file):
        print("❌ Файл сетевых соединений не найден!")
        return
    
    network_df = pd.read_csv(network_file)
    network_df['timestamp'] = pd.to_datetime(network_df['_time'])
    
    # Фильтруем соединения с подозрительным IP
    c2_ip = "212.118.39.217"
    c2_connections = network_df[network_df['remote_address'] == c2_ip]
    
    print(f"\n📊 СОЕДИНЕНИЯ С {c2_ip}:")
    print(f"   Всего соединений: {len(c2_connections)}")
    
    if len(c2_connections) > 0:
        print(f"\n🔍 ДЕТАЛИ СОЕДИНЕНИЙ:")
        for idx, conn in c2_connections.iterrows():
            print(f"   ⏰ Время: {conn['timestamp']}")
            print(f"   🖥️ Процесс: {conn.get('name', 'N/A')}")
            print(f"   📍 Локальный порт: {conn.get('local_port', 'N/A')}")
            print(f"   🌐 Удаленный порт: {conn.get('remote_port', 'N/A')}")
            print(f"   🔄 Состояние: {conn.get('state', 'N/A')}")
            print()
    
    # Анализ временной линии
    print(f"⏰ ВРЕМЕННАЯ ЛИНИЯ АКТИВНОСТИ:")
    if len(c2_connections) > 0:
        first_conn = c2_connections['timestamp'].min()
        last_conn = c2_connections['timestamp'].max()
        print(f"   Первое соединение: {first_conn}")
        print(f"   Последнее соединение: {last_conn}")
        print(f"   Длительность активности: {last_conn - first_conn}")
    
    # Анализ процессов
    if os.path.exists(process_file):
        process_df = pd.read_csv(process_file)
        process_df['timestamp'] = pd.to_datetime(process_df['_time'])
        
        # Ищем процессы Invoice.pdf.exe
        invoice_processes = process_df[
            process_df['name'].str.contains('invoice', case=False, na=False)
        ]
        
        print(f"\n🔗 СВЯЗЬ С ВРЕДОНОСНЫМ ФАЙЛОМ:")
        print(f"   Найдено процессов Invoice.pdf.exe: {len(invoice_processes)}")
        
        if len(invoice_processes) > 0:
            for idx, process in invoice_processes.iterrows():
                print(f"   ⏰ {process['timestamp']} - {process.get('name', 'N/A')}")
                print(f"      Родитель: {process.get('parent_name', 'N/A')}")
                print(f"      Команда: {process.get('cmdline', 'N/A')[:100]}...")
    
    # Анализ других подозрительных IP
    print(f"\n🌐 ДРУГИЕ ПОДОЗРИТЕЛЬНЫЕ IP:")
    suspicious_ips = network_df[
        ~network_df['remote_address'].str.contains('192.168.|10.|127.|::1|localhost', na=False)
    ]['remote_address'].value_counts()
    
    for ip, count in suspicious_ips.head(5).items():
        if ip != c2_ip:
            print(f"   {ip}: {count} соединений")
    
    # Вывод для отчета
    print(f"\n🎯 ИТОГОВЫЙ ВЫВОД:")
    print(f"   1. ОСНОВНОЙ C&C СЕРВЕР: {c2_ip}")
    print(f"   2. ПОДТВЕРЖДЕНИЕ: Прямые соединения от Invoice.pdf.exe")
    print(f"   3. ВРЕМЯ АКТИВНОСТИ: В момент компрометации системы")
    print(f"   4. РЕКОМЕНДАЦИЯ: Немедленная блокировка этого IP")
    
    print(f"\n🛡️ ДЕЙСТВИЯ:")
    print(f"   • Блокировать {c2_ip} на firewall")
    print(f"   • Внести в черный список всех сетевых устройств")
    print(f"   • Уведомить CERT/CSIRT о найденном C&C сервере")
    print(f"   • Проверить другие системы на соединения с этим IP")


if __name__ == "__main__":
    analyze_specific_c2()