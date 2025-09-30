#!/usr/bin/env python3
"""
Анализ C&C сервера злоумышленника
Поиск IP-адреса командного сервера
"""

import pandas as pd
import os
import sys
from datetime import datetime, timedelta
import requests


def get_country_by_ip(ip_address):
    """Определение страны по IP-адресу"""
    if not ip_address or pd.isna(ip_address):
        return "Unknown"
    
    clean_ip = str(ip_address).split(':')[0].strip('[]')
    
    # Пропускаем локальные адреса
    if clean_ip in ['127.0.0.1', 'localhost', '::1']:
        return "Local"
    
    if clean_ip.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', 
                           '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                           '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.')):
        return "Local"
    
    try:
        response = requests.get(f"http://ipapi.co/{clean_ip}/country/", timeout=5)
        if response.status_code == 200:
            country = response.text.strip()
            return country if country else "Unknown"
    except:
        pass
    
    return "Unknown"


def analyze_c2_server():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🔍 Анализ C&C сервера злоумышленника")
    print("Цель: найти IP-адрес командного сервера\n")
    
    # Загружаем файлы
    files_to_analyze = {
        'network': 'network_extra_process_connections.csv',
        'process_audit': 'win_events_process_audit.csv',
        'powershell': 'win_events_powershell_logs.csv'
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
    
    if 'network' not in loaded_data:
        print("❌ Файл сетевых соединений не найден!")
        return
    
    network_df = loaded_data['network']
    process_df = loaded_data.get('process_audit')
    
    print(f"\n📊 ОБЩАЯ СТАТИСТИКА СЕТЕВОЙ АКТИВНОСТИ:")
    print(f"   Всего сетевых соединений: {len(network_df)}")
    
    # Время компрометации
    compromise_time = pd.to_datetime('2024-02-02 18:26:42+03:00')
    
    # 1. Анализ сетевой активности вокруг времени компрометации
    print(f"\n🎯 АНАЛИЗ СЕТЕВОЙ АКТИВНОСТИ ВОКРУГ КОМПРОМЕТАЦИИ:")
    
    # Смотрим активность за 5 минут до и после компрометации
    time_window = timedelta(minutes=5)
    critical_period = network_df[
        (network_df['timestamp'] >= compromise_time - time_window) & 
        (network_df['timestamp'] <= compromise_time + time_window)
    ]
    
    print(f"   Сетевых соединений за ±5 минут от компрометации: {len(critical_period)}")
    
    # 2. Анализ по процессам
    print(f"\n🔍 АНАЛИЗ ПО ПРОЦЕССАМ:")
    process_connections = critical_period['name'].value_counts()
    
    for process, count in process_connections.head(10).items():
        print(f"   {process}: {count} соединений")
        
        # Показываем IP-адреса для этого процесса
        process_ips = critical_period[critical_period['name'] == process]['remote_address'].unique()
        for ip in process_ips[:3]:  # Первые 3 IP
            country = get_country_by_ip(ip)
            print(f"      → {ip} ({country})")
    
    # 3. Поиск подозрительных IP-адресов
    print(f"\n🕵️ ПОИСК ПОДОЗРИТЕЛЬНЫХ C&C СЕРВЕРОВ:")
    
    # Исключаем локальные и известные адреса
    known_services = [
        '8.8.8.8', '8.8.4.4',  # Google DNS
        '1.1.1.1', '1.0.0.1',  # Cloudflare
        '208.67.222.222', '208.67.220.220',  # OpenDNS
        '142.250.', '173.194.', '64.233.', '216.58.',  # Google
        '13.107.', '40.112.', '52.184.',  # Microsoft
        '204.79.197.'  # Microsoft (уже видели в логах)
    ]
    
    suspicious_ips = []
    
    for ip in network_df['remote_address'].unique():
        if pd.isna(ip):
            continue
            
        clean_ip = str(ip).split(':')[0].strip('[]')
        
        # Пропускаем локальные и известные
        if clean_ip in ['127.0.0.1', 'localhost', '::1']:
            continue
            
        if clean_ip.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', 
                               '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                               '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.')):
            continue
            
        # Пропускаем известные сервисы
        if any(clean_ip.startswith(service) for service in known_services):
            continue
            
        suspicious_ips.append(clean_ip)
    
    print(f"   Найдено подозрительных IP-адресов: {len(suspicious_ips)}")
    
    # Анализируем топ подозрительных IP
    ip_connections = network_df[network_df['remote_address'].isin(suspicious_ips)]
    ip_stats = ip_connections['remote_address'].value_counts()
    
    print(f"\n🔎 ТОП-10 ПОДОЗРИТЕЛЬНЫХ IP-АДРЕСОВ:")
    candidate_c2_servers = []
    
    for ip, count in ip_stats.head(10).items():
        country = get_country_by_ip(ip)
        
        # Собираем информацию об этом IP
        ip_conns = network_df[network_df['remote_address'] == ip]
        processes = ip_conns['name'].unique()
        first_connection = ip_conns['timestamp'].min()
        last_connection = ip_conns['timestamp'].max()
        
        print(f"\n   🌐 {ip} ({country})")
        print(f"      Количество соединений: {count}")
        print(f"      Первое соединение: {first_connection}")
        print(f"      Последнее соединение: {last_connection}")
        print(f"      Процессы: {', '.join(processes[:5])}")
        
        # Анализ временных паттернов
        time_pattern = analyze_connection_pattern(ip_conns)
        if time_pattern:
            print(f"      Временной паттерн: {time_pattern}")
        
        candidate_c2_servers.append({
            'ip': ip,
            'country': country,
            'connections': count,
            'processes': list(processes),
            'first_seen': first_connection,
            'last_seen': last_connection,
            'time_pattern': time_pattern
        })
    
    # 4. Сравнение с активностью вредоносных процессов
    print(f"\n🔗 СВЯЗЬ С ВРЕДОНОСНЫМИ ПРОЦЕССАМИ:")
    
    if process_df is not None:
        # Ищем процессы, связанные с атакой
        malicious_processes = ['cmd.exe', 'powershell.exe', 'reg.exe', 'sc.exe', 'findstr.exe']
        
        malicious_activity = process_df[
            (process_df['name'].isin(malicious_processes)) &
            (process_df['timestamp'] >= compromise_time)
        ]
        
        print(f"   Активность вредоносных процессов после атаки: {len(malicious_activity)}")
        
        # Смотрим сетевую активность в те же временные промежутки
        malicious_times = malicious_activity['timestamp']
        
        for candidate in candidate_c2_servers[:3]:  # Анализируем топ-3 кандидата
            ip_conns = network_df[network_df['remote_address'] == candidate['ip']]
            
            # Проверяем совпадение по времени с вредоносной активностью
            time_matches = 0
            for mal_time in malicious_times.head(20):  # Проверяем первые 20 событий
                time_diff = abs((ip_conns['timestamp'] - mal_time).dt.total_seconds())
                if any(time_diff < 60):  # Совпадение в пределах 60 секунд
                    time_matches += 1
            
            print(f"   {candidate['ip']}: {time_matches} временных совпадений с вредоносной активностью")
    
    # 5. Определение наиболее вероятного C&C сервера
    print(f"\n🎯 ВЕРОЯТНЫЙ C&C СЕРВЕР:")
    
    if candidate_c2_servers:
        # Сортируем по количеству соединений и временным совпадениям
        best_candidate = max(candidate_c2_servers, key=lambda x: x['connections'])
        
        print(f"   🚨 IP-АДРЕС: {best_candidate['ip']}")
        print(f"   🌍 СТРАНА: {best_candidate['country']}")
        print(f"   📊 СОЕДИНЕНИЙ: {best_candidate['connections']}")
        print(f"   ⏰ ПЕРВОЕ ПОЯВЛЕНИЕ: {best_candidate['first_seen']}")
        print(f"   🔄 ПОСЛЕДНЕЕ ПОЯВЛЕНИЕ: {best_candidate['last_seen']}")
        print(f"   🖥️ ПРОЦЕССЫ: {', '.join(best_candidate['processes'][:5])}")
        
        # Дополнительная проверка через Threat Intelligence
        threat_score = assess_threat_intelligence(best_candidate['ip'])
        print(f"   ⚠️ ОЦЕНКА УГРОЗЫ: {threat_score}")
        
    else:
        print("   ❌ Явный C&C сервер не идентифицирован")
        
        # Показываем наиболее подозрительные IP из всех логов
        all_suspicious = network_df[
            ~network_df['remote_address'].str.contains('192.168.|10.|127.|::1|localhost', na=False)
        ]['remote_address'].value_counts()
        
        print(f"\n   🔍 АЛЬТЕРНАТИВНЫЕ КАНДИДАТЫ:")
        for ip, count in all_suspicious.head(5).items():
            country = get_country_by_ip(ip)
            print(f"      {ip} ({country}): {count} соединений")
    
    # 6. Рекомендации по блокировке
    print(f"\n🛡️ РЕКОМЕНДАЦИИ ПО БЛОКИРОВКЕ:")
    if candidate_c2_servers:
        for candidate in candidate_c2_servers[:3]:
            print(f"   • Блокировать {candidate['ip']} ({candidate['country']}) - {candidate['connections']} соединений")
    
    return candidate_c2_servers


def analyze_connection_pattern(ip_connections):
    """Анализ временных паттернов соединений"""
    if len(ip_connections) < 3:
        return "Недостаточно данных"
    
    times = ip_connections['timestamp'].sort_values()
    time_diffs = times.diff().dropna()
    
    # Проверяем регулярность соединений
    if len(time_diffs) > 1:
        avg_interval = time_diffs.mean()
        if avg_interval < timedelta(minutes=5):
            return "Частые соединения"
        elif avg_interval > timedelta(hours=1):
            return "Редкие соединения"
    
    return "Нерегулярные соединения"


def assess_threat_intelligence(ip_address):
    """Простая оценка угрозы по IP"""
    # Известные подозрительные диапазоны (для примера)
    suspicious_ranges = [
        '23.', '45.', '67.', '89.', '104.', '107.', '185.', '195.'
    ]
    
    clean_ip = str(ip_address).split(':')[0].strip('[]')
    
    for range_ip in suspicious_ranges:
        if clean_ip.startswith(range_ip):
            return "ВЫСОКАЯ - IP в подозрительном диапазоне"
    
    # Проверка по количеству соединений
    # (в реальности здесь был бы запрос к Threat Intelligence API)
    
    return "СРЕДНЯЯ - требуется дополнительная проверка"


if __name__ == "__main__":
    c2_servers = analyze_c2_server()
    
    print(f"\n📋 ВЫВОД:")
    if c2_servers:
        best_candidate = max(c2_servers, key=lambda x: x['connections'])
        print(f"   🎯 ВЕРОЯТНЫЙ C&C СЕРВЕР: {best_candidate['ip']} ({best_candidate['country']})")
        print(f"   📞 СОЕДИНЕНИЙ: {best_candidate['connections']}")
        print(f"   ⏰ АКТИВЕН: с {best_candidate['first_seen']} по {best_candidate['last_seen']}")
    else:
        print("   ❌ Явный C&C сервер не обнаружен")