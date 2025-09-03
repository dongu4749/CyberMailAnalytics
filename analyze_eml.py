import os
import re
import pandas as pd
from datetime import datetime
import matplotlib.pyplot as plt
import seaborn as sns
import geoip2.database
import email
from collections import defaultdict

# GeoIP 데이터베이스 경로 설정
try:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
except NameError:
    SCRIPT_DIR = os.getcwd() 
GEOIP_DB_PATH = os.path.join(SCRIPT_DIR, 'GeoLite2-City.mmdb')

def get_email_body(eml_path):
    """
    eml 파일에서 텍스트/HTML 본문을 추출하는 함수
    """
    try:
        with open(eml_path, 'rb') as f:
            msg = email.message_from_binary_file(f)
            main_content = ""
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    if content_type in ['text/plain', 'text/html']:
                        charset = part.get_content_charset() or 'utf-8'
                        payload = part.get_payload(decode=True)
                        if payload:
                            main_content = payload.decode(charset, errors='ignore')
                            if content_type == 'text/plain':
                                return main_content
            else:
                charset = msg.get_content_charset() or 'utf-8'
                payload = msg.get_payload(decode=True)
                if payload:
                    main_content = payload.decode(charset, errors='ignore')
            return main_content
    except Exception as e:
        print(f"파일 {eml_path}에서 본문 추출 중 오류 발생: {e}")
        return ""

def extract_info_from_eml(eml_content):
    """
    정제된 eml 본문에서 필요한 정보를 추출하는 함수
    """
    data = defaultdict(str)
    
    cleaned_content = re.sub(r'<[^>]+>', ' ', eml_content)
    cleaned_content = cleaned_content.replace('&nbsp;', ' ')
    cleaned_content = re.sub(r'\s+', ' ', cleaned_content)
    
    patterns = {
        '사고번호': r"사고번호\s*:\s*(T\d{2}-\d{6,})",
        '탐지시간': r"탐지시간\s*:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})",
        '탐지 명': r"탐지 명\s*:\s*([^:]+?)(?:\s*-|$)",
        '출발지 IP': r"출발지 IP\s*:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        '목적지 IP': r"목적지 IP\s*:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        '출발지 국가': r"출발지 IP\s*:\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*\/\s*([^/]+?)(?:\s*-|$)",
        '목적지 국가': r"목적지 IP\s*:\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*\/\s*([^/]+?)(?:\s*-|$)",
        '공격명': r"공격명\s*(?:\||\s)\s*([^,]+?)",
    }
    
    for key, pattern in patterns.items():
        match = re.search(pattern, cleaned_content, re.IGNORECASE)
        if match:
            data[key] = match.group(1).strip()
    
    # ----- ✨ 수정된 부분 시작 ✨ -----
    # 새로운 포트 추출 로직: 목적지 IP를 기준으로 그 뒤에 나오는 숫자를 포트로 인식
    data['목적지포트'] = '알 수 없음' # 기본값 설정
    if data['목적지 IP']:
        # re.escape를 사용하여 IP 주소의 '.'이 정규식의 특수문자로 해석되는 것을 방지
        ip_pattern = re.escape(data['목적지 IP'])
        
        # IP 주소 뒤에 쉼표(,)가 오고 그 뒤에 숫자가 오는 패턴을 찾음
        port_pattern = rf"{ip_pattern}\s*,\s*(\d+)"
        port_match = re.search(port_pattern, cleaned_content)
        
        if port_match:
            port = port_match.group(1).strip()
            # 추출된 포트가 80 또는 8080인 경우에만 저장
            if port in ['80', '8080']:
                data['목적지포트'] = port
    # ----- ✨ 수정된 부분 끝 ✨ -----

    return data

def get_country_from_ip(ip_address, reader):
    """
    IP 주소로부터 국가 정보를 가져오는 함수
    """
    try:
        response = reader.city(ip_address)
        return response.country.names.get('ko', response.country.name)
    except geoip2.errors.AddressNotFoundError:
        return '알 수 없음'
    except Exception as e:
        return 'GeoIP 오류'

def analyze_and_visualize(eml_dir):
    """
    주요 분석 및 시각화 로직을 수행하는 메인 함수
    """
    all_data = []
    
    try:
        geoip_reader = geoip2.database.Reader(GEOIP_DB_PATH)
    except Exception as e:
        print(f"GeoIP 데이터베이스 파일을 찾을 수 없거나 열 수 없습니다: {e}")
        print("MaxMind 웹사이트에서 GeoLite2-City.mmdb 파일을 다운로드하여 스크립트 파일과 같은 위치에 두세요.")
        return

    eml_files = [f for f in os.listdir(eml_dir) if f.endswith('.eml')]
    print(f"{len(eml_files)}개의 eml 파일을 분석합니다...")

    for filename in eml_files:
        filepath = os.path.join(eml_dir, filename)
        body = get_email_body(filepath)
        if body:
            info = extract_info_from_eml(body)
            if info and info.get('탐지시간') and info.get('목적지 IP'):
                if '출발지 IP' in info and not info.get('출발지 국가'):
                    info['출발지 국가'] = get_country_from_ip(info['출발지 IP'], geoip_reader)
                all_data.append(info)

    df = pd.DataFrame(all_data)

    if df.empty:
        print("추출된 데이터가 없습니다. 정규표현식을 확인하거나 eml 파일 형식이 올바른지 확인하세요.")
        return
    
    df['탐지시간'] = pd.to_datetime(df['탐지시간'], format='%Y-%m-%d %H:%M', errors='coerce')
    df.dropna(subset=['탐지시간'], inplace=True)
    df['시간대'] = df['탐지시간'].dt.hour
    df['요일'] = df['탐지시간'].dt.day_name()
    day_mapping = {
        'Monday': '월요일', 'Tuesday': '화요일', 'Wednesday': '수요일',
        'Thursday': '목요일', 'Friday': '금요일', 'Saturday': '토요일', 'Sunday': '일요일'
    }
    df['요일'] = df['요일'].map(day_mapping)
    
    if os.name == 'posix':
        plt.rcParams['font.family'] = 'AppleGothic'
    else:
        plt.rcParams['font.family'] = 'Malgun Gothic'
    plt.rcParams['axes.unicode_minus'] = False
    
    print(f"\n총 {len(df)}건의 유효한 데이터가 추출되었습니다. 분석 및 시각화를 시작합니다...")
    
    # 시간대별 공격 발생 건수
    plt.figure(figsize=(10, 6))
    hourly_counts = df.groupby('시간대').size()
    ax1 = sns.barplot(x=hourly_counts.index, y=hourly_counts.values, palette='viridis', hue=hourly_counts.index, legend=False)
    plt.title('시간대별 공격 발생 건수')
    plt.xlabel('시간 (시)')
    plt.ylabel('발생 건수')
    for p in ax1.patches:
        ax1.annotate(f'{int(p.get_height())}건', (p.get_x() + p.get_width() / 2., p.get_height()), ha='center', va='bottom', fontsize=10)
    plt.show()

    # 공격 유형별 바 차트
    plt.figure(figsize=(12, 8))
    attack_counts = df['탐지 명'].value_counts().nlargest(10)
    ax2 = sns.barplot(x=attack_counts.values, y=attack_counts.index, palette='crest', hue=attack_counts.index, legend=False)
    plt.title('상위 10개 공격 유형')
    plt.xlabel('발생 건수')
    plt.ylabel('공격 유형')
    for p in ax2.patches:
        ax2.annotate(f'{int(p.get_width())}건', (p.get_width(), p.get_y() + p.get_height() / 2.), ha='left', va='center', xytext=(5, 0), textcoords='offset points', fontsize=10)
    plt.tight_layout()
    plt.show()

    # 공격 출발지 상위 10개 국가
    plt.figure(figsize=(12, 8))
    top_countries = df['출발지 국가'].value_counts().nlargest(10)
    ax3 = sns.barplot(x=top_countries.values, y=top_countries.index, palette='rocket', hue=top_countries.index, legend=False)
    plt.title('공격 출발지 상위 10개 국가')
    plt.xlabel('발생 건수')
    plt.ylabel('국가')
    for p in ax3.patches:
        ax3.annotate(f'{int(p.get_width())}건', (p.get_width(), p.get_y() + p.get_height() / 2.), ha='left', va='center', xytext=(5, 0), textcoords='offset points', fontsize=10)
    plt.show()
    
    # 최다 공격 시도 출발지 IP Top 10 + 국가 표시
    plt.figure(figsize=(12, 8))
    top_ips = df['출발지 IP'].value_counts().nlargest(10).reset_index()
    top_ips.columns = ['IP', '건수']
    ip_to_country = df[['출발지 IP', '출발지 국가']].drop_duplicates().set_index('출발지 IP')['출발지 국가'].to_dict()
    top_ips['라벨'] = top_ips['IP'].apply(lambda ip: f"{ip} ({ip_to_country.get(ip, '알 수 없음')})")
    ax4 = sns.barplot(x='건수', y='라벨', data=top_ips, palette='cubehelix', hue='라벨', legend=False)
    plt.title('최다 공격 시도 출발지 IP Top 10 (국가 포함)')
    plt.xlabel('발생 건수')
    plt.ylabel('출발지 IP (국가)')
    for p in ax4.patches:
        ax4.annotate(f'{int(p.get_width())}건', (p.get_width(), p.get_y() + p.get_height() / 2.), ha='left', va='center', xytext=(5, 0), textcoords='offset points', fontsize=10)
    plt.tight_layout()
    plt.show()
    
    # 요일별 공격 발생 건수
    plt.figure(figsize=(10, 6))
    weekday_order = ['월요일', '화요일', '수요일', '목요일', '금요일', '토요일', '일요일']
    daily_counts = df['요일'].value_counts().reindex(weekday_order, fill_value=0)
    ax5 = sns.barplot(x=daily_counts.index, y=daily_counts.values, palette='plasma', hue=daily_counts.index, legend=False)
    plt.title('요일별 공격 발생 건수')
    plt.xlabel('요일')
    plt.ylabel('발생 건수')
    for p in ax5.patches:
        ax5.annotate(f'{int(p.get_height())}건', (p.get_x() + p.get_width() / 2., p.get_height()), ha='center', va='bottom', fontsize=10)
    plt.show()
    
    # 목적지 IP 및 포트 조합 분석
    plt.figure(figsize=(12, 8))
    df['목적지_IP_포트'] = df['목적지 IP'] + ':' + df['목적지포트']
    top_dest_targets = df[df['목적지포트'] != '알 수 없음']['목적지_IP_포트'].value_counts().nlargest(10)

    if not top_dest_targets.empty:
        ax6 = sns.barplot(x=top_dest_targets.values, y=top_dest_targets.index, palette='coolwarm', hue=top_dest_targets.index, legend=False)
        plt.title('최다 공격 시도 목적지 (IP:포트) Top 10 (80, 8080 포트)')
        plt.xlabel('발생 건수')
        plt.ylabel('목적지 (IP:포트)')
        for p in ax6.patches:
            ax6.annotate(f'{int(p.get_width())}건', (p.get_width(), p.get_y() + p.get_height() / 2.), ha='left', va='center', xytext=(5, 0), textcoords='offset points', fontsize=10)
        plt.tight_layout()
        plt.show()
    else:
        print("80 또는 8080 포트를 대상으로 하는 공격 데이터가 없어 목적지 차트를 생성하지 않습니다.")


if __name__ == '__main__':
    EML_DIRECTORY = 'C:/Users/ADMIN/Desktop/eml_folder' 
    if not os.path.exists(EML_DIRECTORY):
        os.makedirs(EML_DIRECTORY)
        print(f"'{EML_DIRECTORY}' 디렉토리가 없어 생성했습니다. 테스트용 eml 파일을 생성합니다.")
        dummy_eml_content = """<p>귀 기관의 발전을 기원합니다.</p><p>문화체육관광 사이버안전센터 종합상황실입니다.</p><p>1. 관련정보</p><p>- 사고번호&nbsp; &nbsp; : T24-0101009</p><p>- 탐지시간&nbsp; &nbsp; : 2024-01-01 06:07</p><p>- 탐지 명&nbsp; &nbsp; &nbsp; : 명령어 실행 시도</p><p>- 출발지 IP&nbsp; &nbsp;: 218.172.4.232 / 대만</p><p>- 목적지 IP&nbsp; &nbsp;: 192.168.0.73 / 한국저작권위원회</p><p>2. 상세사항</p><p>- o 이벤트RAWDATA</p>장비발생시간|       공격명       |   출발지IP   |출발지포트|   목적지IP   |목적지포트| 01-01 06:07,  WebAttack-OC-Injetcion.22051101.MCST,  218.172.4.232,  51753,  192.168.0.73,  8080"""
        with open(os.path.join(EML_DIRECTORY, 'test_20240101.eml'), 'w', encoding='utf-8') as f:
            f.write(dummy_eml_content)
    
    analyze_and_visualize(EML_DIRECTORY)