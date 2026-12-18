#!/usr/bin/env python3
# 위 줄은 이 파일을 파이썬 3으로 실행하라는 표준 실행 표시입니다.

"""VCDB JSON에서 공격그래프 관련 7개 항목을 시험 추출하는 코드입니다.

실행 예:
  python3 extract_vcdb.py 데이터_폴더_또는_ZIP --out 결과폴더

이 코드는 확정적인 공격그래프를 자동 생성하지 않습니다.
원본에 있는 표현과 추정/대리 표현을 구분해 추출 가능성을 살펴보는 실험용 기준선입니다.
"""

# 명령행 옵션, CSV/JSON 처리, 파일 경로, 정규식, ZIP 읽기 도구를 가져옵니다.
import argparse
import csv
import json
import os
import re
import zipfile

# 항목별 발생 횟수를 쉽게 세기 위해 Counter를 가져옵니다.
from collections import Counter

# CVE-2023-12345처럼 CVE 식별자 모양의 문자열을 찾는 정규식입니다.
# \b는 단어 경계, \d는 숫자, {4}는 네 자리, {4,}는 네 자리 이상을 뜻합니다.
CVE_RE = re.compile(r'(?i)\bCVE[- ]?(\d{4})[- ](\d{4,})\b')


def nonempty(value):
    # 값이 없거나 False 또는 빈 문자열이면 유효한 추출값으로 취급하지 않습니다.
    if value is None or value is False or value == "":
        return False
    # 리스트/딕셔너리도 비어 있으면 값이 없는 것으로 취급합니다.
    if isinstance(value, (list, dict)):
        return bool(value)
    # 그 외 숫자나 문자열 등은 값이 있다고 봅니다.
    return True


def get_path(obj, path):
    # 중첩 JSON에서 'action.hacking.cve' 같은 경로의 값을 찾습니다.
    current = [obj]
    # 점(.)으로 경로를 나눠 단계별로 탐색합니다.
    for part in path.split('.'):
        # 이번 단계에서 찾은 값을 임시로 모읍니다.
        next_values = []
        # 현재까지 도달한 각 JSON 객체를 확인합니다.
        for item in current:
            # 현재 값이 딕셔너리이고 요청한 키가 있으면 그 값을 가져옵니다.
            if isinstance(item, dict) and part in item:
                value = item[part]
                # 배열이면 원소별로 펼치고, 배열이 아니면 하나의 값으로 취급합니다.
                next_values.extend(value if isinstance(value, list) else [value])
        # 다음 경로 단계는 이번 단계의 결과에서 이어갑니다.
        current = next_values
    # 해당 경로에서 찾은 값들을 리스트로 돌려줍니다.
    return current


def flatten_strings(value, path):
    # 중첩된 딕셔너리/배열을 순회해 문자열 값과 그 경로를 모읍니다.
    output = []
    # 딕셔너리이면 각 키를 경로에 덧붙여 계속 내부를 탐색합니다.
    if isinstance(value, dict):
        for key, child in value.items():
            output.extend(flatten_strings(child, f'{path}.{key}'))
    # 배열이면 각 원소를 탐색하고 경로에 []를 표시합니다.
    elif isinstance(value, list):
        for child in value:
            output.extend(flatten_strings(child, path + '[]'))
    # None이 아닌 말단 값은 문자열로 바꿔 (경로, 값) 쌍으로 저장합니다.
    elif value is not None:
        output.append((path, str(value)))
    # 수집한 모든 (경로, 문자열) 쌍을 돌려줍니다.
    return output


def add(items, value, path, basis='explicit', note=''):
    # 값이 비어 있지 않을 때만 추출 결과에 추가합니다.
    if nonempty(value):
        # 값뿐 아니라 원본 경로, 직접/대리 여부, 주의사항도 함께 보관합니다.
        items.append({'value': value, 'source_path': path, 'basis': basis, 'note': note})


def extract(record):
    # 사용자가 정한 공격그래프 관련 7개 공통 항목을 빈 목록으로 준비합니다.
    result = {key: [] for key in (
        'attack_start', 'target_host', 'accessible_service',
        'vulnerability_condition', 'attack_stages',
        'privilege_gained', 'final_goal'
    )}

    # 공격 시작점 후보로 살펴볼 VCDB 필드 경로들입니다.
    # vector는 공격 경로 힌트이지, 항상 최초 침투 지점이라는 뜻은 아닙니다.
    for path in ('action.hacking.vector', 'action.social.vector',
                 'action.malware.vector', 'action.unknown.notes'):
        # 해당 경로에 실제로 들어 있는 값을 가져옵니다.
        for value in get_path(record, path):
            # 배열이면 각 원소를 개별 후보로 추가합니다.
            if isinstance(value, list):
                for item in value:
                    add(result['attack_start'], item, path + '[]', 'proxy',
                        '경로/행위 표현이며 최초 접근점인지 원문 확인 필요')
            # 문자열이면 그 문자열을 대리 후보로 추가합니다.
            elif isinstance(value, str):
                add(result['attack_start'], value, path, 'proxy',
                    '경로/행위 표현이며 최초 접근점인지 원문 확인 필요')

    # 자산 유형은 실제 호스트명/IP가 아니라는 점을 표시하면서 대상 후보로 기록합니다.
    for asset in get_path(record, 'asset.assets'):
        # 자산 항목이 딕셔너리이고 variety 값이 있으면 저장합니다.
        if isinstance(asset, dict) and nonempty(asset.get('variety')):
            add(result['target_host'], asset['variety'], 'asset.assets[].variety',
                'proxy', '자산 유형만 제공; hostname/IP와 구별')
    # 이벤트 체인의 srv 같은 VERIS 자산 코드도 후보로 기록합니다.
    for event in get_path(record, 'plus.event_chain'):
        # 이벤트 객체에 asset 코드가 있으면 저장합니다.
        if isinstance(event, dict) and nonempty(event.get('asset')):
            add(result['target_host'], event['asset'], 'plus.event_chain[].asset',
                'proxy', 'VERIS 자산 코드; 구체 호스트명은 아님')

    # VCDB에 접근 가능성을 직접 나타내는 필드가 없을 수 있어 서비스 언급 후보를 찾습니다.
    for path in ('asset.assets', 'action.hacking.vector'):
        # 이 경로에서 찾은 각 값을 검사합니다.
        for value in get_path(record, path):
            # 값 자체가 배열이면 그 원소들을 검사하도록 펼칩니다.
            values = value if isinstance(value, list) else [value]
            for item in values:
                # 문자열 안에 서비스/시스템 관련 단어가 있으면 후보로 저장합니다.
                if isinstance(item, str) and re.search(
                    r'web application|database|file transfer|email|vpn|rdp|ssh|http|https|server|cloud',
                    item, re.I
                ):
                    # 이 단어가 언급된 사실만 기록하고 실제 접근 가능성과는 구별합니다.
                    add(result['accessible_service'], item, path, 'proxy',
                        '서비스/자산 언급; 실제 접근 가능성은 증명하지 않음')

    # 취약점·공격 조건 후보를 찾을 JSON 경로들입니다.
    candidate_paths = (
        'action.hacking.cve', 'action.malware.cve', 'action.hacking.variety',
        'action.hacking.notes', 'action.misuse.variety', 'action.error.variety'
    )
    # 각 경로에 해당하는 값을 검사합니다.
    for path in candidate_paths:
        for value in get_path(record, path):
            # 배열이면 원소 단위로, 아니면 단일 항목 리스트로 바꿉니다.
            values = value if isinstance(value, list) else [value]
            for item in values:
                # 문자열이 아닌 값은 이 실험의 텍스트 규칙에서 제외합니다.
                if not isinstance(item, str):
                    continue
                # 경로명이 CVE 필드이면 CVE 식별자를 정규식으로 찾습니다.
                if path.endswith('.cve'):
                    identifiers = sorted(set(
                        match.group(0).upper().replace(' ', '-')
                        for match in CVE_RE.finditer(item)
                    ))
                    # CVE 식별자가 있으면 발견된 ID 목록을 기록합니다.
                    if identifiers:
                        add(result['vulnerability_condition'], identifiers, path,
                            'explicit', '원본 CVE 필드에서 식별자 추출')
                    # CVE 표기와 다르더라도 CVE 필드의 원문은 보존합니다.
                    else:
                        add(result['vulnerability_condition'], item, path,
                            'explicit', '취약점 필드의 원문')
                # notes는 취약점/악용 조건을 시사하는 단어가 있는지 확인합니다.
                elif path.endswith('.notes'):
                    if re.search(
                        r'vulnerab|exploit|misconfig|credential|password|MFA|zero.?day|weak|unpatch',
                        item, re.I
                    ):
                        add(result['vulnerability_condition'], item, path,
                            'text_candidate', '메모의 조건 후보; 사람이 원문 확인 필요')
                # 공격 분류 값은 구체 취약점 그 자체가 아니므로 대리값으로 표시합니다.
                elif item.lower() not in ('unknown', 'na', 'other'):
                    add(result['vulnerability_condition'], item, path, 'proxy',
                        'VERIS 공격 분류; 구체 취약 조건과 동일하지 않을 수 있음')

    # plus.event_chain의 배열 순서를 그대로 유지해 공격 단계 후보를 기록합니다.
    for index, event in enumerate(get_path(record, 'plus.event_chain')):
        # 이벤트가 딕셔너리일 때만 내부 필드를 꺼냅니다.
        if isinstance(event, dict):
            # 공격 행위자/자산/영향/요약 중 실제 값이 있는 것만 선택합니다.
            fields = {
                key: event.get(key)
                for key in ('action', 'actor', 'asset', 'attribute', 'summary')
                if nonempty(event.get(key))
            }
            # 하나 이상의 필드가 있으면 원래 이벤트 순번과 함께 저장합니다.
            if fields:
                result['attack_stages'].append({
                    'value': fields,
                    'source_path': f'plus.event_chain[{index}]',
                    'basis': 'explicit',
                    'note': '배열 순서 보존; 실제 인과 연결은 원문 확인 필요'
                })

    # 권한 획득 단서를 찾기 위해 몇 개 경로의 값을 문자열 형태로 모읍니다.
    text_values = []
    for path in ('action.hacking.result', 'action.malware.result',
                 'plus.event_chain', 'summary'):
        for value in get_path(record, path):
            # 이벤트 딕셔너리는 재귀적으로 문자열과 경로를 펼칩니다.
            if isinstance(value, dict):
                text_values.extend(flatten_strings(value, path))
            # 문자열 배열은 원소별로 경로와 함께 기록합니다.
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        text_values.append((path + '[]', item))
            # 단일 문자열도 경로와 함께 기록합니다.
            elif isinstance(value, str):
                text_values.append((path, value))
    # 권한 관련 영어 표현이 있는 값만 권한 후보로 분류합니다.
    for path, text in text_values:
        if re.search(
            r'\belevat(e|ed|ion)\b|privilege|administrator|root access|admin access|domain admin|account takeover',
            text, re.I
        ):
            add(result['privilege_gained'], text, path, 'text_candidate',
                '권한 단서; 실제 획득 권한과 수준을 원문으로 검증')

    # 최종 목표 후보를 찾지만 실제 공격 결과와 공격자의 의도는 구별해야 합니다.
    goal_paths = (
        'action.hacking.result', 'action.malware.result',
        'attribute.confidentiality.data_disclosure',
        'attribute.availability.variety', 'plus.event_chain'
    )
    # 지정한 경로들의 값에서 유출/암호화/갈취 등 표현을 살펴봅니다.
    for path in goal_paths:
        for value in get_path(record, path):
            # 이벤트 객체는 내부 문자열을 펼쳐서 검사합니다.
            if isinstance(value, dict):
                for inner_path, text in flatten_strings(value, path):
                    if re.search(
                        r'exfiltrat|stolen|data stolen|encrypt|ransom|extort|disrupt|denial|destroy|fraud|payment',
                        text, re.I
                    ):
                        add(result['final_goal'], text, inner_path, 'text_candidate',
                            '관찰 결과/목표 후보; 공격자 의도와 구별 필요')
            # 단일 값 또는 배열 원소도 같은 키워드 검사에 넣습니다.
            else:
                values = value if isinstance(value, list) else [value]
                for item in values:
                    if isinstance(item, str) and re.search(
                        r'exfiltrat|infiltrat|encrypt|ransom|extort|disrupt|denial|destroy|fraud|payment',
                        item, re.I
                    ):
                        add(result['final_goal'], item, path, 'proxy',
                            'VERIS 결과 분류; 의도된 최종 목표와 다를 수 있음')

    # 같은 항목 안에서 똑같은 추출 레코드가 중복 저장되면 한 건으로 줄입니다.
    for field, values in result.items():
        seen = set()
        unique_values = []
        for item in values:
            # 딕셔너리 키 순서 차이와 관계없이 비교할 문자열 표식을 만듭니다.
            signature = json.dumps(item, ensure_ascii=False, sort_keys=True, default=str)
            # 처음 보는 결과만 남기고, 이미 본 결과는 건너뜁니다.
            if signature not in seen:
                seen.add(signature)
                unique_values.append(item)
        # 중복 제거한 목록으로 해당 항목을 교체합니다.
        result[field] = unique_values
    # 이 레코드 하나에서 추출한 7개 항목을 반환합니다.
    return result


def main():
    # 명령행 인자 파서를 만듭니다.
    parser = argparse.ArgumentParser()
    # 첫 번째 필수 인자는 압축 해제 폴더 또는 ZIP 파일 경로입니다.
    parser.add_argument('data_path', help='VCDB JSON 폴더 또는 ZIP 파일 경로')
    # --out은 결과 저장 폴더이며 생략하면 vcdb_experiment를 사용합니다.
    parser.add_argument('--out', default='vcdb_experiment', help='결과 폴더')
    # 터미널에서 입력한 인자를 실제 변수로 읽어옵니다.
    args = parser.parse_args()

    # 결과 폴더가 없으면 만들고, 이미 있으면 그대로 사용합니다.
    os.makedirs(args.out, exist_ok=True)
    # 각 7개 항목의 추출 레코드 수를 셉니다.
    stats = Counter()
    # 근거 유형별 수를 셀 수 있도록 준비합니다(확장 분석용).
    basis_counts = Counter()
    # 정상적으로 읽은 레코드 수와 파싱 오류 목록을 준비합니다.
    total = 0
    malformed = []
    # 레코드별 JSONL 결과 파일의 경로를 만듭니다.
    records_path = os.path.join(args.out, 'records.jsonl')

    # JSONL 출력 파일을 UTF-8로 엽니다.
    with open(records_path, 'w', encoding='utf-8') as output_file:
        # 입력 경로가 디렉터리이면 하위 폴더까지 JSON 파일을 찾습니다.
        if os.path.isdir(args.data_path):
            json_files = []
            for root, _, filenames in os.walk(args.data_path):
                for filename in filenames:
                    if filename.lower().endswith('.json'):
                        json_files.append(os.path.join(root, filename))
            # 압축 해제 폴더의 JSON 파일을 하나씩 직접 읽습니다.
            for name in json_files:
                try:
                    with open(name, 'r', encoding='utf-8-sig') as source_file:
                        record = json.load(source_file)
                except Exception as error:
                    malformed.append((name, str(error)))
                    continue
                # 아래의 공통 처리 부분을 위해 현재 파일 이름과 레코드를 설정합니다.
                current_name = os.path.relpath(name, args.data_path)
                total += 1
                extracted = extract(record)
                fields_found = []
                for field, values in extracted.items():
                    if values:
                        stats[field] += 1
                        fields_found.append(field)
                        for value in values:
                            basis_counts[(field, value['basis'])] += 1
                row = {
                    'source_file': current_name,
                    'incident_id': record.get('incident_id'),
                    'master_id': (record.get('plus', {}).get('master_id')
                                  if isinstance(record.get('plus'), dict) else None),
                    'extracted': extracted,
                    'fields_found': fields_found
                }
                output_file.write(json.dumps(row, ensure_ascii=False) + '\n')
        # 입력이 디렉터리가 아니면 ZIP으로 보고 내부 JSON 파일을 처리합니다.
        else:
            with zipfile.ZipFile(args.data_path) as archive:
                json_files = [name for name in archive.namelist()
                              if name.lower().endswith('.json')]
                for name in json_files:
                    try:
                        record = json.loads(archive.read(name))
                    except Exception as error:
                        malformed.append((name, str(error)))
                        continue
                    current_name = name
                    total += 1
                    extracted = extract(record)
                    fields_found = []
                    for field, values in extracted.items():
                        if values:
                            stats[field] += 1
                            fields_found.append(field)
                            for value in values:
                                basis_counts[(field, value['basis'])] += 1
                    row = {
                        'source_file': current_name,
                        'incident_id': record.get('incident_id'),
                        'master_id': (record.get('plus', {}).get('master_id')
                                      if isinstance(record.get('plus'), dict) else None),
                        'extracted': extracted,
                        'fields_found': fields_found
                    }
                    output_file.write(json.dumps(row, ensure_ascii=False) + '\n')
    # 내부 필드명을 사람이 읽을 수 있는 한국어 이름에 연결합니다.
    labels = {
        'attack_start': '공격 시작점',
        'target_host': '대상 호스트',
        'accessible_service': '접근 가능한 서비스',
        'vulnerability_condition': '취약점 또는 공격 조건',
        'attack_stages': '공격 단계와 단계 간 연결',
        'privilege_gained': '획득한 권한',
        'final_goal': '최종 목표'
    }

    # CSV 커버리지 파일을 UTF-8 BOM 포함으로 만들어 스프레드시트에서 한글을 잘 보이게 합니다.
    coverage_path = os.path.join(args.out, 'coverage.csv')
    with open(coverage_path, 'w', encoding='utf-8-sig', newline='') as csv_file:
        # CSV 표를 쓰기 위한 writer 객체를 만듭니다.
        writer = csv.writer(csv_file)
        # CSV 첫 행에 열 이름을 기록합니다.
        writer.writerow(['field', 'label', 'records_with_any_value',
                         'total_records', 'coverage_percent', 'interpretation'])
        # 각 공통 항목의 빈도와 해석 주의점을 기록합니다.
        for field, label in labels.items():
            # 이 항목의 커버리지 숫자가 오해되지 않도록 해석을 덧붙입니다.
            interpretation = {
                'attack_start': 'vector 등 대리표현; 최초 접근점 확증 아님',
                'target_host': '자산 유형/코드일 수 있어 실제 호스트와 구별',
                'accessible_service': '서비스 언급은 접근 가능성의 증거가 아님',
                'vulnerability_condition': 'CVE/분류/메모 후보를 포함',
                'attack_stages': 'event_chain이 있으면 배열 순서 보존',
                'privilege_gained': '권한 단서 후보; 낮은 커버리지 예상',
                'final_goal': '관찰된 결과와 공격자의 의도 구별'
            }[field]
            # 비율은 추출 레코드 수를 전체 레코드 수로 나눈 백분율입니다.
            percentage = round(100 * stats[field] / total, 2) if total else 0
            # 해당 항목의 통계를 CSV 한 행에 씁니다.
            writer.writerow([field, label, stats[field], total,
                             percentage, interpretation])

    # 사람이 읽을 요약 Markdown 보고서를 엽니다.
    report_path = os.path.join(args.out, 'report.md')
    with open(report_path, 'w', encoding='utf-8') as report:
        # 보고서 제목, 입력 경로, 처리 건수와 오류 수를 기록합니다.
        report.write('# VCDB 공격그래프 7개 정보 추출 실험\n\n')
        report.write(f'- 입력: `{args.data_path}`\n')
        report.write(f'- 정상 처리 JSON: **{total:,}**\n')
        report.write(f'- 파싱 오류: **{len(malformed)}**\n\n')
        # 이 실험이 정확도 평가가 아니라 규칙 기반 탐색임을 분명히 씁니다.
        report.write('이 코드는 규칙 기반 기준선입니다. 추출값이 있다는 것이 원문에서 확정됐다는 뜻은 아닙니다. 자산 유형은 hostname이 아니며, 서비스 언급은 접근 증거가 아니고, 결과와 의도도 다를 수 있습니다.\n\n')
        # 결과 표의 헤더를 씁니다.
        report.write('| 공통 정보 | 추출 레코드 | 비율 | 주의 |\n|---|---:|---:|---|\n')
        # 각 항목의 수치와 주의점을 표에 한 줄씩 씁니다.
        for field, label in labels.items():
            percentage = 100 * stats[field] / total if total else 0
            report.write(f'| {label} | {stats[field]:,}/{total:,} | '
                         f'{percentage:.1f}% | 규칙에 걸린 비율이며 정확도는 아님 |\n')
        # 생성된 파일과 다음 검증 단계를 설명합니다.
        report.write('\n- `records.jsonl`: 사건별 추출값/원본 경로/근거 유형\n')
        report.write('- `coverage.csv`: 항목별 추출 건수와 비율\n')
        report.write('\n다음에는 표본을 사람이 확인해 precision/recall을 평가하세요.\n')

    # 실행이 끝났음을 터미널에 출력합니다.
    print(f'처리 완료: {total}건, 파싱 오류 {len(malformed)}건')
    # 항목별 추출 건수와 비율을 화면에 보여줍니다.
    for field, label in labels.items():
        percentage = 100 * stats[field] / total if total else 0
        print(f'{label}: {stats[field]}/{total} ({percentage:.1f}%)')


# 이 파일을 직접 실행했을 때만 main()을 호출하고, import할 때는 실행하지 않습니다.
if __name__ == '__main__':
    main()
