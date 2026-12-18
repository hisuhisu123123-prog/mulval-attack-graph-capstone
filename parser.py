from pathlib import Path
import xml.etree.ElementTree as ET
from typing import Any
import re
import argparse
import logging
import json
from datalogify import convert_to_datalog

# 우리가 찾고 싶은 정보별 후보 필드명
FIELD_ALIASES = {
    "attack_start": [
        "attack_start", "attacker", "source", "initial_access",
        "entry_point", "origin", "initial_position"
    ],
    "target_host": [
        "target_host", "victim_host", "hostname", "host_name",
        "ip_address", "asset"
    ],
    "services": [
        "service", "services", "service_name", "network_service"
    ],
    "conditions": [
        "vulnerability", "vulnerabilities", "cve", "weakness",
        "attack_condition", "precondition"
    ],
    "stages": [
        "attack_stage", "attack_stages", "stage", "step",
        "technique"
    ],
    "privilege": [
        "privilege", "access_level", "permission", "user",
        "role"
    ],
    "final_goal": [
        "final_goal", "objective", "impact", "goal", "outcome"
    ],
}

def normalize_name(name: str) -> str:
    """대소문자와 구분 기호 차이를 무시할 수 있게 정리한다."""
    return "".join(char.lower() for char in name if char.isalnum())

def read_json(file_path: str) -> Any:
    """JSON 파일을 읽는다."""
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def read_xml(file_path: str) -> ET.Element:
    """XML 파일을 읽는다."""
    return ET.parse(file_path).getroot()


def collect_json_fields(data: Any, path: str = "$") -> list[tuple[str, str, str]]:
    """중첩 JSON을 재귀적으로 읽고 경로·키·값을 보존한다."""
    found = []

    if isinstance(data, dict):
        for key, value in data.items():
            child_path = f"{path}.{key}"

            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                found.append((child_path, str(key), str(value)))
            else:
                found.extend(collect_json_fields(value, child_path))

    elif isinstance(data, list):
        for index, value in enumerate(data):
            child_path = f"{path}[{index}]"
            found.extend(collect_json_fields(value, child_path))

    return found

def collect_xml_fields(
    element: ET.Element,
    path: str = "") -> list[tuple[str, str, str]]:
    """중첩 XML을 재귀적으로 읽고 경로·태그·텍스트를 보존한다."""
    found = []
    tag = element.tag.split("}")[-1]
    current_path = f"{path}/{tag}"

    if element.text and element.text.strip():
        found.append((current_path, tag, element.text.strip()))

    for child in element:
        found.extend(collect_xml_fields(child, current_path))

    return found

def extract_candidates(
    fields: list[tuple[str, str, str]]
) -> dict[str, list[str]]:
    """필드명 별칭을 기준으로 후보값을 찾는다. 전체 경로는 화면에 표시한다."""
    results = {field_name: [] for field_name in FIELD_ALIASES}
    normalized_aliases = {
        field_name: {normalize_name(alias) for alias in aliases}
        for field_name, aliases in FIELD_ALIASES.items()
    }

    for path, key, value in fields:
        normalized_key = normalize_name(key)

        for field_name, aliases in normalized_aliases.items():
            if normalized_key in aliases and value not in results[field_name]:
                results[field_name].append(value)
                print(f"[후보] {field_name} ← {path} = {value}")

    return results

def extract_from_file(file_path: str) -> dict[str, list[str]]:
    """확장자에 따라 JSON/XML을 읽고 후보 정보를 추출한다."""
    path = Path(file_path)
    suffix = path.suffix.lower()

    if suffix == ".json":
        data = read_json(file_path)
        fields = collect_json_fields(data)

    elif suffix == ".xml":
        root = read_xml(file_path)
        fields = collect_xml_fields(root)

    else:
        raise ValueError("현재 지원하는 파일 형식은 .json과 .xml입니다.")

    return extract_candidates(fields)

# 여러 값을 입력받을 수 있는 항목
LIST_FIELDS = {"services", "conditions", "stages"}

# 사용자에게 보여줄 질문
FIELD_PROMPTS = {
    "attack_start": "공격 시작점을 입력하세요: ",
    "target_host": "대상 호스트를 입력하세요: ",
    "services": "접근 가능한 서비스를 하나씩 입력하세요:",
    "conditions": "취약점 또는 공격 조건을 하나씩 입력하세요:",
    "stages": "공격 단계를 순서대로 하나씩 입력하세요:",
    "privilege": "획득한 권한을 입력하세요: ",
    "final_goal": "최종 목표를 입력하세요: ",
}


def ask_for_list(field_name: str) -> list[str]:
    """여러 값을 빈 줄을 입력할 때까지 받는다."""
    print(FIELD_PROMPTS[field_name])
    print("입력을 마치려면 빈 줄을 누르세요.")

    values = []

    while True:
        value = input("> ").strip()

        if not value:
            break

        values.append(value)

    return values


def ask_for_one(field_name: str) -> str:
    """값 하나를 입력받는다. 빈 값은 허용하지 않는다."""
    while True:
        value = input(FIELD_PROMPTS[field_name]).strip()

        if value:
            return value

        print("이 항목은 비워둘 수 없습니다.")


def fill_missing_fields(candidates: dict[str, list[str]]) -> dict[str, Any]:
    """추출된 후보를 사용하고, 없는 항목만 사용자에게 입력받는다."""
    completed = {}

    for field_name in FIELD_ALIASES:
        found_values = candidates.get(field_name, [])

        if found_values:
            # 파일에서 찾은 값을 우선 사용
            completed[field_name] = found_values
            print(f"{field_name}: 파일에서 추출함 → {found_values}")
            continue

        # 파일에서 못 찾은 경우에만 사용자 입력 요청
        print(f"\n{field_name}: 파일에서 찾지 못했습니다.")

        if field_name in LIST_FIELDS:
            completed[field_name] = ask_for_list(field_name)
        else:
            completed[field_name] = ask_for_one(field_name)

    return completed

def main():
    file_path = input("분석할 JSON/XML 파일 경로: ").strip()

    candidates = extract_from_file(file_path)
    incident = fill_missing_fields(candidates)
    convert_to_datalog(incident, "input.P")

    print("\n=== 최종 정리된 정보 ===")
    for field_name, value in incident.items():
        print(f"{field_name}: {value}")


if __name__ == "__main__":
    main()
