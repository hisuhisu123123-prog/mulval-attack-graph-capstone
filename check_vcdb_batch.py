
from pathlib import Path

vcdb_dir = Path.home() / "mulval" / "parser" / "data.VCDB" / "vcdb" / "validated"
datalog_dir = Path.home() / "mulval" / "parser" / "output_datalog"

# 대소문자 .json / .JSON 모두 카운트
input_jsons = [p for p in vcdb_dir.iterdir() if p.is_file() and p.suffix.lower() == ".json"]
output_ps = [p for p in datalog_dir.iterdir() if p.is_file() and p.suffix.lower() == ".p"]

# 빈 파일(.P 0바이트 또는 팩트 라인 0개) 여부까지 함께 확인
non_empty_ps = 0
for p in output_ps:
    lines = [
        ln.strip()
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().lstrip().startswith("%")
    ]
    if lines:
        non_empty_ps += 1

total_in = len(input_jsons)
total_out = len(output_ps)
ratio_pct = (total_out / total_in * 100) if total_in else 0.0

print(f"VCDB 전체 입력(validated): {total_in:,}건")
print(f"Datalog(.P) 변환 생성: {total_out:,}개 ({ratio_pct:.1f}%)")
print(f"유효 팩트 포함 .P 파일: {non_empty_ps:,}개 (빈 파일: {total_out - non_empty_ps}개)")
