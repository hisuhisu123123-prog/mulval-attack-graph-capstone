import shutil
import subprocess
from pathlib import Path

script_dir = Path(__file__).resolve().parent
input_p_dir = script_dir / "output_stix_p"
work_root = script_dir / "stix_experiment"

if work_root.exists():
    shutil.rmtree(work_root)
work_root.mkdir(parents=True, exist_ok=True)

p_files = sorted(input_p_dir.glob("*.P"))
total = len(p_files)
success_list = []
empty_list = []
error_list = []

print(f"총 {total}개 STIX Datalog(.P) 파일에 대해 MulVAL 추론 일괄 실행 중...\n")

for idx, pf in enumerate(p_files, 1):
    case_dir = work_root / pf.stem
    case_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(pf, case_dir / pf.name)

    proc = subprocess.run(
        ["graph_gen.sh", pf.name, "-v"],
        cwd=str(case_dir),
        capture_output=True,
        text=True,
    )

    dot_file = case_dir / "AttackGraph.dot"
    txt_file = case_dir / "AttackGraph.txt"

    if txt_file.exists() and txt_file.stat().st_size > 0 and dot_file.exists():
        # 선택사항: 성공한 그래프 PNG도 함께 렌더링
        subprocess.run(
            ["dot", "-Tpng", "AttackGraph.dot", "-o", "AttackGraph.png"],
            cwd=str(case_dir),
            capture_output=True,
        )
        success_list.append(pf.stem)
        status = "SUCCESS"
    elif "ERROR" in proc.stderr.upper() or proc.returncode != 0:
        error_list.append((pf.stem, proc.stderr.strip()))
        status = "ERROR"
    else:
        empty_list.append(pf.stem)
        status = "EMPTY_GRAPH"

    print(f"[{idx:02d}/{total:02d}] {pf.stem:<10} -> {status}")

rate = (len(success_list) / total * 100) if total > 0 else 0.0
print("\n" + "=" * 55)
print(f"■ STIX 2.1 캠페인 일괄 실험 결과 (총 {total}건)")
print(f"  - 그래프 생성 성공 (SUCCESS)   : {len(success_list)}건 ({rate:.2f}%)")
print(f"  - 경로 연결 실패 (EMPTY_GRAPH): {len(empty_list)}건")
print(f"  - XSB/실행 오류 (ERROR)       : {len(error_list)}건")
print("=" * 55)

if empty_list:
    print(f"빈 그래프 목록: {', '.join(empty_list)}")
if error_list:
    print("에러 목록:")
    for cid, err in error_list[:5]:
        print(f"  - {cid}: {err[:120]}")

