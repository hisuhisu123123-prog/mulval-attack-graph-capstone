import json

STIX_FILES = [
    "data.mitre/enterprise-attack.json",
    "data.mitre/ics-attack.json",
]


def get_mitre_id(obj: dict) -> str:
  for ref in obj.get("external_references", []):
    if ref.get("source_name") in ("mitre-attack", "mitre-ics-attack"):
      if ref.get("external_id"):
        return ref["external_id"]
  return "?"


def load_campaigns(path: str) -> list[dict]:
  with open(path, "r", encoding="utf-8") as f:
    objects = json.load(f).get("objects", [])

  return [
      obj
      for obj in objects
      if obj.get("type") == "campaign"
      and not obj.get("revoked", False)
      and not obj.get("x_mitre_deprecated", False)
  ]


def main() -> None:
  total = 0
  for path in STIX_FILES:
    campaigns = load_campaigns(path)
    total += len(campaigns)
    print(f"[{path}] 유효 침해사례(campaign): {len(campaigns)}건")
    for idx, camp in enumerate(campaigns, start=1):
      cid = get_mitre_id(camp)
      name = camp.get("name", "(이름 없음)")
      print(f"  {idx:2d}. [{cid}] {name}")
    print()
  print(f"총 침해사례 수: {total}건")


if __name__ == "__main__":
  main()
