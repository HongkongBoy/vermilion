# CTF 结果报告 Markdown → Word（python-docx）。
# 用法：python ctf_result_docx_gen.py <in.md> <out.docx>
import sys
import re

from docx import Document
from docx.shared import Pt


def clean(text: str) -> str:
    text = text.replace("**", "").replace("`", "")
    return text


def main() -> None:
    md_path, out_path = sys.argv[1], sys.argv[2]
    with open(md_path, encoding="utf-8") as f:
        lines = f.read().splitlines()

    doc = Document()
    in_code = False
    for raw in lines:
        line = raw.rstrip()
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            p = doc.add_paragraph()
            run = p.add_run(line)
            run.font.name = "Consolas"
            run.font.size = Pt(9)
            continue
        if line.startswith("# "):
            doc.add_heading(clean(line[2:].strip()), level=0)
        elif line.startswith("## "):
            doc.add_heading(clean(line[3:].strip()), level=1)
        elif line.startswith("### "):
            doc.add_heading(clean(line[4:].strip()), level=2)
        elif line.strip().startswith("- "):
            doc.add_paragraph(clean(line.strip()[2:]), style="List Bullet")
        elif line.strip():
            doc.add_paragraph(clean(line))
    doc.save(out_path)
    print("ok")


if __name__ == "__main__":
    main()
